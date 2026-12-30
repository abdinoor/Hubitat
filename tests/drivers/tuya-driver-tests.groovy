#!/usr/bin/env groovy
// Tests the production driver with Hubitat API stubs and fake credentials only.
import groovy.json.JsonOutput
import groovy.json.JsonSlurper

def loader = new GroovyClassLoader()
loader.parseClass('package hubitat.helper; class HexUtils { static String byteArrayToHexString(byte[] v) { v.encodeHex().toString() } }')
loader.parseClass('package hubitat.device; enum Protocol { LAN }; class HubAction { enum Type { LAN_TYPE_RAW }; enum Encoding { HEX_STRING }; String message; Map options; HubAction(Object a, Object b, Map c) { message=a; options=c } }')
def driver = new GroovyShell(loader).parse(new File('drivers/tuya/tuya-lan.groovy'))
Map state=[:], events=[:], data=[host:'192.0.2.1',port:'6668',gwId:'fixture',localKey:'0123456789abcdef'], jobs=[:]
Map settings=[host:'192.0.2.2',port:'6668',gwId:'fixture',localKey:'0123456789abcdef',pollRefresh:60,logEnable:true,txtEnable:true]
List sent=[], logs=[], socketOps=[]
Map socketAddress=[:]
long clock=1000000L
boolean throwSend=false
boolean throwConnect=false
List published = []
driver.binding=new Binding([device: [id:80,currentValue: { String k -> events[k] }],
    state:state,settings:settings,now:{->clock},metadata:{Closure c->},
    getDataValue:{String k->data[k]},updateDataValue:{String k,String v->data[k]=v},removeDataValue:{String k->data.remove(k)},
    sendEvent:{Map e->published << e.name; events[e.name]=e.value},
    sendHubCommand:{a->assert false:'Production must use binary rawSocket, not HubAction'},
    interfaces:[rawSocket:[
        connect:{Map options,String host,int port->
            socketOps<<'connect'
            if(throwConnect)throw new IllegalStateException('secret: '+settings.localKey)
            assert options.byteInterface==true && options.readDelay==25
            socketAddress.destinationAddress=host+':'+port
        },
        sendMessage:{String message->
            socketOps<<'send'
            if(throwSend)throw new IllegalStateException('secret: '+settings.localKey)
            sent<<[message:message,options:new LinkedHashMap(socketAddress)]
        },
        close:{->socketOps<<'close'}]],
    runIn:{int delay,String name,Map opts=[:]->jobs[name]=[delay:delay,data:opts.data]},
    runInMillis:{int delay,String name,Map opts=[:]->jobs[name]=[delay:delay,data:opts.data]},
    unschedule:{String name=null->if(name)jobs.remove(name);else jobs.clear()},
    log:[debug:{s->logs<<s.toString()},warn:{s->logs<<s.toString()}]])
driver.run()
def p=['venv/bin/python','tests/vectors/tuya_vectors.py'].execute()
String output=p.inputStream.text, errors=p.errorStream.text
assert p.waitFor()==0:errors
Map v=new JsonSlurper().parseText(output)
int count=0
def test={String title,Closure body->body();count++;println 'PASS '+title}
def rejects={Closure c->boolean rejected=false;try{c()}catch(IllegalArgumentException e){rejected=true};assert rejected}
def serialized={->Map s=new JsonSlurper().parseText(JsonOutput.toJson(state));state.clear();state.putAll(s)}
def fresh={->state.clear();events.clear();sent.clear();jobs.clear();logs.clear();socketOps.clear();throwSend=false;throwConnect=false;driver.updated()}
def response={long seq,int cmd,Map dps=null,int rc=0,boolean version=false->
    List bytes=[0,0,0,rc]
    if(dps!=null){if(version)bytes+=([51,46,51]+([0]*12));bytes+=driver.encrypt(v.key.bytes,JsonOutput.toJson([dps:dps])).toList()}
    driver.packMessage(seq as Integer,cmd,bytes as byte[],v.key.bytes).encodeHex().toString()
}
def finishRead={->driver.parse(response(state.tuyaPending.seq,10,['1':false,'2':620]))}
test('CRC matches independent reference for every table index and partial frames') {
    def reference = new java.util.zip.CRC32()
    byte[] vector = (0..255) as byte[]
    for (int n = 0; n <= 256; n++) {
        reference.reset()
        reference.update(vector, 0, n)
        assert (driver.calculateCRC32(vector, n) & 0xffffffffL) == reference.value
        if (n < 256) {
            reference.reset()
            reference.update(n)
            assert (driver.calculateCRC32([n] as byte[], 1) & 0xffffffffL) == reference.value
        }
    }
}
test('Frame CRC covers exactly the requested bytes, including signed byte values') {
    byte[] bytes = new byte[264]
    for (int i=0; i<bytes.length; i++) bytes[i]=(byte)i
    [0,1,15,16,31,127,128,255,256,264].each { n ->
        def crc = new java.util.zip.CRC32()
        crc.update(bytes,0,n)
        assert (driver.calculateCRC32(bytes,n) & 0xffffffffL) == crc.value
    }
}
test('Independent Python AES, outbound frames, CRC, return code and version header') {
    assert driver.encrypt(v.key.bytes,v.plaintext).encodeHex().toString()==v.cipher
    assert driver.encodeMessage(41,10,v.plaintext,v.key.bytes).encodeHex().toString()==v.query
    assert driver.encodeMessage(42,7,v.plaintext,v.key.bytes).encodeHex().toString()==v.control
    assert driver.decryptPayload(v.response,v.key.bytes)==v.plaintext
    assert driver.decryptPayload(v.status,v.key.bytes)==v.plaintext
    assert driver.extractPayload(v.ack.decodeHex()).command==7
    assert new JsonSlurper().parseText(driver.decryptPayload(v.ack,v.key.bytes)).returnCode==0
}
test('Installation is self-contained, persists address first and schedules polling') {
    driver.installed()
    assert sent.size()==1 && sent[0].options.destinationAddress=='192.0.2.2:6668' && jobs.poll.delay==42
    assert data.driverVersion=='1.1.8' && !data.containsKey('localKey') && !events.containsKey('localKey')
}
test('Successful read publishes confirmed state and clears errors') {
    finishRead(); assert events.switch=='off' && events.level==62 && events.commsError=='false' && events.lastError=='none'
    assert state.tuyaPending==null
}
test('Request sequences increment and survive persistence/reconfiguration') {
    fresh();finishRead();serialized();driver.refresh();finishRead();driver.updated()
    assert sent.collect{Long.parseLong(it.message.substring(8,16),16)}==[1L,2L,3L]
}
def decoded = { hex -> driver.extractPayload(hex.decodeHex()) }
test('Every byte boundary can split a frame, including its prefix and header') {
    for(int i=2;i<v.response.length();i+=2){
        state.tuyaRx='';state.tuyaRxAt=clock
        assert driver.splitTuyaFrames(v.response.substring(0,i)).empty
        serialized()
        assert driver.splitTuyaFrames(v.response.substring(i))==[decoded(v.response)]
        assert state.tuyaRx==''
    }
}
test('Fragmented parse publishes nothing until the complete response arrives') {
    fresh();String f=response(state.tuyaPending.seq,10,['1':true,'2':620])
    driver.parse('payload:'+f.substring(0,48).bytes.encodeBase64().toString())
    assert !events.containsKey('switch') && state.tuyaPending
    serialized();driver.parse('payload:'+f.substring(48).bytes.encodeBase64().toString())
    assert events.switch=='on' && events.commsError=='false'
}
test('Concatenated frames and a trailing incomplete frame are buffered correctly') {
    state.tuyaRx=''
    assert driver.splitTuyaFrames(v.ack+v.status+v.response.substring(0,20))==[decoded(v.ack),decoded(v.status)]
    assert driver.splitTuyaFrames(v.response.substring(20))==[decoded(v.response)]
}
test('Noise is discarded while a split prefix is preserved') {
    state.tuyaRx=''
    assert driver.splitTuyaFrames('deadbeef0000aa550000').empty
    assert driver.splitTuyaFrames(v.response.substring(4))==[decoded(v.response)]
}
test('Stale incomplete data expires instead of contaminating a new request') {
    state.tuyaRx='';driver.splitTuyaFrames(v.response.substring(0,40));clock+=16000
    assert driver.splitTuyaFrames(v.response)==[decoded(v.response)]
}
test('CRC, prefix, suffix, and length corruption never update device state') {
    [0,15,v.response.length().intdiv(2)-8,v.response.length().intdiv(2)-1].each { index->
        fresh();byte[] bytes=response(state.tuyaPending.seq,10,['1':true,'2':620]).decodeHex();bytes[index]^=1
        rejects {driver.extractPayload(bytes)}
        driver.parse(bytes.encodeHex().toString());assert !events.containsKey('switch')
    }
}
test('Oversized, negative-looking lengths and malformed encodings fail closed') {
    ['000055aa000000010000000affffffff','000055aa000000010000000a00000001'].each {hex->
        state.tuyaRx='';rejects{driver.splitTuyaFrames(hex)}
    }
    rejects{driver.splitTuyaFrames('00'*131073)}
    rejects{driver.parseMessage('payload:not base64!')}
    assert driver.parseMessage('status:ready')==null
}
test('Hex, Base64 ASCII-hex and Base64 binary callbacks decode consistently') {
    assert driver.parseMessage('payload:'+v.response)==v.response
    assert driver.parseMessage('payload:'+v.response.bytes.encodeBase64().toString())==v.response
    assert driver.parseMessage('payload:'+v.response.decodeHex().encodeBase64().toString())==v.response
}
test('Failed transmission reports failure without optimistic switch or level events') {
    fresh();finishRead();throwSend=true;driver.on()
    assert events.switch=='off' && events.level==62 && events.commsError=='true'
    assert state.tuyaPending==null && state.tuyaQueue.empty
}
test('Control acknowledgement triggers a distinct read-back, not success events') {
    fresh();finishRead();driver.on();long seq=state.tuyaPending.seq
    assert events.switch=='off'
    driver.parse(response(seq,7));assert state.tuyaPending.stage=='query' && state.tuyaPending.seq==seq+1
    assert events.switch=='off'
    driver.parse(response(seq+1,10,['1':true,'2':620]))
    assert events.switch=='on' && events.commsError=='false' && state.tuyaPending==null
}
test('Confirmed native DP values cover only exact, fresh commands and scheduled reads') {
    fresh(); finishRead(); driver.setLevel(62)
    driver.parse(response(state.tuyaPending.seq,7))
    driver.parse(response(state.tuyaPending.seq,10,['1':true,'2':620]))
    serialized()
    int before=sent.size()
    driver.setLevel(62); driver.on(); driver.poll()
    assert sent.size()==before && jobs.poll
    driver.refresh(); assert sent.size()==before+1
    driver.parse(response(state.tuyaPending.seq,10,['1':true,'2':621]))
    driver.setLevel(62); assert sent.size()==before+2
    driver.off(); driver.on()
    assert state.tuyaQueue*.dps==[['1':false],['1':true]]
}
test('Rejected commands and read-back mismatches are reported as failures') {
    fresh();finishRead();driver.on();driver.parse(response(state.tuyaPending.seq,7,null,1))
    assert events.switch=='off' && events.commsError=='true'
    fresh();finishRead();driver.on();driver.parse(response(state.tuyaPending.seq,7));finishRead()
    [250,650,2500].each { delay ->
        assert jobs.verifyTuya.delay==delay && events.commsError=='false'
        serialized();driver.verifyTuya(jobs.verifyTuya.data);finishRead()
    }
    assert events.switch=='off' && events.commsError=='true' && events.lastError.contains('read-back')
    assert sent.collect{decoded(it.message).command}==[10,7,10,10,10,10]
}
def slowRelay = { ->
    fresh()
    finishRead()
    driver.on()
    driver.parse(response(state.tuyaPending.seq,7))
    finishRead()
    [250,650].each { delay ->
        assert jobs.verifyTuya.delay==delay && state.tuyaSocketOpen
        driver.verifyTuya(jobs.verifyTuya.data)
        finishRead()
    }
    assert jobs.verifyTuya.delay==2500 && !state.tuyaSocketOpen
    assert events.commsError=='false' && events.switch=='off'
}
test('A slow relay is confirmed using one fresh read and no additional control') {
    slowRelay()
    int connects=socketOps.count('connect')
    def job=jobs.verifyTuya.data
    def timeout=jobs.tuyaTimedOut.data
    serialized()
    driver.verifyTuya(job)
    driver.verifyTuya(job)
    driver.tuyaTimedOut(timeout)
    assert socketOps.count('connect')==connects+1 && state.tuyaPending.stage=='query'
    driver.parse(response(state.tuyaPending.seq,10,['1':true]))
    assert events.switch=='on' && events.commsError=='false' && !state.tuyaPending
    assert sent.collect{decoded(it.message).command}==[10,7,10,10,10,10]
}
test('A new command preempts the long delay and stale callbacks do nothing') {
    slowRelay()
    def job=jobs.verifyTuya.data
    driver.off()
    int priorCount=sent.size()
    driver.verifyTuya(job)
    driver.tuyaTimedOut(job)
    assert sent.size()==priorCount && state.tuyaPending.stage=='control'
    driver.parse(response(state.tuyaPending.seq,7));finishRead()
    assert events.commsError=='false' && !state.tuyaPending
}
test('A queued control survives a stale read-back and verifies its own result') {
    fresh();finishRead();driver.on()
    driver.parse(response(state.tuyaPending.seq,7))
    driver.off();finishRead()
    assert !state.tuyaPending && jobs.drainTuyaQueue.delay==50
    driver.drainTuyaQueue()
    driver.parse(response(state.tuyaPending.seq,7));finishRead()
    assert sent.collect{decoded(it.message).command}==[10,7,10,7,10]
    assert events.commsError=='false' && events.switch=='off'
}
test('The settling watchdog is independent of an already dispatched read timeout') {
    fresh();finishRead();driver.on()
    driver.parse(response(state.tuyaPending.seq,7))
    Map stale=jobs.tuyaTimedOut.data
    finishRead()
    driver.tuyaTimedOut(stale)
    assert state.tuyaPending.stage=='settling'
    driver.tuyaTimedOut(jobs.tuyaTimedOut.data)
    driver.verifyTuya(jobs.verifyTuya.data)
    assert !state.tuyaPending && events.commsError=='true' && sent.size()==3
}
test('A failed final reconnect never replays the control') {
    slowRelay()
    int priorCount=sent.size()
    throwConnect=true
    driver.verifyTuya(jobs.verifyTuya.data)
    assert sent.size()==priorCount && events.commsError=='true' && !state.tuyaPending
}
test('Cancelled watchdogs cannot abort a later stage or a completed transaction') {
    fresh()
    Map read = jobs.tuyaTimedOut.data
    finishRead()
    assert !jobs.tuyaTimedOut
    driver.tuyaTimedOut(read)
    assert !state.tuyaPending && events.commsError == 'false'
    driver.on()
    Map control = jobs.tuyaTimedOut.data
    driver.parse(response(state.tuyaPending.seq,7))
    assert state.tuyaPending.stage == 'query'
    driver.tuyaTimedOut(control)
    assert state.tuyaPending.stage == 'query' && events.commsError == 'false'
}
test('Delayed verification succeeds once and stale jobs cannot replay writes') {
    fresh();finishRead();driver.on();driver.parse(response(state.tuyaPending.seq,7));finishRead()
    Map token=jobs.verifyTuya.data
    driver.verifyTuya(token);driver.verifyTuya(token)
    driver.parse(response(state.tuyaPending.seq,10,['1':true]))
    assert events.switch=='on' && !state.tuyaPending
    driver.off();driver.verifyTuya(token)
    assert sent.size()==5 && state.tuyaPending.stage=='control'
}
test('Watchdogs drop work without replay and ignore obsolete timeout tokens') {
    fresh();Map old=jobs.tuyaTimedOut.data;finishRead();driver.on();driver.off()
    driver.tuyaTimedOut(old);assert state.tuyaPending
    int sentCount=sent.size();driver.tuyaTimedOut(jobs.tuyaTimedOut.data)
    assert sent.size()==sentCount && events.commsError=='true' && state.tuyaQueue.empty
}
test('Unsolicited status reports update state but unrelated responses cannot finish requests') {
    fresh();driver.parse(response(99,10,['1':true]));assert state.tuyaPending
    driver.parse(response(0,8,['1':true,'2':620],0,true))
    assert state.tuyaPending==null && events.switch=='on'
}
test('Queue bounds, refresh coalescing, and level zero off semantics') {
    fresh();20.times{driver.refresh()};assert sent.size()==1 && state.tuyaQueue.empty
    driver.setLevel(0);assert state.tuyaQueue.last().dps==['1':false]
    20.times{driver.on()};assert state.tuyaQueue.size()==16
}
test('Invalid configuration performs no network requests or key disclosure') {
    settings.host='http://192.0.2.1';fresh();assert sent.empty && events.commsError=='true';settings.host='192.0.2.2'
    settings.localKey='bad';fresh();assert sent.empty && events.commsError=='true';settings.localKey=v.key
}
test('Secrets never enter logs/events, even on crypto and transport errors') {
    fresh();finishRead();throwSend=true;driver.on()
    driver.parse('payload:!!!!')
    assert !logs.any{it.contains(v.key)} && !events.containsKey('localKey')
    String source=new File('drivers/tuya/tuya-lan.groovy').text
    assert !source.contains('attribute "localKey"') && !source.contains('LOG.exception')
    assert !source.contains('System.arraycopy') && !source.contains('instanceof byte[]') && !source.contains('as byte[]')
}
test('Binary TCP opens once per transaction and closes after confirmed read') {
    fresh();assert state.tuyaSocketOpen && socketOps.count('connect')==1
    finishRead();assert !state.tuyaSocketOpen && socketOps.last()=='close'
    driver.on();int connects=socketOps.count('connect')
    serialized();driver.parse(response(state.tuyaPending.seq,7))
    assert state.tuyaSocketOpen && socketOps.count('connect')==connects
    driver.parse(response(state.tuyaPending.seq,10,['1':true,'2':620]))
    assert !state.tuyaSocketOpen && events.commsError=='false'
}
test('Connection failures close the socket without sending or replaying') {
    fresh();finishRead();int before=sent.size();throwConnect=true;driver.on()
    assert sent.size()==before && state.tuyaPending==null && !state.tuyaSocketOpen
    assert events.commsError=='true' && !logs.any{it.contains(v.key)}
}
test('Uncorrelated socket callbacks cannot abort a newer transaction') {
    fresh();Map pending=new LinkedHashMap(state.tuyaPending)
    driver.socketStatus('receive error: secret '+v.key)
    assert state.tuyaPending==pending && !logs.any{it.contains(v.key)}
    driver.tuyaTimedOut(jobs.tuyaTimedOut.data)
    assert !state.tuyaSocketOpen && events.commsError=='true'
}
test('Initialize and uninstall close sockets and remove temporary diagnostics') {
    fresh();state.tuyaDiagnosticPacket='encrypted fixture';state.tuyaDiagnostic=[:];state.tuyaDiagnosticTransport='raw'
    driver.initialize()
    assert !state.containsKey('tuyaDiagnosticPacket') && !state.containsKey('tuyaDiagnosticTransport')
    assert state.tuyaSocketOpen
    driver.uninstalled();assert !state.tuyaSocketOpen && jobs.isEmpty()
}
test('A push bundled with an ACK and a partial push cannot fail a pending level read') {
    fresh(); finishRead(); driver.setLevel(45)
    driver.parse(response(state.tuyaPending.seq,7) + response(0,8,['1':false]))
    assert state.tuyaPending.stage == 'query' && events.commsError == 'false'
    driver.parse(response(0,8,['1':true]))
    assert state.tuyaPending && events.switch == 'on'
    driver.parse(response(state.tuyaPending.seq,10,['1':true,'2':450]))
    assert !state.tuyaPending && events.level == 45 && events.commsError == 'false'
}
test('Late query replies cannot overwrite state or complete a new request') {
    fresh(); finishRead(); driver.refresh(); published.clear()
    driver.parse(response(state.tuyaPending.seq-1,10,['1':true]))
    assert state.tuyaPending && events.switch == 'off'
    finishRead()
    assert published.empty && !jobs.drainTuyaQueue
}
test('Invalid brightness cannot partially publish a switch change') {
    fresh(); finishRead(); driver.refresh()
    driver.parse(response(state.tuyaPending.seq,10,['1':true,'2':1001]))
    assert events.switch == 'off' && events.commsError == 'true'
}
test('Repeated read failures slow polling, but manual recovery restores the preference') {
    fresh()
    clock=1522000L // Device 80's slot, 22 seconds into the minute.
    8.times { driver.tuyaTimedOut(jobs.tuyaTimedOut.data); driver.poll() }
    assert jobs.poll.delay==900 && data.pollRefresh=='60'
    driver.tuyaTimedOut(jobs.tuyaTimedOut.data)
    driver.refresh(); finishRead()
    assert jobs.poll.delay==60 && !state.pollFailures && events.commsError=='false'
}
println 'Offline tests passed: '+count
