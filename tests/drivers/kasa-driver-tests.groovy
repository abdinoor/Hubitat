#!/usr/bin/env groovy
// Offline Hubitat stubs. No device traffic.
import groovy.json.JsonOutput
import groovy.json.JsonSlurper

def loader = new GroovyClassLoader()
loader.parseClass('''
package hubitat.device
enum Protocol { LAN }
class HubAction {
    enum Type { LAN_TYPE_UDPCLIENT }
    enum Encoding { HEX_STRING }
    String message
    Map options
    HubAction(String text, Protocol protocol, Map params) { message = text; options = params }
}
''')
def driver = new GroovyShell(loader).parse(new File('drivers/kasa/kasa-lan.groovy'))
Map state = [:], settings = [manualIp:'192.0.2.2', pollRefresh:60], jobs = [:], events = [:]
Map data = [deviceIP:'192.0.2.1']
List sent = [], published = []
Map watchdog=[:]
List cancellations=[]
boolean failSend = false
long clock = 103000L
driver.binding = new Binding([
    state:state, settings:settings, metadata:{ Closure c -> },
    now:{-> clock}, device:[id:107,displayName:'Fixture', currentValue:{ k -> events[k] }],
    getDataValue:{ k -> data[k] }, updateDataValue:{ k,v -> data[k]=v },
    runIn:{ delay,name,opts=[:] -> jobs[name]=delay*1000; if(name=="statusTimedOut")watchdog=opts.data }, runInMillis:{ delay,name -> jobs[name]=delay },
    unschedule:{ String name=null -> if (name) { cancellations << name; jobs.remove(name) } else jobs.clear() }, parseLanMessage:{ m -> m },
    sendHubCommand:{ action -> sent << action; if (failSend) throw new IOException() },
    sendEvent:{ e -> published << e.name; events[e.name]=e.value },
    log:[warn:{ s -> }, info:{ s -> }, debug:{ s -> }]
])
driver.run()
// Independent fixture codec for both directions.
def encode = { String s ->
    int key = 171
    s.getBytes('UTF-8').collect { b -> String.format('%02x', key ^= (b & 255)) }.join()
}
def command = { ->
    byte[] wire = sent.last().message.decodeHex()
    for (int i=wire.length-1; i>=0; i--) wire[i] ^= (i ? wire[i-1] : 171)
    new JsonSlurper().parseText(new String(wire,'UTF-8'))
}
def reply = { Map m -> driver.parseUdp([type:'LAN_TYPE_UDPCLIENT',payload:encode(JsonOutput.toJson(m))]) }
def report = { Map m -> reply([system:[get_sysinfo:m]]) }
int checks = 0
def test = { String title, Closure body -> body(); checks++; println 'PASS '+title }

test('Bulk decoding preserves UTF-8, leading zeros and sign padding') {
    ['abc','éclair','🌙','\u0000\u0000x','\u0000',' '+('a'*4096)].each { value ->
        assert driver.inputXOR(encode(value))==value
    }
}
test('First refresh uses the saved address and preserves the poll interval') {
    driver.installed(); assert jobs.initialize == 1000
    driver.updated()
    assert sent.size()==1 && sent.last().options.destinationAddress=='192.0.2.2:9999'
    assert sent.last().options.callback=='parseUdp' && jobs.poll==60000
    assert command()==[system:[get_sysinfo:[:]]]
}
test('Hub startup restores polling without replaying a reboot preference') {
    settings.rebootDev=true; jobs.clear(); driver.initialize()
    assert jobs.poll==60000 && command()==[system:[get_sysinfo:[:]]]
    settings.rebootDev=false
}
test('Unchanged reports generate no duplicate events') {
    report([relay_state:1, brightness:70])
    assert events.switch=='on' && events.level==70 && events.commsError=='false'
    published.clear(); report([relay_state:1, brightness:70])
    assert published.empty
}
test('Zero level sends off and waits for confirmed status') {
    driver.setLevel(0)
    assert command().system.set_relay_state.state==0 && events.switch=='on'
    assert jobs.refresh==100
    int before=sent.size()
    reply([system:[set_relay_state:[err_code:0]]])
    assert sent.size()==before
    jobs.remove('refresh'); driver.refresh()
    assert command().system.get_sysinfo==[:] && events.switch=='on'
    report([relay_state:0, brightness:70])
    assert events.switch=='off' && events.level==70
}
test('Lost ACK still triggers a read and a missing status times out without replay') {
    driver.on()
    assert jobs.remove('refresh')==100
    driver.refresh()
    assert jobs.statusTimedOut==10000 && command().system.get_sysinfo==[:]
    int before=sent.size(); driver.statusTimedOut(watchdog)
    assert events.commsError=='true' && events.switch=='off' && sent.size()==before
    report([relay_state:0])
    assert events.commsError=='false' && !state.awaitingStatus
}
test('Completed and superseded watchdogs do not flag communication errors') {
    driver.refresh(); Map old=watchdog
    driver.refresh(); driver.statusTimedOut(old)
    assert state.awaitingStatus && events.commsError=='false'
    report([relay_state:0]); driver.statusTimedOut(watchdog)
    assert !state.awaitingStatus && events.commsError=='false'
}
test('Only valid sysinfo cancels a pending watchdog and leaves other jobs alone') {
    driver.refresh()
    driver.setLevel(52)
    Map otherJobs = jobs.findAll { k,v -> k != 'statusTimedOut' }
    cancellations.clear()
    reply([system:[set_relay_state:[err_code:0]]])
    report([relay_state:2])
    assert jobs.statusTimedOut == 10000 && state.awaitingStatus && cancellations.empty
    report([relay_state:1,brightness:52])
    assert jobs == otherJobs && !state.awaitingStatus && cancellations == ['statusTimedOut']
    report([relay_state:1,brightness:52])
    assert cancellations.size() == 1
    report([relay_state:0,brightness:52])
}
test('Dimming waits until after the transition for a status read') {
    driver.setLevel(140,500)
    assert command()['smartlife.iot.dimmer'].set_dimmer_transition==[brightness:100,duration:500]
    assert jobs.refresh==600 && events.switch=='off'
    driver.refresh(); report([relay_state:1,brightness:100])
    assert events.switch=='on' && events.level==100
}
test('Early stale dimmer status gets one extra read and no write replay') {
    driver.setLevel(62)
    assert jobs.remove('refresh') == 200
    report([relay_state:0,brightness:20])
    assert state.verification && !jobs.refresh
    clock += 201
    driver.refresh()
    int count = sent.size()
    report([relay_state:1,brightness:20])
    assert jobs.remove('refresh') == 250 && events.level == 20
    clock += 251
    report([relay_state:1,brightness:20])
    assert !jobs.refresh && !state.verification && sent.size() == count
}
test('A newer relay command replaces the pending dimmer target') {
    driver.setLevel(50,500)
    driver.off()
    assert jobs.remove('refresh') == 100
    clock += 101
    report([relay_state:0,brightness:20])
    assert !jobs.refresh && !state.verification
    driver.on()
    clock += 101
    jobs.remove('refresh')
    report([relay_state:1])
    assert !jobs.refresh && !state.verification
}
test('A failed write never replays or reports success') {
    failSend=true; int before=sent.size(); driver.off(); failSend=false
    assert sent.size()==before+1 && events.commsError=='true' && events.switch=='on'
    report([relay_state:1]); assert events.commsError=='false'
}
test('Malformed packets, rejected commands and incomplete reports cannot imply off') {
    [[type:'timeout'],[type:'LAN_TYPE_UDPCLIENT',payload:'abc'],[type:'LAN_TYPE_UDPCLIENT',payload:'00']].each {
        driver.parseUdp(it); assert events.commsError=='true'; report([relay_state:1])
    }
    reply([system:[set_relay_state:[err_code:-1]]])
    assert events.commsError=='true'
    report([relay_state:0,brightness:101]); report([err_code:0])
    assert events.switch=='on' && events.commsError=='true'
}
test('Multi-outlet status accepts short and full IDs and rejects missing children') {
    data.plugNo='01'; data.plugId='fixture01'; driver.updated(); driver.off()
    assert command().context.child_ids==['fixture01']
    report([children:[[id:'02',state:0]]])
    assert events.commsError=='true' && events.switch=='on'
    report([children:[[id:'01',state:0]]]); assert events.switch=='off'
    report([children:[[id:'fixture01',state:1]]]); assert events.switch=='on'
    data.remove('plugId'); driver.on(); assert command().context.child_ids==['01']
    data.remove('plugNo')
}
test('Complete long UDP replies retain fields after the first kilobyte') {
    report([alias:'x'*1200,relay_state:0,brightness:42])
    assert events.switch=='off' && events.level==42 && events.commsError=='false'
}
test('Bad addresses never receive a refresh and bad poll intervals fall back safely') {
    settings.manualIp='192.0.2.256'; int before=sent.size(); driver.updated(); driver.on()
    assert sent.size()==before && events.commsError=='true'
    settings.manualIp=''; settings.pollRefresh=-1; driver.updated()
    assert jobs.poll==300000 && sent.last().options.destinationAddress=='192.0.2.2:9999'
}
test('Repeated timeouts back off, successful status restores normal polling') {
    settings.pollRefresh=300; driver.updated()
    2.times { driver.statusTimedOut(watchdog); driver.poll() }
    assert jobs.poll==600000
    driver.statusTimedOut(watchdog); driver.poll()
    assert jobs.poll==900000 && data.pollRefresh=='300'
    driver.refresh(); report([relay_state:1])
    assert jobs.poll==300000 && events.commsError=='false' && !state.pollFailures
    settings.pollRefresh=1800; driver.updated()
    3.times { driver.statusTimedOut(watchdog); driver.poll() }
    assert jobs.poll==1800000
}
test('Only confirmed writes cover a scheduled poll and rapid reversals always transmit') {
    settings.pollRefresh=300; driver.updated(); report([relay_state:0])
    int start=sent.size()
    driver.off(); assert sent.size()==start
    driver.poll(); assert sent.size()==start+1
    report([relay_state:0])
    driver.setLevel(50); clock+=201; driver.refresh(); report([relay_state:1,brightness:50])
    int count=sent.size()
    driver.on(); driver.setLevel(50); driver.poll()
    assert sent.size()==count && jobs.poll
    driver.off(); driver.on()
    assert sent.size()==count+2
    clock+=101; report([relay_state:1])
    driver.setLevel(50); assert sent.size()==count+3
}
test('Outdoor redundant off checks the relay and skips only a verified off') {
    settings.checkBeforeOff=true; driver.updated(); report([relay_state:0])
    clock+=5000; int start=sent.size()
    driver.off(); assert command()==[system:[get_sysinfo:[:]]]
    Map stale=[serial:state.offCheck]
    report([relay_state:0]);driver.offCheckExpired(stale)
    assert sent.size()==start+1 && !jobs.offCheckExpired
    clock+=5000;driver.off();report([relay_state:1])
    assert command().system.set_relay_state.state==0
}
test('Outdoor missing read sends one off and reversals invalidate delayed work') {
    driver.updated();report([relay_state:0]);clock+=5000;driver.off()
    Map token=[serial:state.offCheck];assert token.serial
    int start=sent.size()
    driver.offCheckExpired(token);driver.offCheckExpired(token)
    assert sent.size()==start+1 && command().system.set_relay_state.state==0
    driver.updated();report([relay_state:0]);clock+=5000;driver.off()
    token=[serial:state.offCheck];driver.on();start=sent.size()
    driver.offCheckExpired(token);report([relay_state:1])
    assert sent.size()==start && !state.offCheck
    driver.updated();report([relay_state:0]);clock+=5000;driver.off()
    token=[serial:state.offCheck];driver.setLevel(50);start=sent.size()
    driver.offCheckExpired(token);assert sent.size()==start && !state.offCheck
}
println 'Offline tests passed: '+checks
