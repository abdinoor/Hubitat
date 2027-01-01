#!/usr/bin/env groovy
// Exercise the app with the hub transport and platform classes stubbed out.
String source = new File('apps/kasa-local.groovy').text
assert !source.contains('pauseExecution(')
assert !source.contains('log.trace response')
assert !source.readLines().any { it.trim() ==~ /log(Debug|Info|Warn|Trace)\(.*\$.*/ }
source = source.replace('import org.json.JSONObject','')
    .replace('new JSONObject(state.lastCmd)', '[:]')
    .replace('hubitat.helper.NetworkUtils.PingData pingData', 'def pingData')
    .replace('byte[] payloadByte = hubitat.helper.HexUtils.hexStringToByteArray(respData.payload.drop(32))','byte[] payloadByte = []')
int start=source.indexOf('private sendLanCmd(')
source=source.substring(0,start)+'''
private sendLanCmd(ip, port, cmdData, action, commsTo) { packets << [ip,port,action] }
'''+source.substring(source.indexOf('def parseLanData('))
def rule = new GroovyShell().parse(source)
Map state=[segArray:['192.168.1','192.168.2'],hostArray:[1,2],portArray:['9999','9999','8000']]
List jobs=[], packets=[], writes=[], logs=[]
long stamp=1000L
def child=[getDataValue:{ k -> k=='devicePort'?'9999':'192.168.1.1' },
           updateDataValue:{ k,v -> writes<<[k,v] }]
rule.binding=new Binding([state:state,now:{->stamp},debugLog:true,
    encUsername:'sensitive',encPassword:'sensitive',packets:packets,
    runIn:{delay,name,opts->jobs<<[delay,name,opts.data]},
    getChildDevice:{id-> if (id=='broken') throw new IOException();child},
    log:[warn:{s->logs<<s},debug:{s->logs<<s},info:{s->logs<<s}]])
rule.findDevices()
assert packets.size()==6 && jobs.size()==1
assert packets*.first().unique()==['192.168.1.1,192.168.1.2','192.168.2.1,192.168.2.2']
rule.findDevices();assert packets.size()==6
rule.finishDiscovery([until:stamp]);assert state.scanUntil
rule.metaClass.parseLanData = { reply ->
    if (reply.bad) throw new IOException()
    [cmdResp:[mac:'00:11:22:33:44:55',model:'HS100',alias:'sensitive'],ip:'192.168.1.1',port:9999]
}
rule.getLanData([[bad:true],[bad:false]])
assert state.devices['001122334455'].ip=='192.168.1.1'
state.devices=[bad:[ip:'CLOUD'],nullIp:[ip:null],empty:[ip:''],invalid:[ip:'300.1.2.3'],
               broken:[ip:'192.168.1.2'],same:[ip:'192.168.1.1',port:9999],
               good:[ip:'192.168.1.2',port:9999]]
rule.finishDiscovery(jobs[0][2])
assert writes==[['deviceIP','192.168.1.2']] && !state.scanUntil
assert !logs.toString().contains('sensitive')
println 'PASS bounded Kasa discovery, refresh coalescing, stale jobs, isolated child updates and safe logging'
