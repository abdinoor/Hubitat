#!/usr/bin/env groovy
// Independent of a live hub. Values here are in Hubitat's parsed byte order.
def driver = new GroovyShell().parse(new File('drivers/aqara/aqara-p1.groovy'))
Map state=[:], attributes=[:], settings=[motionResetTimer:30], jobs=[:], frame=[:]
List actions=[]
long clock=1000000L
String model='lumi.motion.ac02'
driver.binding=new Binding([metadata:{Closure c->},state:state,settings:settings,now:{->clock},
    device:[currentValue:{name->attributes[name]},getDataValue:{k->model}],
    sendEvent:{e->actions<<e.name;attributes[e.name]=e.value},
    unschedule:{->jobs.clear()},
    runIn:{time,handler,options=[:] -> actions<<handler;jobs[handler]=[ms:time*1000,data:options.data]},
    runInMillis:{time,handler,options->jobs[handler]=[ms:time,data:options.data]},
    zigbee:[parseDescriptionAsMap:{s->if(s=='bad')throw new IOException();frame},
        readAttribute:{a,b,c,d->[[read:b]]},
        writeAttribute:{a,b,c,d,e,f->assert a==0xFCC0 && e.mfgCode==0x115F && c==0x20;[[write:b,value:d]]}]])
driver.run()
def report={id,kind,value,other=[:] ->
    frame=[endpoint:'01',cluster:'FCC0',command:'0A',attrId:id,encoding:kind,value:value]+other
    driver.parse('report')
}
def motion={-> report('0112','23','00010071')}
def heartbeat={-> report('00F7','41','0121B30B03280D042100000521010008210A010A2102BC0C20011320001420006410006521070069201E6A20026B2000')}
driver.installed()
assert attributes.motion=='inactive' && jobs.checkHealth.ms==3600000
heartbeat()
assert attributes.battery==99 && attributes.batteryVoltage==2.995 && attributes.illuminance==7
assert attributes.retriggerSeconds==30 && attributes.motionIndicator=='disabled' && attributes.motionSensitivity=='medium'
assert attributes.motion=='inactive' && attributes.healthStatus=='online'
actions.clear(); heartbeat();assert actions.empty
motion()
assert actions.take(3)==['motion','clearMotion','illuminance']
assert attributes.motion=='active' && attributes.illuminance==113 && jobs.clearMotion.ms==30000
Map old=jobs.clearMotion.data
clock+=25000;motion()
assert actions.count('clearMotion')==1
clock+=5000;driver.clearMotion(old)
assert jobs.clearMotion.ms==25000
driver.clearMotion(old)
assert attributes.motion=='active'
driver.initialize()
assert jobs.clearMotion.ms==25000
clock+=24999;driver.clearMotion(jobs.clearMotion.data)
assert jobs.clearMotion.ms==1 && attributes.motion=='active'
clock++;driver.clearMotion(jobs.clearMotion.data)
assert attributes.motion=='inactive'
actions.clear()
driver.parse('bad')
['00000071','FFFF0071','FFFF','z0123456','',null].each { report('0112','23',it) }
[[endpoint:'02'],[cluster:'0000'],[command:'04'],[encoding:'21']].each { report('0112','23','00010071',it) }
['0121','0121000B6521','0121000B65FF00','0','gg'].each { report('00F7','41',it) }
assert actions.empty && attributes.battery==99
report('00F7','41','65210000')
assert attributes.illuminance==0 && attributes.motion=='inactive'
report('0112','23','0001FFFF')
assert attributes.motion=='active' && attributes.illuminance==0
clock+=10800000L;driver.checkHealth()
assert attributes.healthStatus=='offline' && attributes.motion=='inactive'
heartbeat();assert attributes.healthStatus=='online'
report('010C','20','03',[command:'01']);assert attributes.motionSensitivity=='high'
settings.putAll([motionRetriggerInterval:45,motionSensitivity:'1',motionLED:'1'])
def cmds=driver.configure()
assert cmds.take(3)*.write==[0x102,0x10C,0x152] && cmds.take(3)*.value==[45,1,1]
assert cmds.drop(3)==driver.refresh() && attributes.motionSensitivity=='high'
settings.motionRetriggerInterval=0;assert driver.configure()==[]
model='other';assert driver.refresh()==[]
println 'PASS P1 motion-first delivery, reset, restart, malformed frames, heartbeat, health and configuration'
