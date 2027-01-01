#!/usr/bin/env groovy
def rule = new GroovyShell().parse(new File('apps/motion-lights.groovy'))
Map state=[:], location=[mode:'Day'], settings=[:], power=[:], motion=[:], job=[:], backup=[:]
List sent=[], subscriptions=[], warnings=[]
long clock=100000L
def sensor={ id -> [id:id, currentValue:{ key -> motion[id] ?: 'inactive' }] }
def light={ id -> [id:id, displayName:id, currentState:{ k -> [date:new Date(clock)] }, currentValue:{ key -> key=='switch' ? (power[id] ?: 'off') : key=='commsError' ? 'false' : 65 },
    on:{->sent<<[id,'on']},off:{->sent<<[id,'off']},setLevel:{n->sent<<[id,n]}] }
rule.binding=new Binding([settings:settings,location:location,state:state,app:[updateLabel:{s->}],
    now:{->clock},definition:{Map m->},preferences:{Closure c->},log:[warn:{s->warnings<<s}],
    subscribe:{d,e,h,opts=[:]->subscriptions<<e},unsubscribe:{->subscriptions.clear()},
    runIn:{delay,name,opts->
        assert name in ['expireRoom','expireBackup'] && opts.overwrite
        if (name=='expireRoom') job=[delay:delay,data:opts.data]
        else backup=[delay:delay,data:opts.data]
    },
    unschedule:{->job=[:];backup=[:]}])
rule.run()
def reset={ opts ->
    state.clear();sent.clear();motion.clear();power.clear();settings.clear()
    settings.putAll([sensors:[sensor('a'),sensor('b')],lights:[light('main')],minutes:8]+opts)
    rule.installed()
}
def move={ id,active ->
    clock+=100
    motion[id]=active?'active':'inactive'
    rule.motionChanged([deviceId:id,value:motion[id]])
}
reset([manual:true,lights:[light('stairs'),light('main')],firstLight:light('main')])
move('a',true); move('b',true)
assert sent==[['main','on'],['stairs','on']]
['main','stairs'].each { id -> power[id]='on'; rule.onReported([deviceId:id]) }
assert sent.size()==2 && job.isEmpty()
move('a',false);assert job.isEmpty()
move('b',false);assert job.delay==480
Map old=job.data
move('b',true);rule.expireRoom(old);assert sent.size()==2
move('b',false);rule.expireRoom(old);assert sent.size()==2
rule.expireRoom(job.data);assert sent.takeRight(2)==[['stairs','off'],['main','off']]
reset([manual:true,lights:[light('stairs'),light('main')]])
power.main='on';rule.onReported([deviceId:'main'])
assert sent==[['stairs','on']] && job.delay==480
power.stairs='on'; rule.onReported([deviceId:'stairs']);assert sent.size()==1
power.clear();rule.offReported([deviceId:'stairs']);rule.expireRoom(job.data);assert sent.size()==1
reset([manual:true])
power.main='on';rule.onReported([deviceId:'main']);assert sent.empty && job.delay==480
reset([:])
move('a',true);power.main='on';move('a',false);rule.expireRoom(job.data)
move('a',true);power.clear();rule.offReported([deviceId:'main'])
assert sent==[['main','on'],['main','off'],['main','on']] && state.managed
reset([day:62,evening:33,dayMinutes:4,respectManual:true])
assert !subscriptions.contains('switch.on')
power.main='on';move('a',true);move('a',false);assert sent.empty && job.isEmpty()
power.clear();move('a',true);move('a',false);assert sent==[['main',62]] && job.delay==240
location.mode='Evening';reset([day:100,evening:70,minutes:5])
move('a',true);move('a',false);assert sent==[['main',70]] && job.delay==300
location.mode='Night';reset([day:62,evening:33]);move('a',true);move('a',false)
assert sent.empty && job.isEmpty()
reset([lights:[light('bad')+[on:{->throw new IOException()}],light('main')]])
move('a',true);assert warnings.size()==1 && sent==[['main','on']]
assert backup.isEmpty()
def powder = [day:62,evening:33,dayMinutes:4,minutes:8,respectManual:true,backupMinutes:15]
['Day':240,'Evening':480].each { mode, seconds ->
    location.mode=mode;reset(powder)
    move('a',true);power.main='on';rule.backupOn([deviceId:'main'])
    move('a',false)
    assert job.delay==seconds && backup.delay==900
    assert sent==[['main',mode=='Day'?62:33]]
    rule.expireRoom(job.data)
    power.main='off';rule.offReported([deviceId:'main'])
    rule.expireBackup(backup.data)
    assert sent.size()==2 && sent.last()==['main','off']
}
location.mode='Day';reset(powder)
power.main='on';rule.backupOn([deviceId:'main'])
Map manualBackup=backup.data
move('a',true);rule.expireBackup(manualBackup)
assert sent.empty && job.isEmpty() && backup.data.deadline==clock+900000
clock+=900000
rule.expireBackup(backup.data)
assert sent==[['main','off']] && motion.a=='active'
location.mode='Night';reset(powder)
power.main='on';rule.backupOn([deviceId:'main'])
assert job.isEmpty() && backup.delay==900
clock+=900000
rule.expireBackup(backup.data)
assert sent==[['main','off']]

def bath = [day:100,evening:70,minutes:5,backupMinutes:15,offOnly:[light('shower')]]
location.mode='Day';reset(bath)
move('a',true); assert sent==[['main',100]]
power.main='on';power.shower='on';move('a',false)
assert job.delay==300 && backup.delay==900 && backup.data.deadline-job.data.deadline==600000L
long firstDeadline = job.data.deadline
move('a',false)
assert job.data.deadline == firstDeadline && backup.data.deadline == clock+900000
rule.expireRoom(job.data)
assert sent==[['main',100],['main','off']]
power.main='off';rule.offReported([deviceId:'main'])
assert !state.managed && state.backupDeadline
rule.expireBackup(backup.data);rule.expireBackup(backup.data)
assert sent==[['main',100],['main','off'],['shower','off']]

location.mode='Evening';reset(bath)
move('a',true);assert sent==[['main',70]]
move('a',false);Map first=job.data, fallback=backup.data
move('a',true);rule.expireRoom(first);rule.expireBackup(fallback)
assert sent==[['main',70]] && state.backupDeadline > fallback.deadline
move('a',false);rule.expireBackup(fallback)
assert state.backupDeadline && sent.size()==1
rule.expireRoom(job.data);rule.expireBackup(backup.data)
assert sent.size()==1  // both already off

['Dawn','Night'].each { mode ->
    location.mode=mode;reset(bath)
    power.main='on';power.shower='on'
    move('a',true);move('b',true);move('a',false)
    assert backup.delay==900 && sent.empty
    move('b',false)
    assert job.isEmpty() && backup.delay==900 && sent.empty
    rule.expireBackup(backup.data)
    assert sent==[['main','off'],['shower','off']]
}
reset(bath)
assert subscriptions.count('switch.on') == 2
power.main='on';rule.backupOn([deviceId:'main'])
assert job.isEmpty() && backup.delay==900 && sent.empty
fallback=backup.data
clock+=840000
power.shower='on';rule.backupOn([deviceId:'shower'])
rule.expireBackup(fallback)
assert sent.empty && backup.data.deadline==clock+900000
clock+=900000
rule.expireBackup(backup.data)
assert sent==[['main','off'],['shower','off']]

location.mode='Day';reset(bath)
move('a',true);power.main='on';power.shower='on'
fallback=backup.data
clock+=600000
rule.motionChanged([deviceId:'a',value:'active'])
rule.expireBackup(fallback)
assert sent==[['main',100]] && job.isEmpty() && backup.data.deadline==clock+900000
clock+=900000
rule.expireBackup(backup.data)
assert motion.a=='active' && sent==[['main',100],['main','off'],['shower','off']]
location.mode='Night'
reset(bath);move('a',true);move('a',false)
fallback=backup.data;clock+=60000
power.shower='on';rule.backupOn([deviceId:'shower'])
rule.expireBackup(fallback);assert sent.empty
rule.expireBackup(backup.data)
assert sent==[['shower','off']]
reset(bath);move('a',true);move('a',false)
fallback=backup.data;move('a',true);move('a',false)
power.shower='on';rule.expireBackup(fallback)
assert sent.empty
rule.updated();rule.expireBackup(fallback);assert sent.empty && state.backupDeadline > fallback.deadline

reset(bath+[offOnly:[light('main'),light('shower')]])
power.main='on';move('a',true);move('a',false)
rule.expireBackup(backup.data);assert sent==[['main','off']]
reset(bath+[lights:[light('main')+[off:{->throw new IOException()}]]])
power.main='on';power.shower='on';move('a',true);move('a',false)
rule.expireBackup(backup.data);assert sent==[['shower','off']] && warnings.size()==2
reset(bath+[offOnly:[light('shower')+[currentValue:{ k -> k=='switch'?'off':'true' }]]])
move('a',true);move('a',false);rule.expireBackup(backup.data)
assert sent==[['shower','off']]
println 'PASS motion, multi-sensor occupancy, separate all-mode shutoff, manual controls, levels, stale jobs and error isolation'

location.mode='Day'
reset([lights:[light('main')+[currentValue:{ k -> k=='switch'?'on':'true' }]],respectManual:true,day:62])
move('a',true);assert sent==[['main',62]]
reset([lights:[light('main')+[currentState:{ k -> [date:new Date(clock-4000)] }]]]);power.main='on';move('a',true)
assert sent==[['main','on']] // let the driver's confirmation window decide

reset([lights:[light('bad')+[currentValue:{ k -> throw new IOException() }],light('main')]])
move('a',true);assert sent==[['main','on']]
power.main='on';rule.offReported([deviceId:'bad']);assert state.managed

reset(bath);move('a',true);power.main='on'
clock+=900000;rule.expireBackup(backup.data)
move('a',true);power.main='off';rule.offReported([deviceId:'main'])
assert state.managed && sent==[['main',100],['main','off'],['main',100]]

reset([:]);move('a',true);power.main='on';move('a',false)
clock+=123400;rule.updated()
assert job.delay==357 && state.managed
clock+=400000;rule.updated();assert job.delay==1
rule.expireRoom(job.data);assert sent.last()==['main','off']
reset(bath);move('a',true);power.main='on';move('a',false)
clock+=120000;rule.updated()
assert job.delay==180 && backup.delay==780
settings.lights=[light('replacement')];rule.updated()
assert job.isEmpty() && backup.isEmpty()


[30,60].each { minutes ->
    reset([minutes:8,manual:true,backupMinutes:minutes])
    assert subscriptions.count('switch.on')==1
    power.main='on';rule.onReported([deviceId:'main'])
    assert backup.delay==60*minutes && job.delay==480
    Map original=backup.data
    move('a',true);move('b',true);move('a',false)
    rule.expireBackup(original);assert sent.empty && !state.deadline
    clock+=minutes*60000L
    rule.expireBackup(backup.data)
    assert sent==[['main','off']]
}
reset([minutes:8,backupMinutes:60])
power.main='on';rule.backupOn([deviceId:'main'])
assert job.isEmpty() && backup.delay==3600
