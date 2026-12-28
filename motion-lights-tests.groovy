#!/usr/bin/env groovy
def rule = new GroovyShell().parse(new File('Motion-Lights.groovy'))
Map state=[:], location=[mode:'Day'], settings=[:], power=[:], motion=[:], job=[:]
List sent=[], subscriptions=[], warnings=[]
long clock=100000L
def sensor={ id -> [id:id, currentValue:{ key -> motion[id] ?: 'inactive' }] }
def light={ id -> [id:id, displayName:id, currentValue:{ key -> key=='switch' ? (power[id] ?: 'off') : 65 },
    on:{->sent<<[id,'on']},off:{->sent<<[id,'off']},setLevel:{n->sent<<[id,n]}] }
rule.binding=new Binding([settings:settings,location:location,state:state,app:[updateLabel:{s->}],
    now:{->clock},definition:{Map m->},preferences:{Closure c->},log:[warn:{s->warnings<<s}],
    subscribe:{d,e,h->subscriptions<<e},unsubscribe:{->subscriptions.clear()},
    runIn:{delay,name,opts->assert name=='expireRoom' && opts.overwrite; job=[delay:delay,data:opts.data]},
    unschedule:{->job=[:]}])
rule.run()
def reset={ opts ->
    sent.clear();motion.clear();power.clear();settings.clear()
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
println 'PASS motion, multi-sensor occupancy, timers, manual controls, levels and error isolation'
