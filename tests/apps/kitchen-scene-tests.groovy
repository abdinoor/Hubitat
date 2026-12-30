#!/usr/bin/env groovy
// Kitchen presets and button gestures, with device names standing in for IDs.
def app = new GroovyShell().parse(new File(args.length ? args[0] : 'apps/kitchen-scene-buttons.groovy'))
Map brightness=[:], calls=[:], power=[:], state=[:], location=[mode:'Night']
List subscriptions=[], warnings=[], writes=[]
def dimmer = { String name ->
    [id:name,displayName:name,currentValue:{ k -> k=='level' ? brightness[name] : (power[name] ?: 'off') },
     off:{ -> writes<<name; calls[name]=0 }, setLevel:{ int level -> writes<<name; calls[name]=level }]
}
Map settings=[enabled:false,paddles:['a','b'],accent:['island','sink','under'].collect(dimmer),
              counter:dimmer('counter'),middle:dimmer('middle'),hall:dimmer('hall'),mudroom:dimmer('mudroom')]
long clock=10000000L
List jobs=[]
app.binding=new Binding([settings:settings,atomicState:state,location:location,now:{-> ++clock},
    unschedule:{-> jobs.clear()},runInMillis:{ ms,handler,opts ->
        assert !opts.overwrite && handler=='sendGroup'
        jobs<<opts.data
    },log:[warn:{s->warnings<<s},error:{s->warnings<<s}],
    definition:{ Map d -> },preferences:{ Closure c -> },unsubscribe:{->subscriptions.clear()},
    subscribe:{ devices,event,handler,opts=[:] -> subscriptions<<event }])
def flush = { -> jobs.reverseEach { job -> app.sendGroup(job) }; jobs.clear() }
app.run()
app.installed()
assert subscriptions.empty && calls.isEmpty()
settings.enabled=true; app.updated()
assert subscriptions==['pushed','doubleTapped','mode','switch.off'] && !state.active
app.modeChanged([value:'Day']); flush()
assert calls.isEmpty()
// Optional comparison mode accepts an older or current app source path.
if (args.length) {
    state.active=true
    settings.accent.each { light ->
        light.currentValue={ k -> [switch:'on',level:64,commsError:'false'][k] }
        light.currentState={ k -> [date:new Date(clock-500L)] }
    }
    1000.times {
        clock+=86400L
        calls.clear()
        app.modeChanged([value:'Day']); flush()
        assert calls.counter==64 && calls.middle==64 && calls.hall==64 && calls.mudroom==64
    }
    println "1000 simulated Day scenes, ${writes.size()} fixture calls"
    return
}
def expected = [Dawn:[8,8,8,8,8,0,0],Day:[64,64,64,64,64,64,64],Evening:[32,32,32,0,0,32,30],Night:[2,2,2,2,0,0,null]]
def order=['island','sink','under','counter','middle','hall','mudroom']
expected.each { mode, levels ->
    location.mode=mode; calls.clear(); writes.clear(); app.pressed([value:'1'])
    assert writes.count('island')==1 && jobs.size()==2
    flush(); assert writes.size()==calls.size()
    assert order.collect { calls[it] } == levels
    assert calls.size()==levels.count { it!=null }
    assert state.active
    calls.clear(); writes.clear(); app.pressed([value:'2']); flush()
    assert writes.size()==7
    assert calls.size()==7 && calls.values().every { it==0 } && !state.active
    app.turnedOff([:])
}
calls.clear(); app.pressed([value:'3']); assert calls.isEmpty()
app.pressed([value:'1']); flush(); power.sink='on'; app.turnedOff([:])
assert state.active
app.modeChanged([value:'Day']); flush(); assert calls.values().every { it==64 }
power.sink='off'; app.turnedOff([:]); assert !state.active
app.pressed([value:'1']); app.pressed([value:'2']); flush()
assert calls.size()==7 && calls.values().every { it==0 }
calls.clear(); app.pressed([value:'1']); calls.clear(); clock+=6000L; flush(); assert calls.isEmpty()
power.putAll([island:'on',under:'on',middle:'on',mudroom:'on',hall:'on'])
brightness.putAll([island:92,under:2,middle:65,mudroom:30,sink:20])
app.adjust([value:'1']); assert jobs*.group==['counter']; flush(); assert calls==[island:100,under:22,middle:85]
calls.clear(); app.adjust([value:'2']); flush(); assert calls==[island:72,under:1,middle:45]
calls.clear(); app.adjust([value:'3']); flush(); assert calls.isEmpty()
// Apply simulated LAN reports after each gesture. Both paddles share the preset.
def report = { ->
    calls.each { name, value ->
        power[name] = value ? 'on' : 'off'
        if (value) brightness[name] = value
    }
}
def press = { button, paddle ->
    calls.clear()
    app.pressed([value:button,deviceId:paddle])
    flush()
    report()
}
power.clear(); brightness.clear(); app.turnedOff([:])
press('2','a'); assert calls.isEmpty()
press('1','a'); assert state.preset=='Night' && calls.island==2
press('1','b'); assert state.preset=='Dawn' && calls.middle==8
press('1','a'); assert state.preset=='Evening'
assert order.collect { calls[it] } == [32,32,32,32,32,32,30]
calls.clear(); app.adjust([value:'1']); flush(); report()
assert state.preset=='Evening' && calls.counter==52 && !calls.containsKey('mudroom')
brightness.sink=87
press('1','b'); assert state.preset=='Day' && calls.sink==87 && calls.counter==64
press('1','a')
assert state.preset=='Full' && calls.size()==7 && calls.values().every { it==100 }
def fullState = state.clone()
calls.clear(); writes.clear()
app.pressed([value:'1',deviceId:'b'])
app.adjust([value:'1',deviceId:'a'])
assert jobs.empty && writes.empty && state==fullState
app.adjust([value:'2']); flush(); report()
assert calls.size()==6 && calls.values().every { it==80 } && brightness.mudroom==100
press('1','b')
assert state.preset=='Full' && brightness.values().every { it==100 }
brightness.sink=80
calls.clear(); app.adjust([value:'1']); flush(); report()
assert calls==[sink:100]
assert location.mode=='Night'
// Down followed by immediate Up must ignore stale Full reports.
app.pressed([value:'2']); calls.clear(); app.pressed([value:'1']); flush(); report()
assert state.preset=='Night' && calls.island==2 && calls.middle==0 && calls.mudroom==0
press('2','a'); assert !state.active && !state.preset && power.values().every { it=='off' }
press('1','b'); assert calls.island==2
press('1','a')
location.mode='Evening'; calls.clear(); app.modeChanged([value:'Evening']); flush(); report()
assert state.preset=='Evening' && order.collect { calls[it] }==expected.Evening
press('1','b'); assert order.collect { calls[it] }==expected.Day
power.clear(); app.turnedOff([:]); assert !state.active && !state.preset
location.mode='Night'; power.counter='on'; brightness.counter=2
press('1','a'); assert state.preset=='Dawn' && calls.counter==8
press('2','a')
calls.clear(); app.pressed([value:'1']); app.pressed([value:'1']); flush()
assert state.preset=='Dawn' && calls.counter==8
press('2','b')
// A recent matching report prunes only the healthy fixture. Keep stale,
// failed, off and uncertain targets, including an immediate scene reversal.
clock += 6000L
long stamp = clock
for (light in settings.accent) {
    String name = light.id
    power[name]='on'; brightness[name]=64
    light.currentValue={ k -> k=='level' ? brightness[name] : (k=='commsError' ? (name=='under'?'true':'false') : power[name]) }
    light.currentState={ k -> [date:new Date(stamp - (name=='sink'?3100L:100L))] }
}
state.active=true; calls.clear(); app.modeChanged([value:'Day']); flush()
assert !calls.containsKey('island') && calls.sink==64 && calls.under==64 && calls.size()==6
app.pressed([value:'2']); calls.clear(); location.mode='Day'
app.pressed([value:'1']); flush(); assert calls.island==64
location.mode='Night'; power.clear(); app.turnedOff([:])
settings.accent[0].setLevel={ level -> throw new IOException() }
calls.clear(); app.pressed([value:'1']); flush(); assert calls.sink==2 && calls.hall==0 && warnings.size()==1
settings.middle=settings.counter; app.updated(); assert subscriptions.empty && warnings.size()==2
println 'PASS kitchen preset progression, resets, modes, paddles, activation, switch-off tracking, failure isolation and duplicate protection'
