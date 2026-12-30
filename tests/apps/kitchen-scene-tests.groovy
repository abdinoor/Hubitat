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
def expected = [Dawn:[8,8,8,8,8,0,8],Day:[64,64,64,64,64,64,64],Evening:[32,32,32,0,0,32,32],Night:[2,2,2,2,0,0,2]]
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
app.adjust([value:'1']); assert jobs*.group==['hall','counter']; flush(); assert calls==[island:100,under:22,middle:85,mudroom:50]
calls.clear(); app.adjust([value:'2']); flush(); assert calls==[island:72,under:1,middle:45,mudroom:10]
calls.clear(); app.adjust([value:'3']); flush(); assert calls.isEmpty()
// Apply simulated LAN reports after each gesture. Both paddles restore the current mode.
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
// One manually lit fixture must not advance to another mode.
power.counter='on'; brightness.counter=78
press('1','a'); assert order.collect { calls[it] }==expected.Night
press('1','b'); assert order.collect { calls[it] }==expected.Night
location.mode='Day'
press('1','a'); assert order.collect { calls[it] }==expected.Day
def adjust = { button, paddle ->
    calls.clear()
    app.adjust([value:button,deviceId:paddle])
    flush()
    report()
}
adjust('1','a'); assert calls.size()==7 && calls.values().every { it==84 }
adjust('1','b'); assert calls.size()==7 && calls.values().every { it==100 }
adjust('1','a'); assert calls.isEmpty() && brightness.mudroom==100
press('1','b'); assert order.collect { calls[it] }==expected.Day
// Evening restores off targets and dims bright fixtures.
location.mode='Evening'
press('1','a'); assert order.collect { calls[it] }==expected.Evening
brightness.island=21; brightness.sink=14; brightness.under=1
adjust('2','b'); assert calls==[island:1,sink:1,hall:12,mudroom:12]
adjust('2','a'); assert calls==[hall:1,mudroom:1]
adjust('2','b'); assert calls.isEmpty() && power.hall=='on'
assert power.middle=='off' && power.counter=='off' && brightness.mudroom==1
press('1','b'); assert order.collect { calls[it] }==expected.Evening
assert location.mode=='Evening'
power.mudroom='off'
adjust('1','a'); assert !calls.containsKey('mudroom') && calls.island==52
adjust('2','b'); assert !calls.containsKey('mudroom') && calls.island==32
app.modeChanged([value:'Dawn']); flush(); report()
assert calls.mudroom==8 && power.mudroom=='on'
location.mode='Night'
// An immediate Up supersedes pending Down jobs and restores Mudroom to Night.
app.pressed([value:'2']); calls.clear(); app.pressed([value:'1']); flush(); report()
assert calls.island==2 && calls.middle==0 && calls.mudroom==2
press('2','a'); assert !state.active && power.values().every { it=='off' }
adjust('1','b'); assert calls.isEmpty()
adjust('2','a'); assert calls.isEmpty()
calls.clear(); app.pressed([value:'1']); app.pressed([value:'1']); flush()
assert order.collect { calls[it] }==expected.Night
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
println 'PASS kitchen mode restoration, bounded double taps, modes, paddles, activation, switch-off tracking, failure isolation and duplicate protection'
