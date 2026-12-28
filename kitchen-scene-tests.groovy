#!/usr/bin/env groovy
// The installed Room Lighting mode table, with device names standing in for IDs.
def app = new GroovyShell().parse(new File('Kitchen-Scene-Buttons.groovy'))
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
def expected = [Dawn:[8,8,8,8,8,0,0],Day:[62,62,62,62,62,62,62],Evening:[32,32,32,0,0,32,30],Night:[2,2,2,2,0,0,null]]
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
}
calls.clear(); app.pressed([value:'3']); assert calls.isEmpty()
app.pressed([value:'1']); flush(); power.sink='on'; app.turnedOff([:])
assert state.active
app.modeChanged([value:'Day']); flush(); assert calls.values().every { it==62 }
power.sink='off'; app.turnedOff([:]); assert !state.active
app.pressed([value:'1']); app.pressed([value:'2']); flush()
assert calls.size()==7 && calls.values().every { it==0 }
calls.clear(); app.pressed([value:'1']); calls.clear(); clock+=6000L; flush(); assert calls.isEmpty()
power.putAll([island:'on',under:'on',middle:'on',mudroom:'on',hall:'on'])
brightness.putAll([island:92,under:2,middle:65,mudroom:30,sink:20])
app.adjust([value:'1']); assert jobs*.group==['counter']; flush(); assert calls==[island:100,under:22,middle:85]
calls.clear(); app.adjust([value:'2']); flush(); assert calls==[island:72,under:1,middle:45]
calls.clear(); app.adjust([value:'3']); flush(); assert calls.isEmpty()
settings.accent[0].setLevel={ level -> throw new IOException() }
calls.clear(); app.pressed([value:'1']); flush(); assert calls.sink==2 && calls.hall==0 && warnings.size()==1
settings.middle=settings.counter; app.updated(); assert subscriptions.empty && warnings.size()==2
println 'PASS kitchen modes, paddles, activation, switch-off tracking, failure isolation and duplicate protection'
