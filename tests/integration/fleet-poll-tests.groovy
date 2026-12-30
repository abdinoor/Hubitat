#!/usr/bin/env groovy
// Exercise actual standalone drivers against the installed device IDs.
// One shared clock. No requests, credentials, or device state changes.
def loader=new GroovyClassLoader()
loader.parseClass('package hubitat.helper; class HexUtils {}')
loader.parseClass('package hubitat.device; enum Protocol { LAN }; class HubAction { enum Type { LAN_TYPE_UDPCLIENT }; enum Encoding { HEX_STRING } }')
def fleet=[
    kasa:[106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,150],
    'tapo-klap':[127,128,129,130,160,162,165,168,169,170,202,203,204],
    'tapo-tpap':[72,74,76,134,180],
    tuya:[80,82,83,84,133,163,164]
]
def intervals=[(80):30,(82):180,(83):180,(84):180,(133):60,(163):60,(164):60]
Map slots=[:], renewals=[:]
fleet.each { name,ids ->
    def driver=new GroovyShell(loader).parse(new File('drivers/'+name.tokenize('-')[0]+'/'+name+'-lan.groovy'))
    ids.each { id ->
        long clock=1798423400000L
        int base=intervals[id] ?: 300
        int delay=0
        Map state=[:]
        driver.binding=new Binding([device:[id:id,currentValue:{key -> 'false'}],state:state,metadata:{Closure c->},
            settings:[pollSeconds:base],now:{->clock},getDataValue:{key->base.toString()},
            runIn:{seconds,method->assert method=='poll'; delay=seconds}])
        driver.run()
        if(name=='tapo-klap') renewals[id]=driver.klapPhaseSeconds()
        if(name=='tapo-tpap') renewals[id]=driver.phaseSeconds()
        driver.alignPolling()
        assert delay>=base.intdiv(2) && delay<=base+base.intdiv(2)
        clock+=delay*1000L
        slots[id]=[base,clock.intdiv(1000)%base]
        driver.alignPolling()
        assert delay==base
        clock+=2000L
        driver.alignPolling()
        assert delay==base-2
        state.confirmed=[at:clock,power:true,level:50,write:false]
        assert driver.redundant(true,50) && !driver.redundant(false,null)
        assert !driver.freshReport(true) && !driver.redundant(true,51)
        state.confirmed.write=true
        assert driver.freshReport(true)
        driver.binding.device.currentValue={ k -> 'true' }
        assert !driver.freshReport(true) && !driver.redundant(true,50)
        driver.binding.device.currentValue={ k -> 'false' }
        state.confirmed.at=clock+1
        assert !driver.redundant(true,50)
        state.confirmed.at=clock-3000L
        assert !driver.freshReport(true) && !driver.redundant(true,50)
        state.pollFailures=6
        driver.alignPolling()
        assert delay==898
    }
}
assert slots.size()==43 && renewals.size()==18
Map schedule=[:]
slots.each { id,slot ->
    for(int t=slot[1];t<2700;t+=slot[0]) {
        assert !schedule.containsKey(t): "Collision at ${t} between ${id} and ${schedule[t]}"
        schedule[t]=id
        assert renewals[id] != t%540
    }
}
assert schedule.keySet().every { t -> !schedule[(t+1)%2700] && !schedule[(t+2)%2700] }
println "PASS 43-device polling phases, drift correction, backoff and ${schedule.size()} nominal polls in 45 minutes"
return [fleet:fleet, slots:slots, loader:loader]
