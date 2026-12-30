#!/usr/bin/env groovy
// Offline only. Optional input is a local snapshot [names, events] with rows
// [epochMillis, deviceId, attribute, value, appId]. Never print raw history.
import groovy.json.JsonSlurper
def model = evaluate(new File('tests/integration/fleet-poll-tests.groovy'))
List events = args ? new JsonSlurper().parse(new File(args[0]))[1] : []
long start = events ? events.first()[0] : 0L
long end = events ? events.last()[0] + 1L : 86400000L
int commands=0, skipped=0, polls=0, covered=0, confirmations=0
int failedPolls=0, attempts=0
model.fleet.each { name, ids ->
    def d = new GroovyShell(model.loader).parse(new File('drivers/'+name.tokenize('-')[0]+'/'+name+'-lan.groovy'))
    ids.each { id ->
        def (base, phase) = model.slots[id]
        long clock = start
        int delay = 0
        Map state = [:]
        String error = 'false'
        d.binding = new Binding([state:state, settings:[pollSeconds:base],
            device:[id:id,currentValue:{key -> key=='commsError' ? error : null}],
            metadata:{Closure c ->}, now:{->clock}, getDataValue:{k->base.toString()},
            runIn:{seconds,method -> assert method=='poll'; delay=seconds}])
        d.run()
        List rows = events.findAll { it[1]==id && (it[2].startsWith('command-') ||
            it[2] in ['switch','level','commsError']) }
        long period = base*1000L
        long first = start + ((phase*1000L - start%period + period)%period)
        for (long t=first; t<end; t+=period) {
            rows << [t,id,'poll',null]
            // Controlled workload: one command per device per hour, followed
            // by one identical retry and one changed target, near a poll.
            if (!events && (t-first)%3600000L==0) {
                rows << [t-2000L,id,'command-setLevel',64]
                rows << [t-1500L,id,'level',64]
                rows << [t-1000L,id,'command-setLevel',64]
                rows << [t+1000L,id,'command-setLevel',32]
            }
        }
        Map pending = null
        rows.sort { it[0] }.each { row ->
            clock=row[0]
            String kind=row[2]
            def value=row[3]
            if (kind=='poll') {
                polls++
                if (d.freshReport(true)) covered++
            } else if (kind=='commsError') {
                error=value
                if (error=='true') { state.clear(); pending=null }
            } else if (kind.startsWith('command-')) {
                commands++
                def level = kind=='command-setLevel' ? (value as Integer) : null
                boolean power = kind!='command-off' && level!=0
                def nativeLevel = level ? level*(name=='tuya'?10:1) : null
                if (d.redundant(power,nativeLevel)) {
                    skipped++
                    if (!events) assert level==64
                } else {
                    state.clear()
                    pending=[at:clock,power:power,level:level,nativeLevel:nativeLevel]
                }
            } else {
                state.clear()
                if (!pending || clock-pending.at>15000L) return
                // Change events are proxies. Require the requested attribute,
                // including an exact level for a dimming command.
                boolean match=pending.level ? kind=='level' && (value as Integer)==pending.level :
                    kind=='switch' && value==(pending.power?'on':'off')
                if (match) {
                    confirmations++
                    state.confirmed=[at:clock,power:pending.power,level:pending.nativeLevel,write:true]
                    pending=null
                }
            }
        }
        // Separate 24-hour sustained outage. Fail 1 s after dispatch. A
        // 300 s cooldown already blocks the following 5-minute slot.
        if (name.startsWith('tapo')) {
            [false,true].each { adaptive ->
                state.clear()
                long retry=0L
                int failures=0
                clock=phase*1000L
                while (clock<86400000L) {
                    d.alignPolling()
                    long next=clock+delay*1000L
                    if (clock>=retry) {
                        if (adaptive) attempts++
                        else failedPolls++
                        clock+=1000L
                        retry=clock+300000L
                        failures++
                        if (adaptive && failures>=2) {
                            state.pollFailures=Math.min(6,failures)
                            d.alignPolling()
                            next=clock+delay*1000L
                        }
                    }
                    clock=next
                }
            }
        }
    }
}
println "Window ms ${end-start}, writes ${commands} -> ${commands-skipped}, matched reports ${confirmations}, nominal polls ${polls} -> ${polls-covered}"
println "24h simulated outage across 18 Tapo devices, attempts ${failedPolls} -> ${attempts}"
if (!events) {
    assert commands==43*24*3 && skipped==43*24 && covered==43*24
    assert polls==594*32 && attempts<failedPolls
}
