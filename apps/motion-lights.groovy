// One instance per room. Leave sensor aggregation to the existing motion zone.
definition(name: "Room Motion Lights", namespace: "abdinoor", author: "Dan Abdinoor",
    description: "Drive lights directly from motion with a retriggerable off timer.",
    category: "Convenience", singleThreaded: true, iconUrl: "", iconX2Url: "")

preferences { page(name: "setupPage") }

def setupPage() {
    dynamicPage(name: "setupPage", title: "Room motion lights", install: true, uninstall: true) {
        section("Room") {
            input "roomTitle", "text", title: "Room name", required: true
            input "sensors", "capability.motionSensor", title: "Motion", multiple: true, required: true
            input "lights", "capability.switch", title: "Lights", multiple: true, required: true
            input "firstLight", "capability.switch", title: "Optional light to send first (select from Lights)"
            input "manual", "bool", title: "Manual on activates other lights and starts timer"
            input "minutes", "number", title: "Minutes after motion stops", range: "1..240", required: true
        }
        section("Optional shutoff in every mode") {
            input "backupMinutes", "number", title: "Turn off all lights after last motion report or light activation (minutes)", range: "1..240"
            input "offOnly", "capability.switch", title: "Extra lights to turn off only", multiple: true
        }
        section("Optional dimming for Day and Evening only") {
            input "day", "number", title: "Day brightness (%)", range: "1..100"
            input "evening", "number", title: "Evening brightness (%)", range: "1..100"
            input "dayMinutes", "number", title: "Day timer (minutes)", range: "1..240"
            input "respectManual", "bool", title: "Leave manually lit dimmers alone"
        }
    }
}

def installed() { updated() }
def updated() {
    String members = [settings.sensors, settings.lights, settings.offOnly ?: []].collect {
        it.collect { device -> device.id.toString() }.sort().join(",")
    }.join("|")
    boolean same = !state.members || state.members == members
    def roomDue = same && state.managed ? state.deadline : null
    def backupDue = same ? state.backupDeadline : null
    state.members = members
    unsubscribe()
    unschedule()
    app.updateLabel("Motion • ${settings.roomTitle}")
    state.deadline = null
    state.backupDeadline = null
    state.expected = [:]
    state.offUntil = null
    state.managed = false
    if (settings.backupMinutes) {
        // Repeated motion reports can extend the backup without retriggering the lights.
        subscribe(settings.sensors, "motion", "motionChanged", [filterEvents:false])
        if (!settings.manual) subscribe(settings.lights, "switch.on", "backupOn")
        if (settings.offOnly) subscribe(settings.offOnly, "switch.on", "backupOn")
        if (backupDue) {
            state.backupDeadline = backupDue
            restoreTimer("expireBackup", backupDue as Long)
        } else if (lit() || lit(settings.offOnly ?: [])) armBackup()
    } else {
        subscribe(settings.sensors, "motion", "motionChanged")
    }
    subscribe(settings.lights, "switch.off", "offReported")
    if (settings.manual) subscribe(settings.lights, "switch.on", "onReported")
    if (occupied()) activate()
    else if (roomDue) {
        state.managed = true
        state.deadline = roomDue
        restoreTimer("expireRoom", roomDue as Long)
    } else if (settings.manual && lit()) arm()
}

private void restoreTimer(String handler, long deadline) {
    // Round up to a second and let the normal expiry guards handle overdue jobs.
    long remaining = Math.max(1L, deadline - now())
    int seconds = ((remaining + 999L).intdiv(1000L)) as Integer
    runIn(seconds, handler, [overwrite:true, data:[deadline:deadline]])
}

private boolean occupied() { settings.sensors.any { it.currentValue("motion") == "active" } }
private boolean healthyOn(light) {
    return light.currentValue("switch") == "on" && light.currentValue("commsError") == "false"
}

private boolean skipActivation(light, level, long stamp) {
    if (!healthyOn(light)) return false
    if (settings.respectManual) return true
    if (level && light.currentValue("level") != (level as Integer)) return false
    def reported = light.currentState(level ? "level" : "switch")?.date
    return reported && stamp >= reported.time && stamp - reported.time < 3000L
}

private boolean lit(loads = settings.lights, boolean healthy = false) {
    return loads.any { light ->
        try {
            return healthy ? healthyOn(light) : light.currentValue("switch") == "on"
        } catch (Exception e) {
            log.warn "Cannot read fixture: ${e.class.simpleName}"
            return false
        }
    }
}

def backupOn(evt) { armBackup() }

private void armBackup() {
    int delay = 60 * (settings.backupMinutes as Integer)
    state.backupDeadline = now() + 1000L * delay
    runIn(delay, "expireBackup", [overwrite:true, data:[deadline:state.backupDeadline]])
}

def motionChanged(evt) {
    if (settings.backupMinutes) {
        armBackup()
        if (evt.value == "active" && state.managed && !state.deadline) return
        if (evt.value == "inactive" && state.deadline) return
    }
    if (evt.value == "active") activate()
    else if (evt.value == "inactive" && state.managed && !occupied()) arm()
}

private void activate() {
    state.deadline = null
    def level = null
    if (settings.day || settings.evening) {
        level = location.mode == "Day" ? settings.day : location.mode == "Evening" ? settings.evening : null
        if (!level) return
    }
    // Motion can resume before the previous off command reports back.
    boolean reversing = (state.offUntil ?: 0L) > now()
    if (!reversing && !state.managed && settings.respectManual && lit(settings.lights, true)) return
    state.managed = true
    lightRoom(null, level, reversing)
}

private void lightRoom(String source, level, boolean reversing = false) {
    Map expected = state.expected ?: [:]
    long stamp = now()
    // Keep a slower socket connection from delaying the main room light.
    List loads = settings.lights
    if (loads.size() == 2) {
        // On manual activation there is only one sibling to command.
        if (!source && settings.firstLight?.id == loads[1].id) loads = [loads[1], loads[0]]
    } else if (loads.size() > 2 && settings.firstLight) {
        def firstId = settings.firstLight.id
        loads = loads.sort(false) { it.id == firstId ? 0 : 1 }
    }
    for (light in loads) {
        try {
            String id = light.id.toString()
            if (id == source || (expected[id] ?: 0L) > stamp) continue
            // Drivers check fresh confirmations and pending writes. An old on event
            // alone is only relevant to the explicit manual brightness override.
            if (!reversing && skipActivation(light, level, stamp)) continue
            if (level) light.setLevel(level as Integer)
            else light.on()
            expected[id] = stamp + 3000L
        } catch (Exception e) {
            log.warn "Cannot activate fixture ${light.id}: ${e.class.simpleName}"
        }
    }
    state.expected = expected
}

def onReported(evt) {
    // One subscription handles both manual activation and automatic echoes.
    if (settings.backupMinutes) armBackup()
    String id = evt.deviceId.toString()
    Map expected = state.expected ?: [:]
    def until = expected.remove(id)
    state.expected = expected
    if (until && until > now()) return
    if (settings.lights.size() > 1) lightRoom(id, null)
    if (occupied()) state.managed = true
    else arm()
}

def offReported(evt) {
    Map expected = state.expected ?: [:]
    if ((state.offUntil ?: 0L) > now() && (expected[evt.deviceId.toString()] ?: 0L) > now()) return
    expected.remove(evt.deviceId.toString())
    state.expected = expected
    if (!lit()) {
        state.deadline = null
        state.managed = false
    }
}

private void arm() {
    state.managed = true
    int delay = 60 * ((location.mode == "Day" && settings.dayMinutes ? settings.dayMinutes : settings.minutes) as Integer)
    state.deadline = now() + 1000L * delay
    runIn(delay, "expireRoom", [overwrite:true, data:[deadline:state.deadline]])
}

def expireRoom(Map job) {
    if (!state.deadline || job.deadline != state.deadline || occupied()) return
    state.deadline = null
    state.managed = false
    state.expected = [:]
    state.offUntil = now() + 3000L
    for (light in settings.lights) turnOffLight(light, false)
}

def expireBackup(Map job) {
    // A missed inactive report can leave occupancy stuck indefinitely.
    if (!state.backupDeadline || job.deadline != state.backupDeadline) return
    state.backupDeadline = null
    // A duplicate active report may arrive before the backup off confirms.
    // Release ownership first so it can reverse the pending command.
    state.managed = false
    state.deadline = null
    state.expected = [:]
    // Main-light off reports must never cancel the separate shower deadline.
    for (light in settings.lights) turnOffLight(light, true)
    for (light in (settings.offOnly ?: [])) {
        if (!settings.lights.any { it.id == light.id }) turnOffLight(light, false)
    }
}

private void turnOffLight(light, boolean guardMain) {
    try {
        // Preserve normal room behavior elsewhere. Retry an uncertain off state.
        if (settings.backupMinutes && light.currentValue("switch") == "off" &&
            light.currentValue("commsError") != "true") return
        if (guardMain) state.offUntil = now() + 3000L
        light.off()
    } catch (Exception e) {
        log.warn "Cannot turn off ${light.displayName}: ${e.class.simpleName}"
    }
}
