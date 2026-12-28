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
    unsubscribe()
    unschedule()
    app.updateLabel("Motion • ${settings.roomTitle}")
    state.deadline = null
    state.expected = [:]
    state.offUntil = null
    state.managed = false
    subscribe(settings.sensors, "motion", "motionChanged")
    subscribe(settings.lights, "switch.off", "offReported")
    if (settings.manual) subscribe(settings.lights, "switch.on", "onReported")
    if (occupied()) activate()
    else if (settings.manual && lit()) arm()
}

private boolean occupied() { settings.sensors.any { it.currentValue("motion") == "active" } }
private boolean lit() { settings.lights.any { it.currentValue("switch") == "on" } }

def motionChanged(evt) {
    if (evt.value == "active") activate()
    else if (state.managed && !occupied()) arm()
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
    if (!reversing && !state.managed && settings.respectManual && lit()) return
    state.managed = true
    lightRoom(null, level, reversing)
}

private void lightRoom(String source, level, boolean reversing = false) {
    Map expected = state.expected ?: [:]
    long stamp = now()
    // Keep a slower socket connection from delaying the main room light.
    List loads = settings.lights
    if (settings.firstLight) {
        loads = loads.sort(false) { it.id == settings.firstLight.id ? 0 : 1 }
    }
    for (light in loads) {
        String id = light.id.toString()
        if (id == source || (expected[id] ?: 0L) > stamp) continue
        if (!reversing && light.currentValue("switch") == "on" &&
            (!level || light.currentValue("level") == (level as Integer) || settings.respectManual)) continue
        try {
            if (level) light.setLevel(level as Integer)
            else light.on()
            expected[id] = stamp + 3000L
        } catch (Exception e) {
            log.warn "Cannot activate ${light.displayName}: ${e.class.simpleName}"
        }
    }
    state.expected = expected
}

def onReported(evt) {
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
    for (light in settings.lights) {
        try { light.off() }
        catch (Exception e) { log.warn "Cannot turn off ${light.displayName}: ${e.class.simpleName}" }
    }
}
