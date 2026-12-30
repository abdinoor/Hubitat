// Single Up advances kitchen presets without changing the hub mode. Double taps adjust lit kitchen dimmers.
definition(name: "Kitchen Scene Buttons", namespace: "abdinoor", author: "Dan Abdinoor",
    description: "Activate or brighten the kitchen scene from either paddle.",
    category: "Convenience", singleThreaded: false, iconUrl: "", iconX2Url: "")

preferences {
    page(name: "setupPage")
}

def setupPage() {
    dynamicPage(name: "setupPage", title: "Kitchen scene buttons", install: true, uninstall: true) {
        section("Controls") {
            input "paddles", "capability.pushableButton", title: "Kitchen scene switches", multiple: true, required: true
            input "enabled", "bool", title: "Handle button gestures and mode changes", defaultValue: false
        }
        section("Dimmers") {
            input "accent", "capability.switchLevel", title: "Island, sink and undercabinet", multiple: true, required: true
            input "counter", "capability.switchLevel", title: "Counter", required: true
            input "middle", "capability.switchLevel", title: "Middle", required: true
            input "hall", "capability.switchLevel", title: "Kitchen hall", required: true
            input "mudroom", "capability.switchLevel", title: "Mudroom", required: true
        }
    }
}

def installed() { updated() }
def updated() {
    unsubscribe()
    unschedule()
    atomicState.scene = null
    atomicState.offUntil = null
    atomicState.preset = null
    atomicState.active = false
    if (!settings.enabled) return
    List loads = allLights()
    if (loads*.id.unique().size() != loads.size()) {
        log.error "Assign each dimmer to only one scene group"
        return
    }
    atomicState.active = loads.any { it.currentValue("switch") == "on" }
    subscribe(settings.paddles, "pushed", "pressed", [filterEvents:false])
    subscribe(settings.paddles, "doubleTapped", "adjust", [filterEvents:false])
    subscribe(location, "mode", "modeChanged")
    subscribe(loads, "switch.off", "turnedOff")
}

private List allLights() {
    return settings.accent + [settings.counter, settings.middle, settings.hall, settings.mudroom]
}

private boolean anyLit() {
    return allLights().any { it.currentValue("switch") == "on" }
}

def pressed(evt) {
    if (!(evt.value in ["1", "2"])) return
    // A second press can arrive before any of the LAN confirmations.
    // After Down, reports from the previous scene may still show lights on.
    boolean pendingOff = (atomicState.offUntil ?: 0L) > now()
    boolean lit = atomicState.active || (!pendingOff && anyLit())
    if (evt.value == "2") {
        if (!lit) return
        atomicState.offUntil = now() + 3000L
        atomicState.active = false
        atomicState.preset = null
        sendScene(allLights().collectEntries { light -> [(light.id.toString()):0] })
        return
    }
    if (!lit) {
        applyScene(location.mode)
        return
    }
    // Check reported levels because double Down leaves the preset at Full.
    if (allLights().every { light ->
        light.currentValue("switch") == "on" && light.currentValue("level") == 100
    }) return
    // Manually lit kitchens start one step above the current hub mode.
    String current = atomicState.preset ?: location.mode
    String next = [Night:"Dawn", Dawn:"Evening", Evening:"Day", Day:"Full", Full:"Full"][current]
    applyScene(next ?: current, true)
}

// Preserve Button Controller's conditional +/-20 point actions, including the
// replacement undercabinet dimmer. Mudroom belongs to the single-press scene only.
def adjust(evt) {
    if (!(evt.value in ["1", "2"])) return
    int step = evt.value == "1" ? 20 : -20
    Map levels = [:]
    for (light in settings.accent + [settings.counter, settings.middle, settings.hall]) {
        if (light.currentValue("switch") != "on") continue
        def current = light.currentValue("level")
        if (current == null) continue
        int target = Math.max(1, Math.min(100, (current as Integer) + step))
        if (target != (current as Integer)) levels[light.id.toString()] = target
    }
    if (levels) sendScene(levels)
}

def turnedOff(evt) {
    if ((atomicState.active || atomicState.offUntil) && !anyLit()) {
        atomicState.offUntil = null
        atomicState.active = false
        atomicState.preset = null
    }
}

def modeChanged(evt) {
    if (atomicState.active) applyScene(evt.value)
}

// Zero means off. At night activation leaves the mudroom alone.
// A cached level alone cannot establish that a wall switch is still on.
private void applyScene(String mode, boolean stepping = false) {
    Map scene = [
        Dawn:    [accent:8,  counter:8,  middle:8,  hall:0,  mudroom:0],
        Full:    [accent:100, counter:100, middle:100, hall:100, mudroom:100],
        Day:     [accent:64, counter:64, middle:64, hall:64, mudroom:64],
        Evening: [accent:32, counter:0,  middle:0,  hall:32, mudroom:30],
        Night:   [accent:2,  counter:2,  middle:0,  hall:0,  mudroom:null]
    ][mode]
    if (!scene) {
        log.warn "No kitchen scene for mode ${mode}"
        return
    }
    // Up supersedes queued Down jobs. Carry the Mudroom off command into
    // Night if the previous job has not yet taken effect.
    if (scene.mudroom == null && (atomicState.offUntil ?: 0L) > now()) scene.mudroom = 0
    if (atomicState.offUntil) atomicState.offUntil = null
    atomicState.preset = mode
    atomicState.active = true
    Map levels = settings.accent.collectEntries { light -> [(light.id.toString()):scene.accent] }
    ["counter","middle","hall","mudroom"].each { role ->
        if (scene[role] != null) levels[settings[role].id.toString()] = scene[role]
    }
    if (stepping) {
        // A brighter preset must not dim a manually raised light or extinguish
        // a lit fixture omitted by the new mode (e.g. Counter at Evening).
        for (light in allLights()) {
            if (light.currentValue("switch") != "on") continue
            String id = light.id.toString()
            int target = (levels[id] ?: scene.accent) as Integer
            levels[id] = Math.max(target, (light.currentValue("level") ?: 0) as Integer)
        }
    }
    // During quick reversals the previous scene can still be in flight.
    // Only prune positive targets backed by a recent level event. The driver
    // handles unchanged read-backs (which produce no Hubitat level event).
    long stamp = now()
    if (!atomicState.scene || stamp - atomicState.scene > 5000L) {
        for (light in allLights()) {
            String id = light.id.toString()
            if (levels[id] && recentlyAtLevel(light, levels[id] as Integer, stamp)) levels.remove(id)
        }
    }
    sendScene(levels)
}

private boolean recentlyAtLevel(light, int target, long stamp) {
    try {
        if (light.currentValue("switch") != "on" || light.currentValue("level") != target ||
            light.currentValue("commsError") != "false") return false
        def reported = light.currentState("level")?.date
        return reported && stamp >= reported.time && stamp - reported.time < 3000L
    } catch (Exception ignored) {
        return false
    }
}

// Use two background jobs so a socket connection or a busy dimmer cannot
// block the entire room. Send the three accent lights on the button handler.
private void sendScene(Map levels) {
    long issued = now()
    atomicState.scene = issued
    // Start the slower hall socket first. On partial adjustments omit idle
    // groups so the button handler can reach the accent lights sooner.
    if ([settings.hall, settings.mudroom].any { levels.containsKey(it.id.toString()) }) {
        runInMillis(1, "sendGroup", [overwrite:false, data:[issued:issued, group:"hall", levels:levels]])
    }
    if (settings.enabled && levels.size() >= 6 && atomicState.scene == issued) {
        def first = settings.accent[0]
        def level = levels.remove(first.id.toString())
        if (level != null) dispatch(first, level as Integer)
    }
    if ([settings.counter, settings.middle].any { levels.containsKey(it.id.toString()) }) {
        runInMillis(1, "sendGroup", [overwrite:false, data:[issued:issued, group:"counter", levels:levels]])
    }
    sendGroup([issued:issued, group:"accent", levels:levels])
}

def sendGroup(Map job) {
    if (!settings.enabled) return
    List lights = job.group == "accent" ? settings.accent :
        (job.group == "hall" ? [settings.hall, settings.mudroom] : [settings.counter, settings.middle])
    for (light in lights) {
        if (job.issued != atomicState.scene || now() - job.issued > 5000L) return
        def level = job.levels[light.id.toString()]
        if (level != null) dispatch(light, level as Integer)
    }
}

private void dispatch(light, int level) {
    try {
        if (level == 0) light.off()
        else light.setLevel(level)
    } catch (Exception e) {
        log.warn "Kitchen command failed for ${light.displayName}: ${e.class.simpleName}"
    }
}
