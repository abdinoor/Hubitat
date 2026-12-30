// Aqara P1 RTCGQ14LM. The captured LUMI reports use endpoint 01, cluster FCC0.
// Hubitat converts uint32 to host order and strips the octet string length.
metadata {
    definition(name: "Aqara P1 Direct", namespace: "abdinoor", author: "Dan Abdinoor",
               singleThreaded: true) {
        capability "Sensor"
        capability "Motion Sensor"
        capability "Illuminance Measurement"
        capability "Battery"
        capability "Initialize"
        capability "Configuration"
        capability "Refresh"
        capability "Health Check"
        attribute "batteryVoltage", "number"
        attribute "healthStatus", "enum", ["unknown", "online", "offline"]
        attribute "motionSensitivity", "enum", ["low", "medium", "high"]
        attribute "retriggerSeconds", "number"
        attribute "motionIndicator", "enum", ["enabled", "disabled"]
        fingerprint profileId:"0104", endpointId:"01", manufacturer:"LUMI", model:"lumi.motion.ac02",
                    inClusters:"0000,0001,0003,FCC0", outClusters:"0003,0019", deviceJoinName:"Aqara P1 Motion Sensor"
    }
    preferences {
        input name:"motionResetTimer", type:"number", title:"Clear motion after last report (seconds)", range:"1..3600", defaultValue:30
        input name:"motionRetriggerInterval", type:"number", title:"Sensor retrigger (seconds, apply with Configure)", range:"2..200", defaultValue:30
        input name:"motionSensitivity", type:"enum", title:"Sensitivity (apply with Configure)", options:["1":"Low","2":"Medium","3":"High"], defaultValue:"2"
        input name:"motionLED", type:"enum", title:"Motion LED (apply with Configure)", options:["0":"Disabled","1":"Enabled"], defaultValue:"0"
        input name:"logEnable", type:"bool", title:"Log decoded report types", defaultValue:false
        input name:"txtEnable", type:"bool", title:"Log motion changes", defaultValue:false
    }
}

def installed() { initialize() }
def updated() { initialize() }
def uninstalled() { unschedule() }

def initialize() {
    unschedule()
    state.remove("p1Wake")
    if (!state.p1Seen) state.p1Seen = now()
    if (!device.currentValue("healthStatus")) publish("healthStatus", "unknown")
    if (device.currentValue("motion") == "active") {
        long until = (state.p1Until ?: now() + resetSeconds() * 1000L) as Long
        state.p1Until = until
        state.p1Wake = until
        clearMotion([until:until])
    } else {
        state.remove("p1Until")
        if (!device.currentValue("motion")) publish("motion", "inactive")
    }
    checkHealth()
}

private int resetSeconds() {
    return Math.max(1, Math.min(3600, (settings.motionResetTimer ?: 30) as Integer))
}

def checkHealth() {
    runIn(3600, "checkHealth")
    if (now() - (state.p1Seen as Long) >= 10800000L) {
        publish("healthStatus", "offline")
        state.remove("p1Wake")
        state.remove("p1Until")
        publish("motion", "inactive")
    }
}

void parse(String description) {
    Map frame
    try { frame = zigbee.parseDescriptionAsMap(description) }
    catch (Exception ignored) { return }
    if (frame?.endpoint != "01" || frame.cluster != "FCC0" || !(frame.command in ["0A","01"])) return
    String value = frame.value
    if (!value || value.length() > 510 || !(value ==~ /(?i)([0-9a-f]{2})+/)) return
    switch (frame.attrId) {
        case "0112":
            // Only the P1 motion flag, never a periodic lux reading, activates the room.
            if (frame.encoding != "23" || value.size() != 8 || !value.startsWith("0001")) return
            detected()
            lux(Integer.parseInt(value.substring(4),16))
            break
        case "00F7":
            if (frame.encoding != "41" || !heartbeat(value)) return
            break
        case "0102":
        case "010C":
        case "0152":
            if (frame.encoding != "20" || value.length() != 2) return
            settingReport(frame.attrId, Integer.parseInt(value,16))
            break
        default: return
    }
    state.p1Seen = now()
    publish("healthStatus", "online")
    if (settings.logEnable) log.debug "P1 report ${frame.attrId}"
}

private void detected() {
    sendEvent(name: "motion", value: "active", type:"physical", descriptionText:"Detected motion")
    int delay = resetSeconds()
    long until = now() + delay * 1000L
    state.p1Until = until
    // A burst moves the deadline without replacing the existing wake-up.
    // If its job was lost, the next detection can arm a fresh one.
    if (!state.p1Wake || state.p1Wake < now() - 1000L) {
        state.p1Wake = until
        runIn(delay, "clearMotion", [overwrite:false, data:[until:until]])
    }
    if (settings.txtEnable) log.info "P1 motion active"
}

def clearMotion(Map job) {
    if (!state.p1Until || state.p1Wake != job.until) return
    long remaining = (state.p1Until as Long) - now()
    if (remaining > 0L) {
        state.p1Wake = state.p1Until
        runInMillis(Math.min(remaining, 3600000L) as Integer, "clearMotion",
                    [overwrite:false, data:[until:state.p1Wake]])
        return
    }
    state.remove("p1Wake")
    state.remove("p1Until")
    publish("motion", "inactive")
    if (settings.txtEnable) log.info "P1 motion inactive"
}

private void publish(String key, value, String unit = null) {
    if (device.currentValue(key)?.toString() == value.toString()) return
    Map event = [name:key, value:value]
    if (unit) event.unit = unit
    sendEvent(event)
}

private void lux(int reading) {
    if (reading < 65535) publish("illuminance", reading, "lx")
}

// Decode the complete typed record before publishing. Do not guess a field's
// width or interpret the heartbeat's switch tag as a PIR event.
private boolean heartbeat(String hex) {
    byte[] bytes = hex.decodeHex()
    Map fields = [:]
    int i = 0
    while (i < bytes.length) {
        if (i + 2 > bytes.length) return false
        int tag = bytes[i++] & 255
        int kind = bytes[i++] & 255
        int width
        switch (kind) {
            case 0x08: case 0x10: case 0x18: case 0x20: case 0x28: case 0x30: width=1; break
            case 0x19: case 0x21: case 0x29: width=2; break
            case 0x1B: case 0x23: case 0x2B: width=4; break
            default: return false
        }
        if (i + width > bytes.length) return false
        if (kind == 0x21 && tag in [1,101]) fields[tag] = (bytes[i] & 255) + 256 * (bytes[i+1] & 255)
        if (kind == 0x20 && tag in [105,106,107]) fields[tag] = bytes[i] & 255
        i += width
    }
    if (fields.isEmpty()) return false
    if (fields[1] in 1500..3600) {
        int mv = fields[1]
        publish("batteryVoltage", mv / 1000.0, "V")
        publish("battery", Math.max(0, Math.min(100, Math.round((mv - 2500) / 5.0f) as Integer)), "%")
    }
    if (fields[101] != null) lux(fields[101] as Integer)
    if (fields[105] != null) settingReport("0102", fields[105])
    if (fields[106] != null) settingReport("010C", fields[106])
    if (fields[107] != null) settingReport("0152", fields[107])
    return true
}

private void settingReport(String attribute, int value) {
    if (attribute == "0102" && value in 2..200) publish("retriggerSeconds", value, "s")
    if (attribute == "010C" && value in 1..3) publish("motionSensitivity", ["low","medium","high"][value-1])
    if (attribute == "0152" && value in [0,1]) publish("motionIndicator", value ? "enabled" : "disabled")
}

// Saving preferences and hub startup are local. Only Configure writes to the
// sleeping sensor. The next heartbeat confirms the actual settings.
def configure() {
    if (device.getDataValue("model") != "lumi.motion.ac02") return []
    int interval = (settings.motionRetriggerInterval == null ? 30 : settings.motionRetriggerInterval) as Integer
    int sensitivity = (settings.motionSensitivity ?: "2") as Integer
    int led = (settings.motionLED ?: "0") as Integer
    if (!(interval in 2..200) || !(sensitivity in 1..3) || !(led in [0,1])) return []
    List commands = []
    [0x0102:interval, 0x010C:sensitivity, 0x0152:led].each { id, value ->
        commands += zigbee.writeAttribute(0xFCC0, id, 0x20, value, [mfgCode:0x115F], 200)
    }
    return commands + refresh()
}

def refresh() {
    if (device.getDataValue("model") != "lumi.motion.ac02") return []
    List commands = []
    for (id in [0x0102,0x010C,0x0152]) {
        commands += zigbee.readAttribute(0xFCC0, id, [mfgCode:0x115F], 200)
    }
    return commands
}
def ping() { refresh() }
