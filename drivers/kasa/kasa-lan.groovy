import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import groovy.transform.Field

metadata {
	definition (name: "Kasa LAN Device",
				namespace: "kasa",
                singleThreaded: true,
				author: "Dan Abdinoor",
				importUrl: 'https://raw.githubusercontent.com/abdinoor/Hubitat/refs/heads/master/drivers/kasa/kasa-lan.groovy'
			   ) {
        capability "Switch"
        capability "Refresh"
        capability "Initialize"
        command "alignPolling"
        capability "Switch Level"
		attribute "connection", "string"
		attribute "commsError", "string"
		attribute "deviceIP", "string"
	}

	preferences {
		input ("txtEnable", "bool",
			   title: "Enable descriptionText logging",
			   defaultValue: true)
		input name: 'logEnable',
                    type: 'bool',
                    title: 'Enable debug logging',
                    required: false,
                    defaultValue: false
		input ("manualIp", "string",
			   title: "Device IP Address",
			   defaultValue: getDataValue("deviceIP"))
        input name: 'checkBeforeOff', type: 'bool', defaultValue: false,
              title: 'Verify a previously off relay before sending another off command'
        input name: 'pollRefresh',
                title: 'Polling Refresh in Seconds',
                type: 'number',
                required: true,
                defaultValue: '300'
		input ("rebootDev", "bool",
			   title: "Reboot device <b>[Caution]</b>",
			   defaultValue: false)
	}
}

@Field static final String VERSION = "1.1.6"

def installed() {
    sendEvent(name: "connection", value: "LAN")
    runIn(1, "initialize")
}

def initialize() { configureLan(false) }
def updated() { configureLan(settings.rebootDev == true) }

private void configureLan(boolean rebootRequested) {
    unschedule()
    state.remove("offCheck")
    state.remove("confirmed")
    state.remove("verification")
    state.remove("awaitingStatus")
    state.remove("pollFailures")
    state.remove("lastCommand")
    state.remove("response")
    String ip = (settings.manualIp ?: getDeviceAddr())?.trim()
    if (!ip || !(ip ==~ /(?:[0-9]{1,3}\.){3}[0-9]{1,3}/) || ip.tokenize(".").any { it.toInteger() > 255 }) {
        setCommsError(true)
        state.invalidAddress = true
        LOG.warn "Set a valid device IPv4 address"
        return
    }
    state.remove("invalidAddress")
    updateDataValue("deviceIP", ip)
    if (device.currentValue("deviceIP") != ip) sendEvent(name: "deviceIP", value: ip)
    updateDataValue("driverVersion", VERSION)
    updateDataValue("pollRefresh", (settings.pollRefresh ?: getDataValue("pollRefresh") ?: 300).toString())
    alignPolling()
    if (rebootRequested) reboot()
    else refresh()
}

def refresh() {
    if (sendCmd("""{"system":{"get_sysinfo":{}}}""")) {
        // Keep the serial guard for a timeout already dispatched by the hub.
        // A valid report retires all outstanding reads for this device.
        long token = ((state.statusSerial ?: 0L) as Long) + 1L
        state.statusSerial = token
        state.awaitingStatus = token
        runIn(10, "statusTimedOut", [overwrite:false, data:[serial:token]])
    } else if (!state.invalidAddress) {
        recordTimeout()
    }
}

def statusTimedOut(Map token = [:]) {
    if (!state.awaitingStatus || token.serial != state.awaitingStatus) return
    recordTimeout()
}

private void recordTimeout() {
    state.remove("awaitingStatus")
    state.pollFailures = Math.min(6, ((state.pollFailures ?: 0) as Integer) + 1)
    setCommsError(true)
}


// Standalone driver. See docs/performance/lan-benchmark.md for the fleet slot layout.
// Correct drift against the normal period even while polls are backed off.
private int pollDelay(int base, int interval) {
    long id = device.id as Long
    long slot = ((id * 7L + 19L) % 47L) * 50L
    long phase = (slot.intdiv(47) * 6L + 1L) % base
    long adjustment = phase - (now().intdiv(1000) % base)
    if (adjustment > base.intdiv(2)) adjustment -= base
    if (adjustment < -base.intdiv(2)) adjustment += base
    return Math.min(2147483647L, interval + adjustment) as Integer
}

// Standalone drivers cache only validated device reports. Never extend the
// window on a skipped command, or use an older report during a reversal.
private boolean freshReport(boolean afterWrite) {
    Map report = state.confirmed
    if (!report || (afterWrite && !report.write) || state.verification || state.awaitingStatus) return false
    long age = now() - report.at
    return age >= 0L && age < 3000L && device.currentValue("commsError") == "false"
}

private boolean redundant(boolean power, level) {
    if (!freshReport(false)) return false
    Map report = state.confirmed
    return report.power == power && (level == null || report.level == level)
}

def poll() {
    alignPolling()
    if (!freshReport(true)) refresh()
}

def alignPolling() {
    // Back off only periodic reads. Never defer a user command or shorten a longer preference.
    int base = getRefreshSeconds()
    int interval = base
    int failures = (state.pollFailures ?: 0) as Integer
    if (interval < 900 && failures >= 2) {
        interval = Math.min(900, interval << (failures - 1))
    }
    runIn(pollDelay(base, interval), "poll")
}

private void resumePolling() {
    if (state.pollFailures) {
        state.remove("pollFailures")
        alignPolling()
    }
}

def reboot() {
    state.remove("confirmed")
	sendCmd("""{"${sysService()}":{"reboot":{"delay":1}}}""")
}


/**
SWITCH METHODS
*/

def on() {
	setRelayState(1)
}

def off() {
    // Opt in only for loads with repeated scheduled shutoffs. A stale off
    // report can justify a read, never skipping the requested action.
    if (settings.checkBeforeOff && !state.verification && !state.awaitingStatus &&
        device.currentValue("switch") == "off" && device.currentValue("commsError") == "false") {
        if (redundant(false, null)) return
        refresh()
        if (state.awaitingStatus) {
            state.offCheck = state.awaitingStatus
            runIn(2, "offCheckExpired", [data:[serial:state.offCheck]])
            return
        }
    }
    setRelayState(0)
}

def offCheckExpired(Map job) {
    // No write has been attempted. A newer command cancels this intent.
    if (state.offCheck && state.offCheck == job.serial) setRelayState(0)
}

private void cancelOffCheck() {
    if (state.offCheck) {
        state.remove("offCheck")
        unschedule("offCheckExpired")
    }
}

def setRelayState(onOff) {
    cancelOffCheck()
    if (redundant(onOff == 1, null)) return
    state.remove("confirmed")
    String plug = getDataValue("plugNo")?.trim()
    Map command = [system:[set_relay_state:[state:onOff]]]
    if (plug) command.context = [child_ids:[getDataValue("plugId") ?: plug]]
    // One coalesced status read even if the UDP acknowledgment is lost.
    if (sendCmd(JsonOutput.toJson(command))) {
        verifyAfterWrite(onOff as Integer, null, 100)
    }
}

/**
DIMMER METHODS
*/

def setLevel(level, transTime = 100) {
    level = checkLevel(level)
    if (level == null) return
    if (level == 0) {
        off()
        return
    }
    cancelOffCheck()
    if (redundant(true, level)) return
    state.remove("confirmed")
    // Preserve this driver's millisecond transition argument. Read after the fade.
    int duration = transTime == null ? 100 : transTime as Integer
    duration = Math.min(Integer.MAX_VALUE - 100, Math.max(0, duration))
    if (sendCmd("""{"smartlife.iot.dimmer":{"set_dimmer_transition":{"brightness":${level},"duration":${duration}}}}""")) {
        verifyAfterWrite(1, level as Integer, duration + 100)
    }
}

// Coalesce bursts. An early sysinfo reply may still show the old level.
// Allow one more read in that case, without replaying a write.
private void verifyAfterWrite(int power, Integer level, int delay) {
    state.verification = [power: power, level: level, due: now() + delay]
    runInMillis(delay, "refresh")
}

private void checkReadback(int power, level) {
    Map target = state.verification
    if (target && now() < target.due) return
    boolean matched = target && power == target.power && (target.level == null || level == target.level)
    if (target) {
        state.remove("verification")
        if (!matched) {
            if (!target.retry && now() - target.due < 3000L) {
                state.verification = [power:target.power, level:target.level, retry:true, due:now() + 250L]
                runInMillis(250, "refresh")
            }
            return
        }
    }
    state.confirmed = [at:now(), power:power == 1, level:level, write:matched]
}

def presetLevel(level) {
    presetBrightness(level)
}

def checkLevel(level) {
    if (level == null || level < 0) {
        level = device.currentValue("level")
        LOG.warn "checkLevel: Entered level null or negative. Level set to ${level}"
    } else if (level > 100) {
        level = 100
        LOG.warn "checkLevel: Entered level > 100.  Level set to ${level}"
    }
    return level
}

def presetBrightness(level) {
    state.remove("confirmed")
    level = checkLevel(level)
    if (level == null) return
    LOG.desc "presetLevel: [level: ${level}]"
    sendCmd("""{"smartlife.iot.dimmer":{"set_brightness":{"brightness":${level}}},"system" :{"get_sysinfo" :{}}}""")
}


/**
HELPER METHODS
*/

def sysService() {
	def service = "system"
	def feature = getDataValue("feature")
	if (feature?.contains("Bulb") || feature == "lightStrip") {
		service = "smartlife.iot.common.system"
	}
	return service
}

def getRefreshSeconds() {
    String seconds = getDataValue("pollRefresh")
    if (!seconds?.isInteger()) return 300
    int interval = seconds.toInteger()
    return interval > 0 ? interval : 300
}

def getPort() {
	def port = 9999
	if (getDataValue("devicePort")) {
		port = getDataValue("devicePort")
	}
	return port
}

def getDeviceAddr() {
	return getDataValue("deviceIP")
}


/**
COMMS METHODS
*/

private boolean sendCmd(String command) {
    try {
        if (state.invalidAddress || !getDeviceAddr()) {
            setCommsError(true)
            return false
        }
        def action = new hubitat.device.HubAction(
            outputXOR(command), hubitat.device.Protocol.LAN,
            [type: hubitat.device.HubAction.Type.LAN_TYPE_UDPCLIENT,
             destinationAddress: "${getDeviceAddr()}:${getPort()}",
             encoding: hubitat.device.HubAction.Encoding.HEX_STRING,
             parseWarning: true, timeout: 9, ignoreResponse: false, callback: "parseUdp"])
        sendHubCommand(action)
        return true
    } catch (Exception e) {
        handleCommsError()
        LOG.warn "LAN send failed: ${e.class.simpleName}"
        return false
    }
}

// UDP errors carry no command identifier. Never replay a possibly unrelated write.
def handleCommsError() {
    setCommsError(true)
}

def parseUdp(message) {
    try {
        def resp = parseLanMessage(message)
        if (resp?.type != "LAN_TYPE_UDPCLIENT" || !resp.payload) {
            handleCommsError()
            return
        }
        def reply = new JsonSlurper().parseText(inputXOR(resp.payload))
        distResp(reply)
    } catch (Exception e) {
        handleCommsError()
        LOG.warn "Invalid LAN response: ${e.class.simpleName}"
    }
}

def distResp(response) {
    def system = response?.system
    def dimmer = response?.get("smartlife.iot.dimmer")
    def results = [system?.get_sysinfo, system?.set_relay_state, system?.reboot,
                   dimmer?.set_dimmer_transition, dimmer?.set_brightness].findAll { it != null }
    if (!results || results.any { !(it instanceof Map) || (it.err_code != null && it.err_code != 0) }) {
        handleCommsError()
        return
    }
    if (system?.get_sysinfo != null) {
        setSysInfo(system.get_sysinfo)
    }
}

def setSysInfo(status) {
	LOG.debug "setSysInfo status: ${status}"
	def logData = [:]
	def switchStatus = status.relay_state

	// for smart plugs get the child device with this plugNo
	if (getDataValue("plugNo")?.trim()) {
        String plug = getDataValue("plugNo")
        String fullId = getDataValue("plugId")
        switchStatus = status.children?.find { it.id == plug || (fullId && it.id == fullId) }?.state
    }
    // A missing outlet or malformed report is not an off event.
    if (!(switchStatus in [0, 1]) || (status.brightness != null &&
        (!(status.brightness instanceof Number) || status.brightness < 0 || status.brightness > 100))) {
        handleCommsError()
        return
    }
    boolean pending = state.awaitingStatus != null
    state.remove("awaitingStatus")
    checkReadback(switchStatus as Integer, status.brightness)
    resumePolling()
    setCommsError(false)
	def onOff = switchStatus == 1 ? "on" : "off"
	if (onOff != device.currentValue("switch")) {
		sendEvent(name: "switch", value: onOff, descriptionText: "Switch is ${onOff}")
		logData << [switch: onOff]
	}

	def level = status.brightness
	if (level != null && level != device.currentValue("level")) {
		sendEvent(name: "level", value: level, descriptionText: "Dimmer level is ${level}")
		logData << [level: level]
	}

	if (logData.size() > 0) {
		LOG.desc "status changed: ${logData}"
	}
    // Publish the report before scheduler work. Leave polls and write checks alone.
    if (pending) unschedule("statusTimedOut")
    if (state.offCheck) {
        cancelOffCheck()
        if (switchStatus == 1) setRelayState(0)
    }
}

def setCommsError(boolean status) {
    if (status) state.remove("confirmed")
    String value = status.toString()
    if (device.currentValue("commsError") != value) sendEvent(name: "commsError", value: value)
}

private String outputXOR(String command) {
    byte[] bytes = command.getBytes("UTF-8")
    int key = 0xAB
    for (int i = 0; i < bytes.length; i++) {
        key ^= bytes[i] & 255
        bytes[i] = (byte) key
    }
    return bytes.encodeHex().toString()
}

private String inputXOR(String payload) {
    byte[] bytes = payload.decodeHex()
    if (!bytes.length) return ""
    // Each byte uses the previous wire byte, with 0xAB for the first.
    // Bulk operations avoid a Groovy sandbox call per byte of sysinfo.
    BigInteger previous = new BigInteger(1, bytes).shiftRight(8)
    bytes[0] = (byte) (bytes[0] ^ 0xAB)
    byte[] plain = new BigInteger(1, bytes).xor(previous).toByteArray()
    // Preserve exact width across BigInteger sign padding and leading zeros.
    if (plain.length == bytes.length) return new String(plain, "UTF-8")
    byte[] fixed = new byte[bytes.length]
    int count = Math.min(plain.length, bytes.length)
    for (int j = 1; j <= count; j++) fixed[fixed.length - j] = plain[plain.length - j]
    return new String(fixed, "UTF-8")
}

@Field private final Map LOG = [
        debug    : { s -> if (settings.logEnable) { log.debug("${device.displayName}: ${s}") } },
        desc    : { s -> if (settings.txtEnable) { log.info("${device.displayName}: ${s}") } },
        warn     : { s -> log.warn("${device.displayName}: ${s}") }
].asImmutable()
