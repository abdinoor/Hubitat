import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import groovy.transform.Field
import hubitat.helper.HexUtils
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

metadata {
    definition(name: 'Tuya LAN Device', namespace: 'tuya', author: 'Dan Abdinoor',
               singleThreaded: true, importUrl: 'https://raw.githubusercontent.com/abdinoor/Hubitat/refs/heads/master/drivers/tuya/tuya-lan.groovy') {
        capability "Switch"
        capability "Refresh"
        capability "Switch Level"
        capability "Initialize"
        command "alignPolling"
        attribute "commsError", "string"
        attribute "lastError", "string"
        attribute "host", "string"
        attribute "port", "string"
        attribute "gwId", "string"
    }

    preferences {
        section {
            input name: 'gwId',
                    type: 'text',
                    title: 'Device ID',
                    required: true

            input name: 'localKey',
                    type: 'password',
                    title: 'Local Key',
                    required: true

            input name: 'host',
                    type: 'text',
                    title: 'Device IP Address',
                    required: true

            input name: 'port',
                    type: 'text',
                    title: 'Device Port',
                    defaultValue: '6668',
                    required: true

            input name: 'pollRefresh',
                    title: 'Polling Refresh in Seconds',
                    type: 'number',
                    required: true,
                    defaultValue: '60'

            input name: 'logEnable',
                    type: 'bool',
                    title: 'Enable debug logging',
                    required: false,
                    defaultValue: false

            input name: 'txtEnable',
                    type: 'bool',
                    title: 'Enable descriptionText logging',
                    required: false,
                    defaultValue: true
        }
    }
}

// Tuya command types
@Field static final int CONTROL             = 7
@Field static final int STATUS              = 8
@Field static final int HEART_BEAT          = 9
@Field static final int DP_QUERY            = 0x0a
@Field static final int PREFIX_55AA_VALUE   = 0x000055AA
@Field static final int SUFFIX              = 0x0000AA55


@Field static final String VERSION = "1.1.8"
@Field static final int MAX_FRAME_BYTES = 65536

def installed() { initialize() }
def updated() { initialize() }
def initialize() {
    unschedule()
    state.remove("confirmed")
    closeTuyaSocket()
    ["tuyaDiagnostic", "tuyaDiagnosticPacket", "tuyaDiagnosticTransport"].each { state.remove(it) }
    state.tuyaPending = null
    state.tuyaQueue = []
    state.tuyaRx = ""
    state.tuyaRxAt = 0
    state.remove("pollFailures")
    state.remove("lastCommand")
    // Never reset the counter on reconfiguration: stale responses must not match.
    state.tuyaSerial = ((state.tuyaSerial ?: 0) as Long) + 1L
    try {
        String ip = (settings.host ?: getDataValue("host"))?.toString()?.trim()
        checkTuya(ip != null && ip ==~ /(?:\d{1,3}\.){3}\d{1,3}/ &&
            ip.tokenize(".").every { it.toInteger() <= 255 }, "Set a valid device IPv4 address")
        String id = (settings.gwId ?: getDataValue("gwId"))?.toString()
        checkTuya(id != null && id.length() > 0, "Set the device ID")
        int portValue = (settings.port ?: getDataValue("port") ?: "6668").toString().toInteger()
        checkTuya(portValue > 0 && portValue <= 65535, "Set a valid device port")
        keyBytes() // Validate without copying the key into data values or events.
        updateDataValue("host", ip)
        updateDataValue("port", portValue.toString())
        updateDataValue("gwId", id)
        updateDataValue("driverVersion", VERSION)
        updateDataValue("pollRefresh", Math.max(30, Math.min(3600, (settings.pollRefresh ?: 60) as Integer)).toString())
        // Legacy data-only configurations remain readable until preferences are supplied.
        if (settings.localKey) removeDataValue("localKey")
        sendEvent(name: "host", value: ip)
        sendEvent(name: "port", value: portValue.toString())
        sendEvent(name: "gwId", value: id)
        alignPolling()
        refresh()
    } catch (Exception e) { failTuyaSafe(e) }
}
private byte[] keyBytes() {
    String key = (settings.localKey ?: getDataValue("localKey"))?.toString()
    checkTuya(key != null && key.getBytes("UTF-8").length == 16, "Set a 16-byte local key")
    return key.getBytes("UTF-8") // Do not trim passwords/keys.
}
private void checkTuya(boolean ok, String message) {
    if (!ok) throw new IllegalArgumentException("Tuya: " + message)
}
def on() { queueTuya(CONTROL, ["1": true]) }
def off() { queueTuya(CONTROL, ["1": false]) }
def setRelayState(onOff) { queueTuya(CONTROL, ["1": onOff ? true : false]) }
def setLevel(level, ramp = null, onTime = null) {
    try {
        checkTuya(level != null, "Set a level between 0 and 100")
        int value = Math.max(0, Math.min(100, (level as BigDecimal).intValue()))
        // Existing DP mapping: relay=1, brightness=2, 0..100% -> 0..1000.
        // Transition duration and onTime are not implemented.
        if (value == 0) off()
        else queueTuya(CONTROL, ["1": true, "2": value * 10])
    } catch (Exception e) { failTuyaSafe(e) }
}
def refresh() { queueTuya(DP_QUERY, [:]) }
def uninstalled() { unschedule(); closeTuyaSocket() }

// Standalone driver. See docs/performance/lan-benchmark.md for the fleet slot layout.
// Correct drift against the normal period even while polls are backed off.
private int pollDelay(int base, int interval) {
    long id = device.id as Long
    long phase = ((id * 3L + id.intdiv(7) + 2L) * 6L + 4L) % base
    long adjustment = phase - (now().intdiv(1000) % base)
    if (adjustment > base.intdiv(2)) adjustment -= base
    if (adjustment < -base.intdiv(2)) adjustment += base
    return Math.min(2147483647L, interval + adjustment) as Integer
}

// Standalone drivers cache only validated device reports. Never extend the
// window on a skipped command, or use an older report during a reversal.
private boolean freshReport(boolean afterWrite) {
    Map report = state.confirmed
    if (!report || (afterWrite && !report.write) || state.tuyaPending || state.tuyaQueue) return false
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
private void queueTuya(int command, Map dps) {
    if (command == CONTROL) {
        if (redundant(dps["1"], dps["2"])) return
        state.remove("confirmed")
    }
    List queue = state.tuyaQueue ?: []
    if (command == DP_QUERY && (state.tuyaPending || queue.any { it.command == DP_QUERY })) return
    if (queue.size() >= 16) { LOG.warn "Tuya queue full; command rejected"; return }
    queue << [command: command, dps: dps]
    state.tuyaQueue = queue
    // A newer user command takes priority over an idle read-back delay.
    if (command == CONTROL && state.tuyaPending?.stage == "settling") {
        state.tuyaPending = null
    }
    drainTuyaQueue()
}
def drainTuyaQueue() {
    if (state.tuyaPending || !state.tuyaQueue) return
    try {
        List queue = state.tuyaQueue
        Map request = queue.remove(0)
        if (request.command == CONTROL) state.remove("confirmed")
        state.tuyaQueue = queue
        long serial = ((state.tuyaSerial ?: 0) as Long) + 1L
        state.tuyaSerial = serial
        state.tuyaPending = [id: serial, command: request.command, wanted: request.dps]
        state.tuyaRx = ""
        // A socket belongs to one transaction (control plus its read-back).
        // Never trust a persisted open flag after a restart or driver reload.
        closeTuyaSocket()
        issueTuya(request.command as Integer, request.dps)
    } catch (Exception e) { failTuyaSafe(e) }
}
private void issueTuya(int command, Map dps) {
    long next = ((state.seqno ?: 0) as Long) + 1L
    // Positive signed sequence IDs, reserved before I/O. Wrap only between requests.
    if (next > Integer.MAX_VALUE || next < 1) next = 1L
    state.seqno = next
    Map pending = state.tuyaPending
    pending.seq = next
    pending.stage = command == CONTROL ? "control" : "query"
    state.tuyaPending = pending
    Map token = [id: pending.id, seq: next]
    runIn(12, "tuyaTimedOut", [data: token])
    String id = getDataValue("gwId")
    checkTuya(id != null && id.length() > 0, "Set the device ID")
    Map payload = [gwId: id, devId: id, uid: id, t: now().intdiv(1000).toString()]
    if (command == CONTROL) payload.dps = dps
    sendLanCmd(next as Integer, command, JsonOutput.toJson(payload))
}
// Keep the watchdog armed while waiting. A delayed job must never verify a
// different transaction, even after Initialize or a newer user command.
def verifyTuya(Map token) {
    Map pending = state.tuyaPending
    if (!pending || pending.stage != "settling" || pending.id != token?.id || pending.seq != token?.seq) return
    try { issueTuya(DP_QUERY, [:]) } catch (Exception e) { failTuyaSafe(e) }
}
def tuyaTimedOut(Map token) {
    Map pending = state.tuyaPending
    if (!pending || pending.id != token?.id || pending.seq != token?.seq) return
    // The query timeout may already be in dispatch when settling starts.
    if ((token.settling == true) == (pending.stage == "settling")) {
        failTuya("Response timed out; pending commands discarded")
    }
}
private void failTuyaSafe(Exception e) {
    // Never log exceptions, raw packets, JSON or crypto inputs: they may contain secrets.
    String reason = e instanceof IllegalArgumentException && e.message?.startsWith("Tuya: ") ?
        e.message.substring(6) : e.class.simpleName + " during Tuya communication"
    failTuya(reason)
}
private void failTuya(String reason) {
    state.remove("confirmed")
    if (state.tuyaPending?.command == DP_QUERY) {
        state.pollFailures = Math.min(6, ((state.pollFailures ?: 0) as Integer) + 1)
    }
    closeTuyaSocket()
    state.tuyaPending = null
    state.tuyaQueue = []
    state.tuyaRx = ""
    unschedule("tuyaTimedOut")
    if (device.currentValue("commsError") != "true") sendEvent(name: "commsError", value: "true")
    if (device.currentValue("lastError") != reason) sendEvent(name: "lastError", value: reason)
    LOG.warn reason + "; no automatic command replay"
}
private void deferReadback(Map pending) {
    int retries = (pending.retries ?: 0) as Integer
    checkTuya(retries < 3, "Command acknowledged but read-back did not match")
    // Reuse the command socket for the fast checks. On persistent mismatch
    // let the relay settle and ask again over a fresh connection.
    if (retries == 2) {
        closeTuyaSocket()
        state.tuyaRx = ""
    }
    pending.retries = retries + 1
    pending.stage = "settling"
    state.tuyaPending = pending
    Map token = [id: pending.id, seq: pending.seq, settling: true]
    runIn(12, "tuyaTimedOut", [data: token])
    runInMillis([250, 650, 2500][retries], "verifyTuya", [data: token])
}

def parse(message) {
    try {
        String chunk = parseMessage(message)
        if (!chunk) return
        // An ACK can trigger a new query. No frame already received can answer that query.
        def requestSeq = state.tuyaPending?.seq
        for (Map decoded : splitTuyaFrames(chunk)) {
            Map pending = state.tuyaPending
            boolean status = decoded.command == STATUS
            boolean matches = pending && pending.stage != "settling" && pending.seq == requestSeq && (
                (decoded.seq == pending.seq && decoded.command == (pending.stage == "control" ? CONTROL : DP_QUERY)) ||
                (status && (decoded.seq == 0 || decoded.seq == pending.seq)))
            if (!matches && !status) continue
            if (decoded.returnCode != 0) {
                if (matches && decoded.seq == pending.seq) failTuya("Device rejected command (code " + decoded.returnCode + ")")
                continue
            }
            Map info = [:]
            byte[] payload = decoded.payloadBytes
            if (payload.length) {
                checkTuya(payload.length % 16 == 0, "Invalid encrypted payload length")
                info = new JsonSlurper().parseText(new String(decrypt(keyBytes(), payload), "UTF-8")) as Map
            }
            // Publish only validated device reports, including unsolicited status.
            if (info.dps instanceof Map) updateStatus(info)
            // A partial or stale push is not a negative response to a write.
            if (matches && status && pending.stage == "query" && pending.wanted &&
                !pending.wanted.every { k, v -> info.dps?.get(k) == v }) continue
            if (!matches) continue
            if (pending.stage == "control") {
                unschedule("tuyaTimedOut")
                // An ACK is not proof that switch/level changed. Query the actual state.
                issueTuya(DP_QUERY, [:])
            } else if (info.dps instanceof Map && (info.dps["1"] instanceof Boolean || info.dps["2"] instanceof Number)) {
                if (pending.wanted && !pending.wanted.every { k, v -> info.dps[k] == v }) {
                    // Never replay a write. If a newer control is queued, release
                    // this transaction and let the new control verify its own state.
                    if (state.tuyaQueue) {
                        unschedule("tuyaTimedOut")
                        closeTuyaSocket()
                        state.tuyaPending = null
                        runInMillis(50, "drainTuyaQueue")
                    } else {
                        deferReadback(pending)
                    }
                    continue
                }
                unschedule("tuyaTimedOut")
                if (info.dps["1"] instanceof Boolean) {
                    // Compare native DP units without rounding fractional percentages.
                    state.confirmed = [at:now(), power:info.dps["1"], level:info.dps["2"], write:!!pending.wanted]
                }
                resumePolling()
                state.tuyaPending = null
                closeTuyaSocket()
                if (device.currentValue("commsError") != "false") sendEvent(name: "commsError", value: "false")
                if (device.currentValue("lastError") != "none") sendEvent(name: "lastError", value: "none")
                if (state.tuyaQueue) runInMillis(50, "drainTuyaQueue")
            }
        }
    } catch (Exception e) { failTuyaSafe(e) }
}
String parseMessage(String message) {
    if (!message) return null
    checkTuya(message.length() <= MAX_FRAME_BYTES * 6, "Oversized LAN response")
    if (message ==~ /(?i)[0-9a-f]+/ && message.length() % 2 == 0) return message.toLowerCase()
    def matcher = message =~ /(?:^|[,\s])payload:\s*([^,]+)/
    if (!matcher.find()) return null
    String body = matcher.group(1).trim()
    if (body ==~ /(?i)[0-9a-f]+/ && body.length() % 2 == 0) return body.toLowerCase()
    checkTuya(body ==~ /[A-Za-z0-9+\/]*={0,2}/ && body.length() % 4 == 0, "Invalid LAN payload encoding")
    byte[] raw = body.decodeBase64()
    // Hubitat RAW/HEX_STRING responses contain Base64-encoded ASCII hex.
    // Also accept raw binary Base64, but never guess a cipher payload's boundaries.
    String ascii = new String(raw, "ISO-8859-1")
    if (ascii ==~ /(?i)[0-9a-f]+/ && ascii.length() % 2 == 0) return ascii.toLowerCase()
    return raw.encodeHex().toString()
}
List<Map> splitTuyaFrames(String chunk) {
    checkTuya(chunk != null && chunk.length() % 2 == 0 && chunk ==~ /(?i)[0-9a-f]*/, "Invalid hex response")
    String old = now() - ((state.tuyaRxAt ?: 0) as Long) <= 15000L ? (state.tuyaRx ?: "") : ""
    String buffer = old + chunk.toLowerCase()
    checkTuya(buffer.length() <= MAX_FRAME_BYTES * 4, "Receive buffer limit exceeded")
    state.tuyaRxAt = now()
    List<Map> frames = []
    while (buffer) {
        int prefix = buffer.indexOf("000055aa")
        if (prefix < 0) {
            // Retain only a possible split prefix, not arbitrary orphan ciphertext.
            int keep = 0
            for (int n = 2; n <= 6 && n <= buffer.length(); n += 2) {
                if (buffer.endsWith("000055aa".substring(0, n))) keep = n
            }
            buffer = keep ? buffer.substring(buffer.length() - keep) : ""
            break
        }
        buffer = buffer.substring(prefix)
        if (buffer.length() < 32) break
        long length = Long.parseLong(buffer.substring(24, 32), 16)
        checkTuya(length >= 12 && length <= MAX_FRAME_BYTES - 16, "Invalid frame length")
        int fullLength = ((16 + length) * 2) as Integer
        if (buffer.length() < fullLength) break
        String frame = buffer.substring(0, fullLength)
        // Validate framing and CRC before yielding anything to decryption.
        frames << extractPayload(frame.decodeHex())
        buffer = buffer.substring(fullLength)
    }
    state.tuyaRx = buffer
    return frames
}
private byte[] byteSlice(byte[] value, int start, int end) {
    checkTuya(start >= 0 && end >= start && end <= value.length, "Invalid byte slice")
    byte[] out = new byte[end - start]
    for (int i = 0; i < out.length; i++) out[i] = value[start + i]
    return out
}
private long readUnsignedInt(byte[] value, int pos) {
    return ((value[pos] & 255L) << 24) | ((value[pos + 1] & 255L) << 16) |
        ((value[pos + 2] & 255L) << 8) | (value[pos + 3] & 255L)
}
Map extractPayload(byte[] frame) {
    checkTuya(frame != null && frame.length >= 28 && frame.length <= MAX_FRAME_BYTES, "Invalid frame size")
    checkTuya(readUnsignedInt(frame, 0) == PREFIX_55AA_VALUE, "Invalid frame prefix")
    checkTuya(readUnsignedInt(frame, 12) == frame.length - 16, "Frame length mismatch")
    checkTuya(readUnsignedInt(frame, frame.length - 4) == SUFFIX, "Invalid frame suffix")
    long expected = calculateCRC32(frame, frame.length - 8) & 0xffffffffL
    checkTuya(readUnsignedInt(frame, frame.length - 8) == expected, "CRC mismatch")
    int start = 20
    int end = frame.length - 8
    // Responses contain a four-byte return code, then an optional 15-byte 3.3 header.
    if (end - start >= 3 && frame[start] == 0x33 && frame[start + 1] == 0x2e && frame[start + 2] == 0x33) {
        checkTuya(end - start >= 15, "Truncated version header")
        start += 15
    }
    return [seq: readUnsignedInt(frame, 4), command: readUnsignedInt(frame, 8),
        returnCode: readUnsignedInt(frame, 16), payloadBytes: byteSlice(frame, start, end)]
}
String decryptPayload(String hex, byte[] key) {
    Map frame = extractPayload(hex.decodeHex())
    checkTuya(frame.returnCode == 0, "Device rejected command")
    byte[] payload = frame.payloadBytes
    if (!payload.length) return JsonOutput.toJson([returnCode: frame.returnCode])
    checkTuya(payload.length % 16 == 0, "Invalid encrypted payload length")
    return new String(decrypt(key, payload), "UTF-8")
}
def updateStatus(Map response) {
    state.remove("confirmed")
    Map dps = response.dps
    if (!(dps instanceof Map)) return
    if (dps["2"] != null) {
        checkTuya(dps["2"] instanceof Number && dps["2"] >= 0 && dps["2"] <= 1000, "Invalid brightness report")
    }
    if (dps["1"] instanceof Boolean) {
        String power = dps["1"] ? "on" : "off"
        if (device.currentValue("switch") != power) sendEvent(name: "switch", value: power)
    }
    if (dps["2"] instanceof Number) {
        int level = (dps["2"] / 10).intValue()
        if (device.currentValue("level") != level) sendEvent(name: "level", value: level)
    }
}
def sendLanCmd(int seq, int command, String payload) {
    byte[] message = encodeMessage(seq, command, payload, keyBytes())
    getAddress() // Validate before opening a socket.
    if (!state.tuyaSocketOpen) {
        interfaces.rawSocket.connect(getDataValue("host"), getDataValue("port").toInteger(),
            byteInterface: true, readDelay: 25)
        state.tuyaSocketOpen = true
    }
    // Let the caller report failure; never pretend a failed send succeeded.
    interfaces.rawSocket.sendMessage(HexUtils.byteArrayToHexString(message))
    LOG.debug "Tuya request sent (command " + command + ", sequence " + seq + ")"
}
private void closeTuyaSocket() {
    state.tuyaSocketOpen = false
    try { interfaces.rawSocket.close() } catch (Exception ignored) { }
}
def socketStatus(String message) {
    // Status callbacks have no transaction ID and may arrive after our own close.
    // Do not let a late close/error abort a newer request or initiate a replay.
    // Send exceptions and the transaction watchdog report communication failures.
    LOG.debug "Tuya socket status received"
}
def getAddress() {
    String host = getDataValue("host")
    checkTuya(host != null && host ==~ /(?:\d{1,3}\.){3}\d{1,3}/ &&
        host.tokenize(".").every { it.toInteger() <= 255 }, "Set a valid device IPv4 address")
    int port = (getDataValue("port") ?: "6668").toInteger()
    checkTuya(port > 0 && port <= 65535, "Set a valid device port")
    return host + ":" + port
}
def getRefreshSeconds() {
    return Math.max(30, Math.min(3600, (getDataValue("pollRefresh") ?: "60").toInteger()))
}

/* -------------------------------------------------------
 * Encoding methods
 */
byte[] encodeMessage(int seqno, int cmd, String payload, byte[] localKey) {
    byte[] encrypted = encrypt(localKey, payload)

    if (cmd == DP_QUERY) {
        return packMessage(seqno, cmd, encrypted, localKey)
    }

    return buildFrame(seqno, cmd, encrypted, true)
}

// Retain the existing helper used by the offline frame fixtures.
byte[] packMessage(int seqno, int cmd, byte[] payload, byte[] localKey) {
    return buildFrame(seqno, cmd, payload, false)
}

private byte[] buildFrame(int seqno, int cmd, byte[] payload, boolean versioned) {
    // The optional 15-byte header is ASCII 3.3 followed by twelve zero bytes.
    int offset = versioned ? 31 : 16
    int end = offset + payload.length
    byte[] frame = new byte[end + 8]
    writeIntToBuffer(frame, 0, PREFIX_55AA_VALUE)
    writeIntToBuffer(frame, 4, seqno)
    writeIntToBuffer(frame, 8, cmd)
    writeIntToBuffer(frame, 12, frame.length - 16)
    if (versioned) {
        frame[16] = 0x33
        frame[17] = 0x2E
        frame[18] = 0x33
    }
    for (int i = 0; i < payload.length; i++) frame[offset + i] = payload[i]
    writeIntToBuffer(frame, end, calculateCRC32(frame, end))
    writeIntToBuffer(frame, end + 4, SUFFIX)
    return frame
}

/* Helper method to write an integer to a byte array at a given position */
void writeIntToBuffer(byte[] buffer, int pos, int value) {
    buffer[pos] = (byte) ((value >> 24) & 0xFF)
    buffer[pos + 1] = (byte) ((value >> 16) & 0xFF)
    buffer[pos + 2] = (byte) ((value >> 8) & 0xFF)
    buffer[pos + 3] = (byte) (value & 0xFF)
}

// Reflected IEEE CRC-32. Each entry starts at its byte index and undergoes
// eight right shifts, XORing 0xEDB88320 after each shifted-out one bit.
// A constant table avoids initializing it in the hub's per-message path.
@Field private static final int[] CRC_BYTE = [
    0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3,
    0x0EDB8832, 0x79DCB8A4, 0xE0D5E91E, 0x97D2D988, 0x09B64C2B, 0x7EB17CBD, 0xE7B82D07, 0x90BF1D91,
    0x1DB71064, 0x6AB020F2, 0xF3B97148, 0x84BE41DE, 0x1ADAD47D, 0x6DDDE4EB, 0xF4D4B551, 0x83D385C7,
    0x136C9856, 0x646BA8C0, 0xFD62F97A, 0x8A65C9EC, 0x14015C4F, 0x63066CD9, 0xFA0F3D63, 0x8D080DF5,
    0x3B6E20C8, 0x4C69105E, 0xD56041E4, 0xA2677172, 0x3C03E4D1, 0x4B04D447, 0xD20D85FD, 0xA50AB56B,
    0x35B5A8FA, 0x42B2986C, 0xDBBBC9D6, 0xACBCF940, 0x32D86CE3, 0x45DF5C75, 0xDCD60DCF, 0xABD13D59,
    0x26D930AC, 0x51DE003A, 0xC8D75180, 0xBFD06116, 0x21B4F4B5, 0x56B3C423, 0xCFBA9599, 0xB8BDA50F,
    0x2802B89E, 0x5F058808, 0xC60CD9B2, 0xB10BE924, 0x2F6F7C87, 0x58684C11, 0xC1611DAB, 0xB6662D3D,
    0x76DC4190, 0x01DB7106, 0x98D220BC, 0xEFD5102A, 0x71B18589, 0x06B6B51F, 0x9FBFE4A5, 0xE8B8D433,
    0x7807C9A2, 0x0F00F934, 0x9609A88E, 0xE10E9818, 0x7F6A0DBB, 0x086D3D2D, 0x91646C97, 0xE6635C01,
    0x6B6B51F4, 0x1C6C6162, 0x856530D8, 0xF262004E, 0x6C0695ED, 0x1B01A57B, 0x8208F4C1, 0xF50FC457,
    0x65B0D9C6, 0x12B7E950, 0x8BBEB8EA, 0xFCB9887C, 0x62DD1DDF, 0x15DA2D49, 0x8CD37CF3, 0xFBD44C65,
    0x4DB26158, 0x3AB551CE, 0xA3BC0074, 0xD4BB30E2, 0x4ADFA541, 0x3DD895D7, 0xA4D1C46D, 0xD3D6F4FB,
    0x4369E96A, 0x346ED9FC, 0xAD678846, 0xDA60B8D0, 0x44042D73, 0x33031DE5, 0xAA0A4C5F, 0xDD0D7CC9,
    0x5005713C, 0x270241AA, 0xBE0B1010, 0xC90C2086, 0x5768B525, 0x206F85B3, 0xB966D409, 0xCE61E49F,
    0x5EDEF90E, 0x29D9C998, 0xB0D09822, 0xC7D7A8B4, 0x59B33D17, 0x2EB40D81, 0xB7BD5C3B, 0xC0BA6CAD,
    0xEDB88320, 0x9ABFB3B6, 0x03B6E20C, 0x74B1D29A, 0xEAD54739, 0x9DD277AF, 0x04DB2615, 0x73DC1683,
    0xE3630B12, 0x94643B84, 0x0D6D6A3E, 0x7A6A5AA8, 0xE40ECF0B, 0x9309FF9D, 0x0A00AE27, 0x7D079EB1,
    0xF00F9344, 0x8708A3D2, 0x1E01F268, 0x6906C2FE, 0xF762575D, 0x806567CB, 0x196C3671, 0x6E6B06E7,
    0xFED41B76, 0x89D32BE0, 0x10DA7A5A, 0x67DD4ACC, 0xF9B9DF6F, 0x8EBEEFF9, 0x17B7BE43, 0x60B08ED5,
    0xD6D6A3E8, 0xA1D1937E, 0x38D8C2C4, 0x4FDFF252, 0xD1BB67F1, 0xA6BC5767, 0x3FB506DD, 0x48B2364B,
    0xD80D2BDA, 0xAF0A1B4C, 0x36034AF6, 0x41047A60, 0xDF60EFC3, 0xA867DF55, 0x316E8EEF, 0x4669BE79,
    0xCB61B38C, 0xBC66831A, 0x256FD2A0, 0x5268E236, 0xCC0C7795, 0xBB0B4703, 0x220216B9, 0x5505262F,
    0xC5BA3BBE, 0xB2BD0B28, 0x2BB45A92, 0x5CB36A04, 0xC2D7FFA7, 0xB5D0CF31, 0x2CD99E8B, 0x5BDEAE1D,
    0x9B64C2B0, 0xEC63F226, 0x756AA39C, 0x026D930A, 0x9C0906A9, 0xEB0E363F, 0x72076785, 0x05005713,
    0x95BF4A82, 0xE2B87A14, 0x7BB12BAE, 0x0CB61B38, 0x92D28E9B, 0xE5D5BE0D, 0x7CDCEFB7, 0x0BDBDF21,
    0x86D3D2D4, 0xF1D4E242, 0x68DDB3F8, 0x1FDA836E, 0x81BE16CD, 0xF6B9265B, 0x6FB077E1, 0x18B74777,
    0x88085AE6, 0xFF0F6A70, 0x66063BCA, 0x11010B5C, 0x8F659EFF, 0xF862AE69, 0x616BFFD3, 0x166CCF45,
    0xA00AE278, 0xD70DD2EE, 0x4E048354, 0x3903B3C2, 0xA7672661, 0xD06016F7, 0x4969474D, 0x3E6E77DB,
    0xAED16A4A, 0xD9D65ADC, 0x40DF0B66, 0x37D83BF0, 0xA9BCAE53, 0xDEBB9EC5, 0x47B2CF7F, 0x30B5FFE9,
    0xBDBDF21C, 0xCABAC28A, 0x53B39330, 0x24B4A3A6, 0xBAD03605, 0xCDD70693, 0x54DE5729, 0x23D967BF,
    0xB3667A2E, 0xC4614AB8, 0x5D681B02, 0x2A6F2B94, 0xB40BBE37, 0xC30C8EA1, 0x5A05DF1B, 0x2D02EF8D
] as int[]

int calculateCRC32(byte[] data, int length) {
    int crc = -1
    for (int i = 0; i < length; i++) {
        crc = (crc >>> 8) ^ CRC_BYTE[(crc ^ data[i]) & 255]
    }
    return ~crc
}

/* encrypt the payload part of the message */
byte[] encrypt(byte[] key, String plaintext) {
    SecretKeySpec secretKey = new SecretKeySpec(key, "AES")

    // Create AES cipher instance in ECB mode
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, secretKey)

    byte[] plainBytes = plaintext.getBytes("UTF-8")

    // Perform encryption
    cipher.doFinal(plainBytes)
}

/* decrypt the payload part of the response */
byte[] decrypt(byte[] key, byte[] encrypted) {
    checkTuya(encrypted.length > 0 && encrypted.length % 16 == 0, "Invalid encrypted payload length")

    SecretKeySpec secretKey = new SecretKeySpec(key, "AES")

    // Create AES cipher instance in ECB mode PKCS5Padding
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
    cipher.init(Cipher.DECRYPT_MODE, secretKey)

    // Perform decryption
    cipher.doFinal(encrypted)
}

@Field private final Map LOG = [
    debug: { s -> if (settings.logEnable) log.debug(s) },
    warn: { s -> log.warn(s) }
].asImmutable()
