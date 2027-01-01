# Tuya LAN Device 1.1.8

Standalone Hubitat driver for the existing Tuya 3.3 AES-ECB/CRC32 devices.
Existing preference names, device identities, and DP mapping are preserved:
DP 1 is the relay and DP 2 is brightness on a 0–1000 scale. This is not support
for Tuya 3.4/3.5 or arbitrary product datapoint mappings.

## Improvements

- Installation and preference updates share a self-contained Initialize path.
- Local keys use a password preference and are never published in new events or
  logs. Initialization removes the redundant localKey data value only when a
  configured preference is available; legacy data-only setups remain readable.
- A bounded, JSON-safe receive buffer assembles fragmented TCP frames, including
  partial prefixes and headers. Partial ciphertext is never decrypted. Stale
  fragments expire after 15 seconds; frames are limited to 64 KiB.
- Incoming prefix, declared length, suffix and CRC32 are checked before
  decryption. CRC detects corruption, not malicious tampering/authentication.
- Sequence numbers are persisted and incremented before transmission.
- Commands run one at a time with a bounded queue and a 12-second watchdog.
  An acknowledgement triggers a status query. When the device still reports
  the old value, the driver retries the read after 250 ms and again after
  650 ms. A third mismatch closes the old socket. After another 2.5 seconds,
  one final read opens a new connection. A newer control supersedes a pending
  wait, and queued controls keep their order. Each callback checks the
  transaction and sequence. Settling has its own timeout to prevent a late
  read from consuming the entire wait budget. Only validated reports produce
  switch and level events. A persistent mismatch fails without replaying
  the write.
- Binary TCP uses Hubitat's rawSocket interface, not the HubAction request/response
  path. A connection is opened for each transaction, reused for immediate
  read-back and fast checks, and closed before the final delayed check or
  on completion, failure, Initialize or uninstall. Uncorrelated socket
  status callbacks cannot abort a newer request; the watchdog bounds failures.
- Successful status reads report commsError=false and lastError=none. Errors
  contain sanitized reasons, not raw exception bodies, packets or secrets.

Use Initialize once after upgrading to apply existing settings and perform a
read-only refresh. It does not reboot the physical device. Poll intervals are
bounded to 30–3600 seconds. Level zero sends Off; transition/ramp/onTime remain
unsupported. Existing automation references and device IDs do not change.

## Restoring a Tuya device from backup

A backup can contain an outdated `localKey` even when the gateway ID and
IP address still match. Discovery broadcasts identify the device. A
successful local status read verifies the key.

On December 30, 2026, the Guest Hall 3-Way Switch appeared in both scans
at its existing address, `192.168.6.65`. The saved key failed the status
check. The current key from Tuya Cloud returned a valid local switch state
at the same address. After restoration with that key, Hubitat reported
`commsError=false` and `lastError=none`.

If the Hubitat entry still exists, try the
[in-place key repair](../operations/lan-reconcile.md#tuya-key-recovery) before deleting
it. This preserves the device ID and automation links. If the entry has
already been removed, match the discovered gateway ID to the backup and
Tuya Cloud record. Verify the current key with a read-only local status
request before saving it in the replacement device. Restore the room,
rules, dashboards and integrations that referenced the old Hubitat ID.
Use Refresh to check the reported switch state and communication status.

## Secret handling limitations

This update does not delete historical logs, events, backups, or old test fixtures
that may contain keys recorded previously. Removing an attribute declaration is
not historical-data erasure. Protect Hubitat administration/backups and do not
share old logs. If a key was disclosed outside trusted systems, rotate it through
the device's supported setup process and update the preference. No key rotation
is performed by this driver. Password masking is not encryption at rest.

## Offline tests

    groovy tests/drivers/tuya-driver-tests.groovy

The harness loads the actual production source, stubs Hubitat APIs, and sends no
network traffic. It uses fake credentials and independent Python cryptography
and zlib vectors from tests/vectors/tuya_vectors.py (requires the existing venv).
Coverage includes every frame split boundary, state serialization, checksum and
length failures, sequence progression, lifecycle, command acknowledgement and
read-back, queue limits, stale timeouts, transport failures and secret logging.

The older archive/tests/tuya-lan-tests.groovy and archive/tests/tuya-lan-hubitat-tests.groovy files contain
copied implementations and historical fixtures. They are not the regression
suite for this updated production driver.

## Initial 1.1.0 deployment verification (2026-09-19)

Hubitat accepted and saved version 1.1.0 in the existing Tuya LAN Device driver
(driver 699); device assignments were preserved. All 20 offline regression
tests passed under Groovy 4 and Groovy 2.4.21.

Read-only Initialize/status checks on Kitchen Hall Lights (133) and Dining Room
Light (84) timed out. Kitchen Hall's TCP port 6668 was reachable, but that alone
does not establish a successful Tuya exchange. The driver reported commsError
without publishing an optimistic switch/level change. No power or brightness
commands were sent. Live status/control success remains unverified; the cause
of these timeouts has not been established.

## 1.1.1 transport regression correction

The user confirmed Kitchen Hall control worked before 1.1.0 and still worked in
the Tuya app. The exact encrypted read requests generated inside Hubitat were
sent directly from the development computer: the standard command 10 received
a response in about 0.17 seconds and the alternate command 13 in about 0.22
seconds. Hubitat's HubAction path timed out on these requests. Switching the
same standard query to binary rawSocket inside Hubitat produced a successfully
decrypted status report (on, level 52), commsError=false and lastError=none.
No key change, device reset, alternate-query fallback or lighting command was
needed. The exact internal reason HubAction timed out is not established.

Temporary diagnostic commands and packet capture were removed from the final
driver; Initialize clears their temporary state fields. The suite now has 24
passing tests on both Groovy 4 and Groovy 2.4.21, including socket lifecycle,
connect/send failures and late socket-status callbacks.

The clean 1.1.1 source was saved in shared Hubitat driver 699 and verified after
reloading the editor. Kitchen Hall completed Initialize and a subsequent Refresh
with on/52; Dining Room (84) completed Initialize with off/100. Both reported
commsError=false, lastError=none, empty queues, no pending request and a closed
socket after completion. Kitchen Hall's temporary diagnostic state was absent.
Only read-only device requests were sent during these checks; physical command
execution was not exercised. Other devices sharing driver 699 were not individually
tested.

## 1.1.3 live deployment

The driver builds each request in one buffer and calculates the frame CRC
without copying the entire packet. Repeated failed status reads slow scheduled
polls without changing the saved interval. A successful read restores normal
polling. See the [hub benchmark](../performance/lan-benchmark.md) for results and limitations.

## Refresh timing on the C-7 · December 27

Version 1.1.6 changes the socket read delay from 150 to 25 ms and processes
one byte per CRC lookup. The parser still waits for complete validated
frames. The transaction keeps its 12-second timeout, and completed reads
cancel it. A trial retaining idle timeout callbacks increased the number
of scheduled jobs and showed no reliable saving.

Four on-hub comparisons each checked eight prefixes of a 160-byte test
buffer, lengths 160 through 153. The older CRC loop took 10 ms per batch.
The byte lookup took 6–8 ms, median 7 ms. Offline tests check each possible
single byte against the Java reference and every prefix of a 256-byte vector.

Hubitat runtime varies with socket connection time. In four instrumented
Basement Stairs reads, address validation and connection took 37–126 ms.
In separate batches of ten warm reads, the original driver used 865 ms
and the revised driver used 1082 ms, both over 20 calls. A second pair of
12-read batches on Kitchen Hall used 1228 and 1415 ms respectively over
24 calls each. The Basement windows in that run included scheduled work.

To reduce timing bias, a temporary instrumented driver selected the old
or new CRC and socket delay by sequence number in a repeating ABBA order.
The table uses the last ten completed samples per device and variant.
Elapsed time spans entry to refresh through handling the corresponding
report. Handler time adds the synchronous portions of refresh and parse,
including socket connection time. All values are medians in ms.

| Device | Elapsed before | Elapsed after | Handler before | Handler after |
| --- | ---: | ---: | ---: | ---: |
| Basement Stairs | 245.5 | 204 | 88.5 | 114 |
| Kitchen Hall | 288.5 | 227.5 | 133.5 | 128.5 |

One revised Basement sample took 3270 ms, including 3139 ms in the
handlers. It is included above. Typical replies arrived sooner, but
neither lower aggregate hub runtime nor better worst-case latency has
been established. The production source was restored and compared
with the repository after testing. For rollback use the driver in c0ab316.

## Delayed confirmations on the C-7 · December 28

Guest Hall acknowledged three automatic off commands with stale read-backs.
On the third occasion a separate status request read off while Hubitat still
showed on. The next poll corrected the hub after about three minutes.
Version 1.1.7 gives the device one additional opportunity to confirm before
declaring a mismatch. The final check is bounded and only applies after a
valid but mismatched report. Transport errors and invalid packets still fail
without replay.

A temporary virtual C-7 driver used the production queue, timers, frame
parser and validation with simulated replies and no LAN transport. The
simulated relay matched on the fourth query at about 4 seconds. An unchanged
relay produced a communication error. Both traces contained one control and
four queries. The first three queries shared the control socket in the
simulation and the last opened a new one. The test device and driver were
removed. These tests do not establish the settling time of the real relay.

## Connection reuse and network checks · December 28

The production driver continues to open a fresh connection for each
transaction. Holding an idle socket between polls is unreliable. In a
read-only TinyTuya test from the Mac, Great Room Front and Rear closed
their respective sockets after 29.95 and 30.00 idle seconds. In a separate
33-second trial the Front read failed and Rear succeeded. These switches
normally poll every 60 seconds.

For each of three devices, eight fresh TCP connections each carried three
status queries. The second and third reads started 0.3 and 1.7 seconds
after the preceding reply. All 48 follow-up reads used the original sockets.
These are Mac medians in milliseconds. The fresh column includes TCP setup
and the first query. Reused reads benefit from recent device activity as
well as the open socket, so the difference cannot all be attributed to TCP.

| Device | Connect | Fresh | Reused |
| --- | ---: | ---: | ---: |
| Basement Stairs | 55 | 131.5 | 71 |
| Great Room Front | 141.5 | 269.5 | 92.5 |
| Great Room Rear | 61.5 | 180 | 75 |

Two Mac ping samples, one packet per second per host, showed sharp
variation over time. These are ICMP reply statistics from the Mac. They
cannot establish the packet loss rate on the Ethernet hub's TCP path.

| Device | First 60 lost | First max ms | Next 150 lost | Next max ms |
| --- | ---: | ---: | ---: | ---: |
| Basement Stairs | 3 | 2,842 | 2 | 257 |
| Great Room Front | 4 | 2,058 | 1 | 277 |
| Great Room Rear | 2 | 2,194 | 1 | 196 |
| Great Room Sconces | 3 | 3,637 | 1 | 262 |
| Christmas Tree Plug | 5 | 1,937 | 2 | 1,077 |
| Den Couch Lights | 2 | 403 | 2 | 169 |

The first minute also lost one reply from the hub itself. Multiple hosts
had delays over 500 ms during the same seconds. The pattern is consistent
with intermittent shared network delay, but the Mac's own connection
also contributes. Check access point retry rates, client signal and roaming
history around an incident before attributing it to individual switches.

Timing-only driver markers captured the following C-7 medians. Connect is
the elapsed time around rawSocket.connect. Reply includes the interval from
send completion to parse entry. These columns have independent medians.

| Device | Poll count | TCP connect ms | Reply ms | Total ms | Max total ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Basement Stairs | 9 | 21 | 30 | 125 | 503 |
| Great Room Front | 4 | 45 | 67.5 | 211.5 | 693 |
| Great Room Rear | 5 | 23 | 54 | 156 | 270 |

The 693 ms Front poll spent 207 ms connecting and 383 ms awaiting the
callback. The 503 ms Basement poll spent 105 and 333 ms respectively.
The prior 11-second delay did not recur during this shorter trace. Some
samples coincided with Mac network probes, so these are diagnostic timings,
not a before-and-after speed comparison.

## Guest Hall automatic off investigation · January 1, 2027

Basic Rule 122 controls Guest Hall 3-Way Switch (237). For each retained
off command from that rule, match the next switch-off event within 15 s
on the same device. Use Hubitat timestamps throughout. The three December
30–31 intervals were 4,803, 4,527 and 4,533 ms. Upstairs Hall (82) had
five matching samples with a median of 610 ms. The event history is capped.
A missing change cannot establish that a write failed.

Guest Hall polls every 180 seconds. A switch-on first detected during a
poll starts a 60-minute rule, exactly 20 polling periods. On January 1
the hub listed both the next poll and the rule action for 10:32:40 EST.
A separate 10:29:43 connection error cleared on a manual status refresh
before the timed action. This matters because the on report can lag the
physical switch press and the queued command can overlap a poll.

The driver issues one control, reads the state after acknowledgment, and
on mismatches waits 250, 650 and 2,500 ms before successive queries. The
last query opens a new socket. Reaching that branch adds 3,400 ms plus
transport and processing time. The driver never blindly repeats the write.

During that scheduled action I sampled only driver status and sequence
counters via the hub. No diagnostic commands went to the switch during
the trace. The on event was at 09:32:40.720, the rule's off command at
10:32:41.031 (311 ms beyond one hour), and the off report at 10:32:45.363
(4,332 ms after the command). The driver progressed from sequence 988 to
990 in query, 991 settling with two retries, 992 settling with three,
then 993 idle and off. The five sequence increments fit one write and four
queries. There is no evidence of an additional poll transaction causing
that delay. The first retry was shorter than the sampling interval.

The delayed verification path explains most of the observed confirmation
time. These data cannot distinguish device settling from a cached response,
or time the physical relay. Keep the shared retry schedule. Shortening
the final wait without evidence risks returning to a stale on indication
until the next poll. A device-specific change would need paired relay and
report timing across several natural on/off cycles.
