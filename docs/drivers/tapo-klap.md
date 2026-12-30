# Tapo KLAP LAN driver

Version 1.2.3 retains the existing driver name and preference keys. No bridge is
required. This is separate from the TPAP driver; do not change Island's TPAP
assignment to use it.

## Changes

- Asynchronous callbacks drive handshake1, handshake2, requests and command
  read-back. There are no blocking sleeps or callback-result polling loops.
- One transaction at a time, a bounded 16-command queue, coalesced refreshes,
  stale-callback rejection, and a 15-second watchdog protect session sequencing.
- Keys, IV base, signature material and handshake seed are Base64 strings in
  persistent state. Legacy raw-byte sessions are discarded on the next request.
- Saving preferences validates and saves the address before refreshing, and
  invalidates the prior session and pending callbacks.
- Password hashing preserves the exact UTF-8 password, including surrounding
  whitespace. Existing username trimming is unchanged.
- Corrected the initial sequence derivation to use the last four bytes of the
  SHA-256 IV hash, matching python-kasa and independent vectors.
- Switch/level events come from device read-back, not optimistic command state.
  Level zero sends Off; optional transition duration remains unsupported.
- Session material and HTTP exception bodies are not logged. Session seeds use
  SecureRandom. Base64 storage is not encryption: protect Hubitat administration
  and backups.

## Background authentication

Each successful login and status read schedules the next renewal in a fixed
nine-minute cycle. The session still expires after ten minutes. Status reads
and writes do not extend that deadline. The first renewal may happen earlier
to align with the device's slot. Shorter first intervals also apply when an
older session has little time left.

The two drivers use the same clock and different offsets based on Hubitat
device IDs. The 13 KLAP and five TPAP assignments tested on December 27,
2026 have recurring slots at least 23 seconds apart, including across the
cycle boundary. The original KLAP group keeps its slots. The second group
starts with device 170 and uses separate offsets for renewals and normal
polls so that new plugs do not coincide with kitchen dimmers. This spacing is specific to these assignments. A new device
or a busy hub can change the observed gaps. The offline schedule test uses
both driver files, so keep them together when running the tests.

A busy device defers renewal for five seconds. A command arriving during
a renewal handshake can take the place of the unsent status request. The
driver still reads back the result. Subsequent commands stay in order.
Scheduled renewals respect authentication blocks and cooldowns. They add
background traffic even when the configured status polling interval is long.

## Failure handling and upgrade

Save the new source in the existing **Tapo KLAP LAN Device** driver entry.
On each idle device, use **Initialize** once after the upgrade. This
applies existing preferences and staggers the first poll over 1–30 seconds.
Check Scheduled Jobs for both `poll` and `renewKlapSession` after the read.
Do not change working credentials.

Failed/ambiguous requests discard queued work and the session, without replaying
commands. Ordinary failures impose a five-minute cooldown. A refused handshake
or challenge mismatch blocks authentication until Save Preferences
or Reset Session. Initialize preserves lockouts and cooldowns.
Investigate settings and protocol compatibility before resetting.
Polling is bounded to 30–3600 seconds. If a renewal is missed, the next
request reconnects on expiry or signed sequence exhaustion. Successful
reads set commsError=false and lastError=none.

## Offline regression tests

Run from the repository root:

    groovy tests/drivers/tapo-klap-tests.groovy

The harness requires the existing venv with cryptography and tests the actual
driver with fake credentials and mocked Hubitat callbacks. Independent Python
vectors cover both KLAP versions, password hashing, key derivation, sequence
numbers and AES frames. Lifecycle tests serialize state between callbacks and
cover IP updates, read-back, queues, stale callbacks, authentication blocking,
timeouts and session migration. The suite sends no network requests.

## Hubitat verification — 2026-09-19

Saved and compiled in existing driver entry 893, used by ten KLAP devices.
Kitchen Sink Light (device 76, 192.168.5.217) completed a fresh handshake and
encrypted status read, then reused the persisted session for a second refresh.
The sequence incremented by one across executions; all three stored key fields
were strings. Final state: commsError=false, lastError=none, on, level 62, no
active or queued work. No power or brightness commands were sent. Other KLAP
devices were not individually tested; Island's TPAP driver was unchanged.

Protocol reference: the local python-kasa implementation, corresponding to
https://github.com/python-kasa/python-kasa/blob/master/kasa/transports/klaptransport.py.

## Renewal timing on the C-7 · December 28

Temporary log markers timed one naturally scheduled renewal for each of
13 KLAP devices. All succeeded. No login was forced. The production driver
was restored and verified with all 13 renewal schedules intact.

| Sample | Total ms | First exchange ms | Second exchange ms | Status exchange ms | Other ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Median across 13 | 210 | 30 | 19 | 38 | 117 |
| Great Room Sconces | 1,260 | 550 | 302 | 297 | 111 |
| Christmas Tree Plug | 210 | 28 | 19 | 46 | 117 |
| Den Fireplace Lights | 198 | 21 | 18 | 42 | 117 |

Exchange time runs from just before the asynchronous HTTP call through
callback entry. It includes network delay, device processing and Hubitat
callback scheduling. The remaining column includes driver and scheduler
work. Medians are independent. Great Room Sconces spent 1,149 ms in the
three exchanges, with no unusual increase in other work. All other
renewals took 192–291 ms. The previous 5,276 ms maximum did not recur.

These results support retaining staggered renewals. Investigate network
quality and device response before changing authentication logic. The
Mac ping samples in tuya-lan.md also showed intermittent delays on the
Sconces and Christmas Tree Plug. They used a different network path from
the hub and cannot isolate the cause of a given renewal.
