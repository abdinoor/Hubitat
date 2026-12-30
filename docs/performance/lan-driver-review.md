# LAN driver review · 2026-12-27

For the subsequent deployment and live results, see the [hub benchmark](lan-benchmark.md).

## Goal and scope

Establish a read-only baseline for all four deployed LAN drivers, improve
correctness and reduce redundant work locally, and verify the changes offline.
Keep existing driver names, settings, device assignments and command interfaces.
No driver was installed, no statistics were reset and no device command was sent.

## Hub baseline

The C-7 ran platform 2.5.3.133. All four deployed sources matched Git
`aacf7ea` after trimming surrounding whitespace. All 40 assignments were enabled.
Hubitat reported 11 days, 11 hours, 4 minutes and 17 seconds of device statistics.
All device drivers together accounted for 1.5% of elapsed time.

| Driver | Hub revision | Devices | Calls | Runtime (ms) | Share of device runtime | Poll jobs with a next run |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Kasa | 109 | 19 | 3,837 | 70,344 | 0.48% | 0 |
| Tapo KLAP | 62 | 9 | 37,560 | 1,828,157 | 12.59% | 3 |
| Tapo TPAP | 4 | 5 | 41,071 | 5,129,195 | 35.34% | 3 |
| Tuya | 383 | 7 | 99,564 | 7,319,027 | 50.42% | 1 |

One Tuya device accounted for 99,385 calls and 50.21% of all device runtime.
These figures include scheduled work and callbacks. They cannot establish
command latency or predict what all 40 devices would cost with polling active.

Two scheduler snapshots 185 seconds apart showed future poll times for seven
devices each time. The other 14 Tapo and Tuya jobs had blank next runs.
Kasa had no listed poll jobs. A missing schedule alone cannot establish device
reachability. The cause of the blank next runs remains unconfirmed.

The retained log sample (December 23–27) included 31 Tuya read-back mismatches,
six routing failures, six response timeouts and three socket timeouts. KLAP
reported one HTTP 408. TPAP emitted 7,523 debug lines. The warnings do not
identify which packet arrived first or prove a specific cause for the mismatches.

## Changes and offline evidence

- **Kasa** restores polling on Initialize without replaying a reboot preference.
  Switch and level changes now wait for device reports. A write schedules one
  status read even if the acknowledgment is lost. A missing read triggers a
  10-second watchdog. Failed sends no longer repeat writes. Missing outlets and
  malformed replies cannot imply off. The UDP codec processes bytes in place
  and parses complete long replies without cutting them at a field name.
- **Tapo KLAP and TPAP** use the verification read to satisfy overlapping polls.
  Both reject malformed status before publishing changes and preserve authentication
  blocks and cooldowns across Initialize. Save Preferences or Reset Session
  explicitly clears them. TPAP skips unchanged metadata writes.
- **Tuya** validates framing and CRC once per received frame instead of twice.
  Late query replies cannot overwrite a newer transaction. A status push in the
  same batch as an acknowledgment cannot answer the resulting query. A partial
  push can update state without prematurely failing a pending write. A mismatched
  direct read-back still fails.
- **All four** suppress repeated events for unchanged healthy status in offline
  fixtures. The three queued drivers skip scheduling a drain when the queue is
  empty. These are reductions in work observed in code and callback tests.
  Live CPU, network traffic, automation behavior and response latency after
  installation remain unmeasured. In particular, rules that expect immediate
  Kasa events should be checked before rollout.

## Reproducing the tests

Run from the repository root with the Python fixture dependencies available
through `venv/bin/python`. The four production-driver suites passed on
Groovy 2.4.21 with Java 8 and Groovy 4.0.24 with Java 23.

| Command | Tests |
| --- | ---: |
| `groovy tests/drivers/kasa-driver-tests.groovy` | 11 |
| `groovy tests/drivers/tapo-klap-tests.groovy` | 23 |
| `groovy tests/drivers/tapo-tpap-tests.groovy` | 27 |
| `groovy tests/drivers/tuya-driver-tests.groovy` | 27 |

The separate legacy suites `groovy archive/tests/tuya-lan-tests.groovy` and
`groovy archive/tests/tuya-lan-hubitat-tests.groovy` passed 11 and 16 tests respectively
on Groovy 4. The offline stubs cannot verify Hubitat sandbox acceptance,
physical responses, or scheduler persistence across a real hub restart.
