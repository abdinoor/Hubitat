# Live LAN driver benchmark · 2026-12-27

The deployment goal was to validate the four drivers on the C-7, restore
missing polling schedules, and reduce runtime and redundant work without
changing device identities or switching loads. The hub ran 2.5.3.133.

## Deployment and verification

The original sources matched `aacf7ea` after trimming outer whitespace.
The first deployment used `00a5483`. The final Kasa and Tuya versions include
the follow-up changes described below. Each update used the existing shared
driver entry, so all its assignments changed together. No preferences or
automation rules were edited. Initialize was used for missing schedules and
Refresh for status checks. No on, off, level, or reboot commands were issued.

| Driver | Original → final hub source revision | Healthy / assigned | Future poll before → after |
| --- | --- | ---: | ---: |
| Kasa | 109 → 111 | 11 / 19 | 0 → 19 |
| Tapo KLAP | 62 → 63 | 9 / 9 | 3 → 9 |
| Tapo TPAP | 4 → 5 | 5 / 5 | 3 → 5 |
| Tuya | 383 → 386 | 3 / 7 | 1 → 7 |

All final sources were retrieved from the hub and compared with the local
files. Device assignments and enabled flags were unchanged. The verification
snapshot had zero pending events across these 40 entries. Health means
`commsError=false` and does not establish physical actuation.

Eight Kasa entries reported timeouts. They correspond to seven unique
addresses, including two outlets on a single KP200. A direct read-only UDP
system information query from the Mac timed out at six of the seven addresses
and was refused at one. The same query succeeded on the healthy benchmark
device. Three Tuya entries reported no route to host. A fourth rejected the
status request with code 1. The cause of those failures is undetermined.
No credentials or addresses were changed.

## Runtime per refresh

One representative device per driver received one warm-up and six measured
refreshes per pass. Each round read Hubitat device statistics, submitted the
four refreshes in order, waited 2.5 seconds and read statistics again. The
table shows median changes in cumulative driver runtime, in milliseconds.
The call counts include callbacks. These measurements do not represent
wall-clock command latency, CPU utilization, or time to change a physical light.

| Driver | Baseline | First deployment | Final | Calls per refresh before → final |
| --- | ---: | ---: | ---: | ---: |
| Kasa | 24 | 59 | 57.5 | 2 → 2 |
| Tapo KLAP | 101 | 67.5 | 76 | 3 → 2 |
| Tapo TPAP | 134.5 | 104 | 94.5 | 3 → 2 |
| Tuya | 169.5 | 181 | 161 | 3 → 2 |

Two Tuya windows included four calls instead of the expected two, consistent
with overlapping scheduled work. Those windows were excluded from the two
post-deployment medians. Including them gives 182 and 169 ms respectively.
The first pass used the original seven active schedules. One Kasa schedule
was restored before the second pass and the remaining 32 before the final pass.
The samples are small and the hub remained in service. Tapo showed lower
runtime in both passes. Tuya's small change is inconclusive. Kasa became
slower. Its timeout watchdog was retained because it exposed otherwise
silent failures. The measurements do not isolate the watchdog's cost.
Restoring 33 schedules changes overall load, so the historical runtime
percentages in [the baseline review](lan-driver-review.md) are not directly
comparable with these per-refresh measurements.

### Raw runtime deltas in round order (ms)

| Driver | Baseline | First deployment | Final |
| --- | --- | --- | --- |
| Kasa | 25, 24, 22, 24, 23, 52 | 55, 63, 55, 75, 63, 55 | 59, 100, 90, 56, 55, 51 |
| Tapo KLAP | 129, 106, 96, 93, 95, 136 | 63, 90, 100, 72, 63, 60 | 54, 63, 87, 82, 119, 70 |
| Tapo TPAP | 149, 140, 129, 109, 106, 187 | 154, 112, 97, 103, 100, 105 | 86, 133, 77, 103, 70, 110 |
| Tuya | 179, 180, 163, 148, 176, 130 | 191, 156, 147, 183, 181, 268* | 161, 140, 131, 348*, 177, 232 |

Asterisks mark the extra-call windows.

## Follow-up changes

Kasa 1.1.1 and Tuya 1.1.3 slow periodic polling after repeated read failures.
The delay doubles starting after two failures, up to 15 minutes for the
deployed intervals. Longer user intervals remain intact. Successful reads
restore the configured interval. Manual commands and refreshes stay available.
Two failing Tuya devices with 60-second settings scheduled their next polls
120 seconds out after repeated failures.
Tuya now builds outbound frames in one buffer and computes CRC-32 directly
over the relevant bytes with a four-bit lookup table.

The 91 production-driver tests passed under Groovy 2.4.21 / Java 8 and
Groovy 4.0.24 / Java 23. The 27 legacy Tuya tests also passed on Groovy 4.

## Fleet polling and Kasa refresh follow-up · December 27

Kasa 1.1.2 decodes the sysinfo response in bulk. Each successful read clears
a token instead of deleting a scheduled job. The ten-second callback still
runs, checks that its token belongs to the current outstanding read and
returns immediately on success. There is one extra callback per successful
read. Tracing showed that scheduling and then deleting a job dominated
refresh cost. Changing only the decoder and retaining cancellation yielded
medians of 52, 43 and 48 ms on the same three devices.

| Kasa device | Original median ms | With bulk decode and token ms |
| --- | ---: | ---: |
| Basement | 52 | 19 |
| Garage | 52 | 19 |
| Powder Room | 57 | 19 |

These are differences in cumulative Hubitat device runtime, including the
timeout callback in the new implementation. Each pass discarded a warm-up.
The baseline used seven two-call samples per device. The new pass used four
three-call samples each except Basement, where one five-call window was
excluded. Including that window changes the Basement median to 22 ms. These
small samples measure processing cost, not visible response time. A live
check confirmed that the healthy Basement device cleared its pending token
before timeout while an unreachable Piano Light retained it until timeout.

### Poll layout

All four standalone drivers expose Align Polling. It replaces only the
periodic poll job. It does not send a request, clear a session or reset
failure counts. The initial correction can move one poll by up to half a
normal interval in either direction. Later jobs correct drift against the
same position on the hub clock. The existing Tapo startup spread and
nine-minute renewal schedules are independent.

For this installation 33 devices have a five-minute preference. Their IDs
map to 47 positions spread over 50 six-second slots. Kasa and KLAP use a
stride of seven with different offsets. TPAP uses a stride of three. These
polls fall one second into each slot. Tuya uses the fourth second to fit its
30, 60 and 180 second periods between them. The constants were selected for
the installed IDs. Unrelated installs or new devices can have collisions.

Before rollout the 33 devices shared 24 distinct positions with a peak of
four at once. After Align Polling, the live schedule showed 33 distinct
positions and 40 future polls. All 14 Tapo renewals were present. Four Kasa
and four Tuya devices still had communication errors. Their polls retain
exponential backoff. Scheduled times do not guarantee actual execution
times when the hub is busy.

Run `groovy tests/integration/fleet-poll-tests.groovy` from the project root. The fixture
checks the current ID set across 45 minutes, covering 567 nominal reads,
with a minimum gap of three seconds. It also checks late execution, backoff
and overlap with each device's own renewal. Update the fixture when changing
the device mix. For rollback restore all four driver sources from 2f2270f
and initialize each during a quiet period to replace the jobs.

A final check with aligned polling issued five refreshes each to Basement,
Garage and Powder Room. Total runtimes were 160, 107 and 114 ms across
15 calls per device, or 32, 21.4 and 22.8 ms per refresh. All three stayed
healthy. These are batch means, separate from the single-refresh medians.

## Local TP-Link inventory follow-up

Run the read-only inventory from the repository root using the project's
Python environment. The local installation has python-kasa 0.10.2. Discovery
was also checked in an isolated 0.13.0 environment. Pass the LAN broadcast
address for the interface connected to the devices.

```sh
venv/bin/python -m tools.discovery.kasa_inventory --hub 192.168.4.48 --target 192.168.7.255
```

The script compares [python-kasa discovery](https://python-kasa.readthedocs.io/en/latest/guides/discover.html)
against Hubitat's device list and writes CSV to standard output. It never
calls a Hubitat command or edits a device. A hardware match uses the MAC
and outlet suffix where applicable. An IP-only match needs separate identity
verification before changing addresses. A missing response can be packet
loss. Repeat discovery before investigating a missing device.

The December 27 reconciliation found 35 TP-Link units with 36 Hubitat
entries, including a two-outlet KP200. The updated fixture covers 18 Kasa,
13 KLAP, five TPAP and seven Tuya entries. This replaces the earlier
40-entry schedule with 594 nominal polls over 45 minutes. The 18 Tapo
renewal slots remain at least 23 seconds apart.

## Kasa 1.1.4 timeout cancellation · December 28

C-7 driver 697 revision 124 cancels statusTimedOut after publishing a valid
pending status. A write ACK, malformed packet or missing outlet cannot disarm
the watchdog. Serial checks still protect against a callback already dispatched.
The ten-second timeout and failure backoff are unchanged.

Before deployment five successful refreshes left five timeout jobs on each of
Basement, Garage and Powder Room. After deployment the same test left only
the normal poll on all three. A repeat covering the timeout window measured
10 calls for five refreshes on each device and 128, 128 and 131 ms total
device runtime respectively. That averages 25.8 ms per refresh. The baseline
included extra work on two devices. The evidence supports fewer callbacks,
but does not establish a reduction in CPU use. All 18 entries retained a
poll and reported healthy communication. Only read commands were used.
