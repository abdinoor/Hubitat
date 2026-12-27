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
percentages in [the baseline review](LAN-DRIVER-REVIEW.md) are not directly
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
