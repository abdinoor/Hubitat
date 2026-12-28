# C-7 performance measurements · December 28, 2026

**Great Room Front and Basement Stairs are the first devices to investigate.**
They accounted for 54.7% of LAN driver runtime during the timed cycle. The
largest delays occurred after scheduled handlers started. There was no
sustained queue buildup in this sample.

## Scheduled work

From 13:39:10 to 13:48:10 EST the scheduler listed 117 polls across 42
devices and 18 Tapo session renewals. Every scheduled start matched a
successful status response. The 43rd device, Dining Room, failed a poll
in the preceding observation period. It was on a 15-minute retry interval.

| Driver | Operation | Count | Median ms | P95 ms | Max ms | Slowest device |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Kasa | Poll | 32 | 138 | 439 | 539 | Play Room Light |
| Tapo KLAP | Poll | 25 | 221 | 1,340 | 1,952 | Christmas Tree Plug |
| Tapo TPAP | Poll | 9 | 174 | 362 | 362 | Kitchen Counter Lights |
| Tuya | Poll | 51 | 551 | 6,518 | 11,056 | Great Room Front Lights |
| Tapo KLAP | Renew | 13 | 350 | 5,276 | 5,276 | Great Room Sconces |
| Tapo TPAP | Renew | 5 | 1,865 | 2,782 | 2,782 | Kitchen Middle Lights |

![Scheduled poll and session renewal timings](benchmarks/2026-12-28-lan-timings.svg)

[Individual timings in CSV](benchmarks/2026-12-28-lan-timings.csv)

Across all 117 polls the median was 301 ms and P95 was 3,632 ms. Of 135
scheduled starts, 132 were within the displayed second and the other
three were at most 21 ms into the following second. The slowest poll
began at 13:43:28.353 for a displayed 13:43:28 start. During that poll,
Kitchen Island began and completed an authentication renewal in 1,728 ms.
The hub continued to service other devices.

Seven of nine Great Room Front polls and seven of eighteen Basement Stairs
polls took over a second. The Basement Stairs maximum was 6,518 ms. Compare
the network path and connection time of those two devices with Great Room
Rear before changing fleet-wide polling intervals. The measurements do not
isolate the switch, Wi-Fi, TCP connection or hub callback as the cause.

## Load and scheduling

Across 56 snapshots over about 14 minutes, the hub reported zero pending
device events, zero queued hub commands and at most one running scheduled
job per snapshot. The short-interval load average from the hub's cpuInfo
endpoint had a median of 0.17 and a maximum of 0.74 across 49 samples.
See the [Hubitat discussion of load sampling](https://community.hubitat.com/t/after-2-4-4-how-to-retrieve-cpu/162767).

In 35 snapshots spanning 536 seconds around the timed cycle, LAN drivers
accumulated 41.797 seconds of runtime. The hub recorded no app runtime
increase during this quiet interval. The figures below include callbacks.

| Family | Driver time | Share of LAN runtime |
| --- | ---: | ---: |
| Tuya | 28.893 s | 69.1% |
| Tapo TPAP | 6.900 s | 16.5% |
| Tapo KLAP | 4.089 s | 9.8% |
| Kasa | 1.915 s | 4.6% |

## Command response in retained events

The hub retained 93 automation command events from 22:15 on December 27 to
about 13:35 on December 28. The history is capped per event type. I paired a
command with the first matching switch or requested level event within 15
seconds and before another command to the same device. This excludes button
recognition and physical fade time. Repeated commands may produce no change
event, so unmatched commands cannot all be classified as failures.

| Command | Pairs | Median ms | 95th percentile ms | Max ms | Slowest device |
| --- | ---: | ---: | ---: | ---: | --- |
| On | 7 | 251 | 843 | 843 | Basement Stairs |
| Off | 21 | 206 | 614 | 1,062 | Upstairs Hall |
| Set level | 30 | 90 | 421 | 435 | Kitchen Hall |
| All | 58 | 159.5 | 614 | 1,062 | Upstairs Hall |

Two retained Kitchen Up events reached the first driver in 109 and 70 ms.
The last of seven commands took 451 and 420 ms. Both exceeded the app’s
400 ms dispatch target, which was originally measured with six targets at
Night. A Guest Bath activation at 12:35:14 took 172 ms from motion to command
and a further 123 ms to the on report. This single example took 295 ms total.

## Reliability findings

- **Guest Hall, device 83.** The timer fired within 0.4 seconds of the
  one-hour mark on three occasions. Each off command was acknowledged,
  followed by a read-back mismatch. The hub published off at the next
  three-minute poll. At 13:36:18 a direct read showed off while the hub
  still showed on. The 13:35:16.915 command was reflected on the hub at
  13:38:16.764. The physical switch-off time is unknown. Investigate a
  delayed status check after the existing fast retries, without resending
  the off command.
- **Dining Room, device 84.** The 13:35:40 poll was the only driver call
  counted for this device in the initial window. It used 3,151 ms and
  left a no-route error. Its 15-minute backoff puts the next poll outside
  the instrumented window. There were 62 no-route warnings since 22:15.
  Check power and LAN connectivity before tuning this driver for speed.
- **Play Room, device 112.** Three communication errors cleared about
  290 seconds later. This is time to the next healthy report, not proof
  of a continuous outage. Great Room Front had a socket timeout and the
  Christmas Tree Plug had an HTTP 408. Both recovered.
- **Kitchen Hall, device 133.** A request for 2% at 06:31:31 was followed
  by a read-back mismatch. The next switch report was off. Check the
  dimmer’s minimum usable level before changing the kitchen presets.

## Interpretation and limits

- The C-7 reported four processors and a load average. Its built-in
  freeOSMemoryHistory data supplied 288 five-minute observations over the
  24 hours ending at 13:31:29 EST. The median was 0.11, the 95th percentile
  0.32 and the maximum 0.87 at 21:08:20 the night before. These values are
  load averages and cannot be read as CPU utilization percentages.
- I used [Hubitat's device, app and job statistics](https://docs2.hubitat.com/en/user-interface/advanced-features/logs)
  for runtime and queue observations. A driver blocked on I/O can consume
  elapsed runtime with little CPU work. Concurrent runtimes can overlap.
  A snapshot can miss brief queues, especially while a job is executing.
- Temporary timing log lines recorded entry into poll or renewal and the
  validated response or failure in the same device's driver. These intervals
  include network time, session work, driver work and callback scheduling.
  They exclude the time before the job starts, and they do not measure
  visible light response. The published schedule only resolves whole seconds,
  so offsets within a scheduled second cannot establish scheduler delay.
- Times are local to the C-7. The 95th percentile uses nearest rank.
  The C-7 supplied all paired timestamps. Log collection and sampling
  added overhead. A single nine-minute cycle is a useful sample for finding
  outliers, not a bound on future response times.

## Final checks

All temporary markers were removed. The four restored sources matched
their pre-test copies and the workspace files. The final schedule check
found 43 polls, 13 KLAP renewals and five TPAP renewals on the expected
device IDs. Only Dining Room reported a communication error. No power,
level or reboot commands were sent by the monitoring tools.
