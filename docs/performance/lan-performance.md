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

![Scheduled poll and session renewal timings](../../benchmarks/2026-12-28-lan-timings.svg)

[Individual timings in CSV](../../benchmarks/2026-12-28-lan-timings.csv)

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

## December 29 offline comparison

The C-7 was unreachable during this comparison. These counts measure local
dispatches or model requests. They do not measure physical latency, LAN
traffic or hub CPU savings.

### What changed

Kasa, Tuya, Tapo KLAP and Tapo TPAP suppress equal switch and level commands
for less than three seconds after a validated report. A level request also
requires confirmed power on. Tuya compares native brightness units. A skipped
write never extends the window. Errors, incomplete matches, outstanding
requests, clock rollback and initialization prevent stale reuse. Only a
matching write confirmation covers a scheduled poll. The driver still arms
the next normal slot. Manual refresh, verification and authentication
renewals remain independent.

Both Tapo drivers retain their five-minute connection cooldown and existing
authentication blocks. The second consecutive failed read doubles the
periodic interval. Further failures double it up to 15 minutes, preserving
longer preferences and the existing phase correction. A valid response
restores normal scheduling. A recovered device may take longer to detect
during backoff. The healthy fleet keeps its configured cadence.

### Results

| Workload | Before | After |
| --- | ---: | ---: |
| Retained command events, eligible writes | 93 | 93 |
| Nominal poll slots requiring a read during that replay | 10,500 | 10,499 |
| Kitchen fixture calls in 1,000 controlled Day scenes | 7,000 | 4,000 |
| Controlled repeat workload, writes in 24 simulated hours | 3,096 | 2,064 |
| Controlled repeat workload, poll reads | 19,008 | 17,976 |
| Persistent outage, Tapo read attempts in 24 simulated hours | 2,592 | 1,746 |

The December 28 event replay spans 13 h 15 min from first to last event.
It uses 58 matching switch or exact level changes within 15 seconds as
proxies for confirmation. Hubitat omits unchanged reports and caps history.
Scheduled slots come from the configured 43-device phases. Actual job
timing, overlapping requests and outages may differ. This sample provides
little evidence of routine duplicate traffic.

The kitchen comparison runs the previous and current app against identical
stubs. Three of seven lights report the target level 500 ms before each
scene. The fleet stress case deliberately places one confirmed level, one
duplicate and one changed target per device per hour around a poll. The
outage case assumes all 18 Tapo devices fail one second after each attempt,
with the existing cooldown on both sides. These are controlled cases.

Run from the repository root with Groovy. Pass a private event snapshot
as an optional argument to the fleet replay for the historical comparison.
The raw household event history stays outside the repository.

```sh
groovy tests/integration/fleet-replay.groovy
before=$(mktemp -d)
git show 1bec316:Kitchen-Scene-Buttons.groovy > "$before/Kitchen-Scene-Buttons.groovy"
groovy tests/apps/kitchen-scene-tests.groovy "$before/Kitchen-Scene-Buttons.groovy"
groovy tests/apps/kitchen-scene-tests.groovy apps/kitchen-scene-buttons.groovy
```

For the live comparison, capture equal pre- and post-deployment windows
of at least 45 minutes, covering five Tapo renewal cycles. Compare driver
runtime, scheduled calls, command volume, confirmed response times and
failures by family. Check all 43 poll schedules and 18 renewal schedules.
Report changes in workload and outages alongside the timings.

### Read-only live collector

Run `venv/bin/python -B -m tools.benchmarking.lan_benchmark --minutes 45` once per window,
with deployment outside both windows. Each run samples Hubitat statistics
every 15 seconds and reads retained events once per device at the end.
It sends no device commands, changes no settings and installs no schedule.
The JSON output contains aggregate results and schedule exception counts.
Keep the Mac clock synchronized with the hub and awake throughout the run.

Compare windows with similar command volumes and the same fleet. Runtime
includes all driver callbacks. It is not a CPU utilization percentage.
A poll or renewal may be absent from a snapshot as it runs or during
failure recovery. Inspect repeated exceptions before treating a schedule
as missing. The hub caps event history, so counts can be incomplete.
A command with no matching change within 15 seconds stays unmatched.
A command to an unchanged light can succeed without generating an event.
The collector rejects observed counter resets and fleet changes.

The collector reproduced the December 28 event summary from saved
history (58 matches, 159.5 ms median, 614 ms P95). A separate saved
660-second window contained all 43 devices and 43,440 ms of combined
driver runtime. Neither saved sample includes the December 29 changes.

## December 29 live deployment and measurement

The same C-7 answered at 192.168.4.48. Its MAC, 43 LAN assignments and
the previous source matched the baseline. After deployment the hub returned
the exact local source for Kasa (revision 127), Tuya (406), KLAP (71),
TPAP (11) and Kitchen Scene Buttons (8). Kitchen settings and all 12
subscriptions were unchanged. No devices were activated by the benchmark.

The [baseline](../../benchmarks/2026-12-29-before.json) started at 21:05:42 EST
and the [second window](../../benchmarks/2026-12-29-after.json) at 21:51:54 EST.
Both ran for 45 minutes with 181 snapshots each. Deployment and verification
were outside the windows. The collector saved snapshots locally to compare
distinct scheduled poll timestamps within each window. The aggregate files
omit the raw household history.

| Metric | Before | After |
| --- | ---: | ---: |
| Fleet driver runtime per minute | 2,805 ms | 2,797 ms |
| Fleet driver calls including callbacks | 1,316 | 1,362 |
| Retained on, off and level commands | 0 | 20 |
| Peak queued commands / pending device events | 0 / 0 | 0 / 0 |
| Scheduled poll slots for the three failing Tapo devices | 27 | 14 |
| Driver runtime for those three devices | 1,825 ms | 1,544 ms |
| Driver calls for those three devices | 39 | 28 |

The strongest evidence is the change in scheduled work. Kitchen Counter
and Stevie Room went from nine slots each to five. Christmas Tree Plug
went from nine to four. Each showed 10-minute then 15-minute spacing
after repeated failures. That is 48% fewer observed poll slots in the
first window after deployment. The existing cooldown can reject a poll,
so these counts do not measure network attempts. Runtime for the three
fell 15.4%. The devices still reported HTTP 408.

Fleet runtime per minute fell 0.3%. No meaningful fleet-wide speedup can be
inferred from this pair. The last 30 minutes of each window contained no
retained commands and showed 2,810 versus 2,649 ms per minute, 5.7% lower.
This subset excludes the kitchen burst but remains sensitive to individual
slow responses and renewal timing.

The three kitchen gestures in the second window produced 20 command events.
Fifteen matched a change, with a 297 ms median and 470 ms maximum. Three
unmatched commands went to Kitchen Counter and two were off requests for
lights already reporting off. The quiet baseline prevents a before-and-after
latency comparison. These windows do not establish how many physical writes
or reads were suppressed by the three-second rule.

At final verification all 43 polls were scheduled. The 15 connected Tapo
devices had renewal jobs. The same nine devices reported communication
errors at both checks. In addition to the three Tapo devices these were
Bedroom Sound Machine, both Bedside Lamps, Dining Room Light, Great Room
Rear Lights and Guest Hall Lights.

Zooz device 77 recorded Up, Down and Up. From the hub button event to the
first fixture command took 167, 101 and 148 ms respectively. The last
commands arrived after 470, 427 and 373 ms for seven, seven and six
fixtures. Both seven-fixture dispatches exceeded 400 ms. These times
exclude physical button recognition and fixture response.
