# Motion lighting on the C-7 · 2027-01-01

Install apps/motion-lights.groovy as one Room Motion Lights instance per room.
Each instance handles motion directly, waits for all its sensors to clear,
then starts the normal shutoff timer. New motion cancels that timer and
restarts the optional backup countdown.
A three-second window covers pending commands and their switch reports.
An off command still in flight can be reversed by fresh motion.

## Live settings

| Room | Active app | Previous app (disabled) | Sensors | Lights | Delay |
| --- | ---: | ---: | --- | --- | --- |
| Basement | 216 | 203 | Zone 144 | Main 107 first, stairs 80 | 8 min after zone clears, 60 min backup |
| Garage | 217 | 201 | 174 and 199 | 108 | 8 min, 30 min backup |
| Workshop | 218 | 202 | 175 | 111 | 8 min, 60 min backup |
| Guest Bath | 219 | 208, 214 | 198 | Main 160, shower 150 (off only) | 5 min main, 15 min both |
| Powder Room | 220 | 206 | 40 | 120 | 4 min Day, 8 min Evening, 15 min backup |

Basement and Garage accept manual on as a trigger. The originating switch
never receives its own on command. The basement zone still has its own
600-second timeout. Workshop only activates from motion.

Set `backupMinutes` independently for each room. A reported switch-on
(including manual use) or motion report restarts the backup. Basement
receives zone reports, so activity inside an already active zone may
be invisible to the app. After a full interval without reports the app
can switch off an occupied room. Clear the field to disable this override.
Saving unchanged room membership preserves running deadlines. New timer
durations apply on the next trigger.

The two bathroom instances activate in Day and Evening. Guest Bath uses
100% and 70% respectively. Powder Room uses 62% and 33% and preserves the brightness
of manually lit lights. Outdoor scheduling and the two 60-minute
hall timers remain on their existing rules.

## Powder Room shutoff

In app 220 set `backupMinutes` to 15 and leave `offOnly` empty. Save the
app to subscribe to switch-on events from light 120. Motion reports from
sensor 40 and light activations restart the countdown in every mode.
With `respectManual` enabled, a manually lit room skips automatic dimming
and the normal timer. The backup still switches the light off after 15
minutes without another report or activation, even if motion stays active.

## Guest Bath shutoff

App 219 never turns on the shower light. When motion clears, the app starts
a five-minute timer for the main light if it manages that light. Repeated inactive reports leave this deadline unchanged.

A separate 15-minute timer covers both lights in every mode. It restarts
when either light turns on or the app receives an active or inactive motion
report, including repeated reports. Turning off the main light leaves the
shower timer running. The app skips lights already reporting off unless
the driver reports a communication error.

If the sensor never reports inactive, both lights still shut off 15 minutes
after the last report or activation. Someone showering could lose light if
the sensor sends no further reports. Turning either light on starts another
15 minutes. Save app 219 after upgrading to register both switch-on handlers.
Saving with a light on starts a backup countdown if none is pending.

To restore the separate shutoff rule, wait until both lights are off and
the room is idle. Clear `backupMinutes` and `offOnly` in app 219, save it,
then re-enable Basic Rule 214. Leave app 219 enabled for motion activation.

## Benchmark

The goal was one activation per load and a first command within 150 ms of
a motion event reaching the app. The table uses Hubitat event timestamps in
milliseconds. Confirmation means a reported switch change. Sensor radio
latency, basement zone processing and visible light output were not measured.

| Room | Earlier first command | New first command | Last on confirmation | Runs |
| --- | ---: | ---: | ---: | ---: |
| Basement | 100–255 | 64–80 | 804–946 | 3 |
| Garage | 37–355 | 70–90 | 426–485 | 2 |
| Workshop | 46–399 | 79–86 | 416–431 | 2 |
| Guest Bath | 60–372 | 64–69 | 196–277 | 2 |
| Powder Room | 70–385 | 68 | 534–550 | 2 |

The earlier ranges come from retained real motion events. The new samples
used a temporary virtual motion sensor on the hub, actual lights, Day levels
for bathroom tests and a three-second test timer. The hub stayed in Night.
The test sensor and overrides were removed. The short runs measure dispatch
and device response under test conditions. They do not establish long-term
tail latency. The subsequent off-in-flight guard was tested locally.

An earlier basement run issued three on commands per load and the stairs
reported on 10.245 seconds after zone activation. With the new app each load
received one on per trial. In two initial tests with stairs first, dispatch
took 166–185 ms and one stairs off confirmation took 3.288 seconds. With
the main light first, stairs off reports followed the command by 318–465 ms.
Manual activation of Main also produced one stairs command and no echo.
Kitchen Hall was separately verified on at 32% and back off. Guest Hall
was unreachable and its timer could not be tested.

## Verification and rollback

Run `groovy tests/apps/motion-lights-tests.groovy`, `groovy tests/apps/kitchen-scene-tests.groovy`
and `groovy tests/drivers/tuya-driver-tests.groovy` from the repository root. Tuya tests
use the Python environment described in ../drivers/tuya-lan.md.

For a room rollback disable the active app before enabling its previous
instance. Verify occupancy and any pending shutoff after switching handlers.
To roll back double taps, restore `b0eb7b1:Kitchen-Scene-Buttons.groovy`
and save its installed settings again to rebuild subscriptions. The previous
rules 165 and 166 had broken device references and need repair before use.
For the earlier Tuya driver restore `b0eb7b1:tuya-lan-driver.groovy` and
initialize each Tuya device.

## Confirmation timing on the C-7 · December 27

The goal was to remove 100 ms from median Basement main and Powder Room
confirmation without assuming a write succeeded. Kasa 1.1.3 asks for sysinfo
100 ms after a relay write or the end of a transition, down from 250 ms.
If the first eligible report still disagrees, the driver schedules one more
read 250 ms later. It never repeats the write. This changes when the hub
learns the result. The 100 ms default fade and room levels are unchanged.

Three paired trials per version used temporary driver-entry timestamps and
Hubitat switch events. Powder Room went from off to 62%. Basement main was
turned on manually, which triggered the existing stairs automation. All
three switches were restored after each trial. Times are medians in ms.

| Interval | Before | Initial trial | Final |
| --- | ---: | ---: | ---: |
| Powder Room setLevel to on | 479 | 331 | 368 |
| Basement main on command to on | 377 | 231 | 231 |
| Basement main on command to stairs on | 1140 | 929 | 894 |
| Stairs command to stairs on | 610 | 571 | 572 |

The initial Tuya trial used a shorter socket delay and retained timeout
callbacks. The final version cancels them and uses byte-wise CRC.
These trials measured the manual path. Motion dispatch already
sends both commands without waiting for the first report. No optical
measurements were taken. A faster report alone cannot establish a faster
physical fade.

Three retained Basement zone activations followed the stairs sensor by
46, 96 and 103 ms. None had a matching main sensor activation in the prior
two seconds. The zone's 600-second clear timer does not delay these starts.
Keep the zone to preserve occupancy and shutoff behavior.

## Basement comparison · January 1, 2027

[Per-trial times](../../benchmarks/2027-01-01-basement.csv) start with
a temporary virtual motion event alongside zone 144. Both real loads
started and finished off. Two runs of three activations per version
compared sorting the loads with selecting Main first directly from the
pair. The three exploratory search runs are separate. Temporary sensors
were removed and the original subscriptions restored.

| Median ms | Main command | Main on | Stairs command | Stairs on |
|---|---:|---:|---:|---:|
| Sort | 66.5 | 279.5 | 194.5 | 736 |
| Pair | 63 | 268 | 188.5 | 716 |

The two-light path avoids sorting and leaves manual activations with just
one sibling to command. The sample is small. The worst Stairs confirmation
rose from 862 to 949 ms. These are hub reports, and the measurements do
not establish a consistent improvement in physical response time.
