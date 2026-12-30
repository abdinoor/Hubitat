# Kitchen scene timing · 2026-12-27

The goal was to reach the first kitchen driver within 150 ms and all six
within 400 ms of a Zooz single press reaching Hubitat. This is a dispatch
target. A visible light change also depends on the device and dimmer fade.

## Button behavior

Kitchen Scene Buttons handles both paddles. The original Kitchen Room Lights
instance remains installed and disabled for rollback. The two old Button Controller
double-tap rules are disabled. Holds remain unassigned.

Double-tapping the upper or lower paddle adjusts currently lit kitchen dimmers
by +20 or −20 percentage points. The range is 1–100% so dimming cannot turn
a load off. This includes the replacement undercabinet dimmer. Mudroom and
unlit loads are skipped. In a live test, upper on one remote moved four loads
from 2% to 22% and lower on the other restored 2%. The first commands came
after 122 and 163 ms. The last level reports arrived after 325 and 360 ms.
The hub generated both gestures through the Zooz driver.

When applying a preset, the app skips a positive brightness target only
when the fixture is on, its reported level matches, the level event is
less than three seconds old and communication is healthy. It leaves this
check to the drivers for five seconds after a scene dispatch so a rapid
reversal can supersede an earlier command. Off commands always reach the
driver for its own confirmation check.

The app sends three groups independently. Island, Sink and Undercabinet run on
the button handler. Counter and Middle share a scheduled job. Hall and Mudroom
share another. Each group checks the current scene before each driver call
so an obsolete job can stop. It also drops work older than five seconds.
A driver call that has already started can finish. Running one job per light
was slower on the C-7.

With the lights off, single Up activates the current Hubitat mode. With
lights on, Up advances one kitchen preset from the last selection or,
for manually lit lights, from the hub mode. Both paddles share the same
selection. The order is Night → Dawn → Evening → Day → Full. When all seven
lights are on at 100%, single and double Up send no commands. The hub mode never changes.

When stepping up, a lit fixture that would otherwise turn off follows the
new accent level. For example, Counter and Middle rise from 8% to 32%
on Dawn → Evening. A brighter fixture keeps its current level. Double
taps leave the preset selection intact.

Single Down turns all seven loads off, including Mudroom, and clears the
selection. An all-off report also resets it. For up to three seconds
after Down, Up ignores stale on reports and starts at the current mode.
When the hub changes mode while the scene is active, the app applies the
new mode exactly. Full is a kitchen preset only.

The table shows the base targets before the stepping rules apply.

| Mode | Island, Sink, Undercabinet | Counter | Middle | Hall | Mudroom |
| --- | ---: | ---: | ---: | ---: | ---: |
| Dawn | 8% | 8% | 8% | Off | Off |
| Day | 64% | 64% | 64% | 64% | 64% |
| Evening | 32% | Off | Off | 32% | 30% |
| Night | 2% | 2% | Off | Off | Unchanged |
| Full | 100% | 100% | 100% | 100% | 100% |

## Historical live measurements before preset stepping

The tests used the Zooz driver Push command at night. Hubitat recorded a
pushed event, the triggering app, command events, and confirmed switch events.
Times below are milliseconds from the pushed event. They exclude physical
paddle recognition and Z-Wave transit. No optical sensor was used.

| Handler and action | First kitchen command | Last kitchen command | Last changed kitchen switch confirmed |
| --- | ---: | ---: | ---: |
| Room Lighting, warm off | 172 | 571 | 910 |
| Room Lighting, warm on | 134 | 450 | 757 |
| Kitchen Scene Buttons, warm off | 97 | 238 | 399 |
| Kitchen Scene Buttons, warm on | 109 | 321 | 360 |

The two off/on cycles used the same remote and warm sessions. Hall and Middle
were already off in Night and received off commands. The four other kitchen
lights reported their changes. Mudroom confirmed off after 649 ms in the
final cycle and was restored separately. Two additional warm activation
checks using different remotes reached the first/last drivers in 124/352 ms
and 93/319 ms. These are small samples. Contention, authentication and
network failures can still delay a command.

One additional Night activation overlapped a scheduled Middle renewal.
The first and last command events arrived at 110 and 398 ms. Middle entered
its secure request stage at 920 ms and verification at 1,038 ms. It was
already off, so there was no visible change to time. The other drivers did
not wait for that login. The five recurring renewals are now spaced 94 to
108 seconds apart in a nine-minute cycle.

## Maintenance

Run `groovy tests/apps/kitchen-scene-tests.groovy` and `groovy tests/drivers/tapo-tpap-tests.groovy`
from the repository root. The scene tests check all four modes, stale work,
off behavior, device assignment and individual command failures. Only Night
was exercised live. The mode table lives in apps/kitchen-scene-buttons.groovy.
Editing the disabled Room Lighting instance does not change the active scenes.

For rollback, disable Kitchen Scene Buttons before re-enabling Kitchen Room
Lights. Keep only one single-press handler active. The Tapo driver works with
either handler. To return to the previous driver as well, restore
`3a0a38a:tapo-tpap-lan-driver.groovy` and Initialize each Tapo device
to remove the new renewal jobs.

## Zooz dispatch follow-up

The two ZEN34 remotes reported firmware 2.0. The [Zooz change log](https://www.support.getzooz.com/kb/article/1101-zen34-remote-switch-change-log/)
places parameter 6 in version 2.20. [Zooz's parameter description](https://www.support.getzooz.com/kb/article/996-zen34-remote-switch-advanced-settings/)
says that disabling multi-tap also disables double taps. Both remotes retain
their original settings and firmware.

For scenes with at least six targets the app queues the Hall group, starts
one accent write, and then queues Counter and sends the rest of the accents.
Partial adjustments skip groups with no targets. An earlier experiment
starting the accent before both jobs slowed double-tap completion.

| Night action | First command before → after | Last command before → after | Last changed level before → after |
| --- | ---: | ---: | ---: |
| Single up | 79 → 60 ms | 292 → 309 ms | Already at target |
| Double taps | 77 → 57.5 ms | 199.5 → 156 ms | 274 → 235 ms |

The table uses medians for three single presses and six double taps per
version with both remotes. Single up issued all six kitchen commands.
The final single-up last commands took 289–380 ms. The selected order
trades a slightly later last command for a faster first response. Each
double tap changed four loads between 2% and 22%. The initial state was
restored. The test used Hubitat's Push and Double Tap commands and excludes
physical recognition and Z-Wave travel. Runs during driver deployment
were excluded because compilation overlapped gesture handling.

## ZEN34 radio and gesture check · December 27

The C-7 Z-Wave Details snapshot showed both remotes as OK with direct
100 kbps routes, zero route changes and zero reported packet errors.
Message counts were 62 and 58. Average RTT was blank for both. These
counters cannot time a finger press or isolate one-way radio transit.
Both still report firmware 2.0. The newer parameter 6 described above
would also suppress the double taps used here. Keep multi-tap enabled.

One Night sequence per remote used Hubitat Push up, Double Tap up,
Double Tap down and Push down. All four lit loads went from 2% to 22%
and back. All seven loads returned to their initial states. Times in ms
start at the Hubitat event. The last switch change can precede the last
command because some targets are already off.

| Remote | Action | First command | Last command | Last changed switch or level |
| --- | --- | ---: | ---: | ---: |
| 77 | Up | 118 | 420 | 400 |
| 77 | Double up | 59 | 153 | 222 |
| 77 | Double down | 56 | 206 | 274 |
| 77 | Down | 69 | 375 | 477 |
| 131 | Up | 66 | 393 | 345 |
| 131 | Double up | 61 | 199 | 253 |
| 131 | Double down | 61 | 135 | 260 |
| 131 | Down | 57 | 250 | 398 |

One of the two up gestures exceeded the 400 ms dispatch goal by 20 ms.
These runs overlapped other hub work. To measure end-to-end response,
record the paddle and a load in one high-frame-rate video and compare
press-to-first-light times with the hub event intervals for the same
gestures. A synthetic press cannot supply that starting timestamp.
