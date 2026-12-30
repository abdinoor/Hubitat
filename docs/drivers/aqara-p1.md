# Aqara P1 Direct

This Hubitat driver targets the battery-powered LUMI lumi.motion.ac02
(RTCGQ14LM) on Zigbee endpoint 01. The garage deployment uses device 199.
Motion • Garage (217) listens to that device and the second sensor (174).
The garage automation owns its eight-minute shutoff after both clear.

## Behavior and controls

- A validated FCC0/0112 uint32 report with the motion flag set emits active
  before timer and illuminance work. Repeated reports extend one deadline.
  Old callbacks cannot clear a newer detection early. Initialize restores
  an outstanding deadline after a hub restart.
- FCC0/00F7 periodic reports update illuminance, battery voltage, estimated
  battery percentage and reported settings. They never trigger motion. The
  battery estimate retains the previous 2.5–3.0 V scale. Only changed
  readings are published. Three hours without a recognized report marks
  the sensor offline at the next hourly check.
- The reset timer in Hubitat and retrigger interval on the sensor are
  separate. Both are 30 seconds in the garage. Sensitivity is medium and
  the indicator is disabled. Debug and descriptive logs default to off.
- Save Preferences applies local settings. Only Configure sends hardware
  writes. Use it while the sensor is awake to apply a deliberate change to
  retrigger, sensitivity or LED. Refresh reads those attributes. Check
  motionSensitivity, retriggerSeconds and motionIndicator for confirmation
  after a response or heartbeat. Settings are never rewritten by reports.

## Verification on the C-7

Run `groovy tests/drivers/aqara-p1-tests.groovy` from the repository root. Tests cover
event ordering, malformed messages, timer races, restart, health recovery,
device configuration and status. All 139 recorded reports (16 motion and
123 heartbeat) were also replayed locally using the hub's parsed byte order.
The raw garage logs and temporary instrumentation are excluded from Git.

A temporary virtual device with no automations replayed the same 16 raw
motion descriptions on the hub using instrumented copies of each driver,
with debug and descriptive logging off. Times are from parse entry to just
before calling sendEvent for active motion. The installed kkossev 2.1.8
driver took a median of 66 ms (61–122 ms). Aqara P1 Direct took 1 ms
(1–2 ms). Both copies used the hub's Zigbee parser. The rapid replay exercises
the retrigger path. It does not measure physical detection, Zigbee transit,
app scheduling or visible light response.

## Rollback

While the garage is clear, change device 199 back to Aqara P1 Motion Sensor
by kkossev (driver 1030). Save the device and confirm both timer fields,
sensitivity, LED, health scheduling and the garage app subscriptions.
Keep the same device and pairing. The previous driver supports several
other Aqara models and diagnostic commands outside this P1 driver's scope.

In a separate single-report replay the hub recorded active at 21:24:45.025
and inactive at 21:25:15.040, a 30.015-second interval. The burst replay
left one reset job. The test device and instrumented driver were removed.
Production driver 1126 retained the original sensor's Zigbee identity,
garage dashboard and motion subscriptions. No configuration writes were
issued to the sensor during deployment.
