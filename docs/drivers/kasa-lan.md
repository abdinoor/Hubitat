# Kasa LAN Device 1.1.6

Use the [Kasa LAN driver](../../drivers/kasa/kasa-lan.groovy) for switches,
plugs and dimmers that support the local TP-Link UDP protocol. The default
port is 9999. The driver reads device status directly without a cloud
login. Devices that require [KLAP](tapo-klap.md) or [TPAP](tapo-tpap.md)
use separate drivers.

## Install a new device

1. In **Drivers Code**, create a driver from the source linked above and
   save it. If **Kasa LAN Device** already exists, update that entry.
2. For automatic setup, save [Kasa LAN Integration](../../apps/kasa-local.groovy)
   in **Apps Code** and add it under **Apps → Add User App**. Open the
   existing instance if already installed.
3. Select **Scan LAN for Kasa devices and add**. If a device is on a
   different subnet, check **Modify LAN Configuration** first. Select
   the intended device or outlets and finish the installation.
4. Open the device under **Devices**. Confirm the IPv4 address, keep
   **Reboot device** off and save preferences. Select **Refresh**.
   Check that `deviceIP` is correct, `commsError` is `false` and
   `switch` has a reported value. A dimmer can also report `level`.

The integration starts one on-demand scan when the discovery page opens.
The page refreshes every three seconds during the 20-second UDP collection
window. Authenticated lookups, if configured, run one device at a time
with a two-minute queue deadline. Return to the previous page to start
a new scan. A missing reply leaves the installed device unchanged. The
integration updates only changed, valid endpoint values. Diagnostics
omit raw replies, request bodies, credentials and session data.

For an existing standalone entry, select **Kasa LAN Device** as its type
and enter the address in preferences. For a multi-outlet unit such as the
KP200, use the integration app so each outlet gets its own network ID,
`plugNo` and `plugId`. Two outlet entries sharing one IP is expected.
Preserve those identifiers when correcting an address.

## Preferences

| Hubitat preference | Default | Effect |
| --- | --- | --- |
| Device IP Address | Stored device IP | A manual IPv4 address takes precedence over the stored address. |
| Polling Refresh in Seconds | 300 | Sets the normal polling period. Use a positive whole number. |
| Enable descriptionText logging | On | Logs reported state changes. |
| Enable debug logging | Off | Logs additional device information. Turn it off after troubleshooting. |
| Reboot device | Off | Saving preferences while enabled requests a physical reboot. |

**Leave Reboot device off for routine changes.** Initialize rebuilds
polling and reads status without requesting a reboot. Align Polling
reschedules the next periodic read without sending an immediate command.

## Commands and confirmation

- **Refresh** requests system information without changing power. A valid
  response clears the communication error and cancels the ten-second
  timeout. An unchanged report may produce no new switch event.
- **On** and **Off** request a relay change and schedule a status read
  100 ms later. The driver publishes the state the device reports.
- **Set Level** applies to dimmers. Zero turns the load off. The optional
  transition is in **milliseconds** and defaults to 100 ms. The driver
  checks status 100 ms after the requested fade ends. An early mismatch
  can trigger one more read 250 ms later, without repeating the write.
- A healthy report less than three seconds old can suppress an identical
  command when no read or verification is pending. Only a confirmed write
  can cover a scheduled poll. Manual Refresh remains available.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `commsError=true` | Check the address and UDP port. Run `./discover --all` to compare the hardware identity with Hubitat. |
| Address changed | Review the preview, then run `./discover --apply` to save all verified fleet repairs. The tool requires an explicitly disabled reboot preference for Kasa. |
| Wrong outlet or missing status | Check the child identifiers. The driver rejects a missing outlet instead of reporting it as off. |
| Polling slowed | After repeated timeouts the driver backs off toward 15 minutes while preserving longer preferences. A valid status read restores the normal schedule. |
| No scheduled poll | Correct any invalid address, then run Initialize and check Scheduled Jobs for `poll`. |

See [discovery and repair](../operations/lan-reconcile.md) for matching
rules and [Kasa measurements](../performance/lan-benchmark.md) for timing
and polling history.

## Test and update

From the repository root, run the focused offline suite and compare the
installed source with Git. The last command previews local changes.

```sh
groovy tests/drivers/kasa-driver-tests.groovy
./verify kasa-lan
./deploy kasa-lan
```

To update an existing installation, follow the
[deployment and rollback instructions](../../README.md#verify-and-deploy).
The `kasa-lan` target updates the shared driver for every assigned device.
The integration app has its own target, `kasa-local`.


## Repeated outdoor shutoffs

Porch (118) and Deck (115) enable **Verify a previously off relay before
sending another off command**. Room Lighting 96 retains sunset activation
and both midnight and Dawn shutoffs. Only these two devices opt in. This
also covers off requests from other sources on the same two devices.

A fresh confirmed off still skips all traffic. For an older healthy off
reading with no outstanding work, request status first. A verified off
saves the relay write and its follow-up verification. A contrary on report
or two seconds without confirmation triggers the original off request.
A newer on or level command cancels the pending off. An on state or
communication error takes the direct write path. Turn the preference off
to restore the previous behavior.

On January 1 both live fixtures started and finished off. Each test advanced
the status counter by one, recorded a read-only off confirmation and left
only the normal poll scheduled. The offline suite covers the fallback and
rapid reversal paths.
