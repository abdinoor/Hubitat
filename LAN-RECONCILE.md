# On-demand Hubitat discovery and repair

Run on the Mac while connected to the home LAN. Nothing runs in the
background. Each invocation performs two discovery passes, checks the
current Hubitat inventory and exits. Allow about a minute.

```sh
cd ~/Developer/Hubitat
./reconcile-devices --hub 192.168.4.48                 # preview issues and proposed repairs
./reconcile-devices --hub 192.168.4.48 --all           # also list healthy matches
./reconcile-devices --hub 192.168.4.48 --apply         # save verified LAN repairs
./reconcile-devices --hub 192.168.4.48 --cloud         # preview with Tuya Cloud key lookup
./reconcile-devices --hub 192.168.4.48 --cloud --apply # also allow cloud-sourced key repairs
```

Each apply run rediscovers devices. It does not reuse an earlier preview.
Exit status 0 means no outstanding findings, 1 means review the output
(including proposed repairs), and 2 means the run failed. A device missing
from discovery can be offline or may have missed both broadcasts.

## Tuya key recovery

If discovery finds a Tuya switch at the expected IP but reports
`REVIEW Tuya status failed`, the backup and local inventory may both
contain an old key. A failed read alone does not establish the cause.
Check the current key for the same gateway ID before removing the device.
The [Guest Hall recovery](TUYA-LAN.md#restoring-a-tuya-device-from-backup)
is an example.

For the C-7 at `192.168.4.48`, override the launcher's older default address.
Preview first and review all proposed changes.

```sh
./reconcile-devices --hub 192.168.4.48 --cloud
```

Look for `replace verified Tuya key`. The tool keeps a working Hubitat key.
It proposes a different key only after the existing key fails and the
candidate returns a Boolean switch state from Tuya 3.3 DP 1 over the LAN.
If neither key works, leave the settings unchanged and check local
connectivity. A cloud command succeeding does not verify LAN access.

To save all verified repairs from a fresh two-pass scan, run

```sh
./reconcile-devices --hub 192.168.4.48 --cloud --apply
```

After `SAVED`, use Hubitat Refresh and verify `commsError=false` and
`lastError=none`. No power command is needed. Keep keys out of logs,
documentation and version control.

## What can change

- The command matches Kasa and Tapo devices by MAC and outlet suffix.
  It reads the hardware ID from the device network ID, a MAC-form serial
  number or an explicit local binding. Both outlets on a KP200 retain
  their individual Hubitat IDs.
- Tuya uses the gateway ID. A changed Tuya IP or replacement local key
  requires a successful read-only 3.3 status response. The existing
  Hubitat key is tried first. A working key is kept. By default, candidate
  keys come from ~/Developer/tuya/devices.json. Only --cloud requests
  the inventory from Tuya using ~/Developer/tuya/tinytuya.json.
  Neither file is rewritten. Use --tuya-dir to choose another folder.
- Only --apply saves preferences. The allowed fields are manualIp for
  Kasa and KLAP, deviceIp for TPAP, and host and localKey for Tuya.
  It sends no switch, level, reboot, pairing or automation commands.
  Saving preferences invokes the installed driver's normal update
  behavior, including status reads, session renewal and normal polling.
  Status changes can be seen by existing automations.
- The command skips uncertain matches, conflicting addresses, missing
  devices, busy or disabled entries and Kasa entries without an explicit
  false reboot preference. It never creates, deletes or renames devices.
  A newly discovered device is reported for manual review.
- The command rechecks settings before each write and reads the saved
  preferences and driver address back. SAVED confirms configuration.
  Check communication again after the next normal poll. Saves are
  independent. After an interruption, run a fresh preview.
  Apply attempts and results go to ~/.config/hubitat/192.168.4.48-repairs.log
  without keys or passwords.

## Installation and identity bindings

The launcher uses the repository's venv. For a new checkout, install the
tested packages with the following commands.

```sh
python3 -m venv venv
venv/bin/python -m pip install python-kasa==0.10.2 tinytuya==1.17.1
venv/bin/python -B -m unittest test_lan_reconcile
```

Defaults are --hub 192.168.4.63 and --network 192.168.4.0/22. Use a trusted
LAN with local HTTP access to Hubitat. Device details include credentials.
Keep configuration files private and outside the repository.

For devices without a MAC-based network ID or serial number, preserve
~/.config/hubitat/192.168.4.48-bindings.json when moving Macs. The filename
uses the hub address. Each entry pairs a Hubitat ID with the exact device
network ID and a separately verified MAC. Example using synthetic values:

```json
{"123": {"dni": "example-network-id", "mac": "02:00:00:00:00:01"}}
```

Confirm the MAC on the physical unit or in the manufacturer's app before
adding a binding. The command never learns a MAC just because the IP matches.
A changed network ID invalidates the binding.
