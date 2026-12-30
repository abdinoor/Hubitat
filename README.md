# Hubitat

Groovy drivers and lighting automations for Hubitat Elevation, with local
tools for discovery, deployment and measurement. The hub runs the Groovy
files directly. Python is only needed on the computer running the tools.

See the [changelog](CHANGELOG.md) for recent changes and earlier milestones.

## Start here

| Command | Default behavior |
| --- | --- |
| `./test` | Run offline Python, driver, app and simulated fleet tests |
| `./discover` | Preview LAN matches and repairs using two discovery passes |
| `./verify` | Compare live source with Git HEAD and report LAN communication status |
| `./deploy kasa-lan` | Preview a selected working-tree source update |

Run these commands from the repository root on macOS or Linux. Use Python
3.12+, a JDK and Groovy 4 on PATH. CI uses Java 17 and Groovy 4.0.24.

```sh
git clone https://github.com/abdinoor/Hubitat.git
cd Hubitat
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
./test
```

The [offline workflow](.github/workflows/test.yml) runs on pushes and pull
requests. It needs no hub or account credentials. It runs the actual
drivers and lighting apps against stubs, checks the deployment inventory,
and replays a simulated 43-device schedule. The two integration apps have
inventory checks only. The archive and optional live tests are excluded.

## Configure the hub

[config/hub.json](config/hub.json) holds the C-7 address and LAN network.
Use `HUBITAT_HOST` and `HUBITAT_NETWORK` for machine-specific overrides.
Explicit command options take precedence. Use the hub tools only on a
trusted LAN with local admin access. The Hubitat interface uses HTTP.

[config/deployments.json](config/deployments.json) maps each target to its
Groovy source, code ID, name and namespace. These IDs are local to this
hub. For a different hub, install the code and set the IDs before using
verification or deployment. A code ID identifies a Drivers Code or Apps
Code entry. Individual devices and installed app instances have separate IDs.

| Target | Hubitat code | Guide |
| --- | --- | --- |
| `aqara-p1` | [Aqara P1 Direct](drivers/aqara/aqara-p1.groovy) | [Motion sensor](docs/drivers/aqara-p1.md) |
| `kasa-lan` | [Kasa LAN Device](drivers/kasa/kasa-lan.groovy) | [Kasa setup and troubleshooting](docs/drivers/kasa-lan.md) |
| `tapo-klap-lan` | [Tapo KLAP LAN Device](drivers/tapo/tapo-klap-lan.groovy) | [KLAP setup](docs/drivers/tapo-klap.md) |
| `tapo-tpap-lan` | [Tapo TPAP LAN Device](drivers/tapo/tapo-tpap-lan.groovy) | [TPAP setup and license](docs/drivers/tapo-tpap.md) |
| `tuya-lan` | [Tuya LAN Device](drivers/tuya/tuya-lan.groovy) | [Tuya setup and key recovery](docs/drivers/tuya-lan.md) |
| `kasa-local` | [Kasa LAN Integration](apps/kasa-local.groovy) | [Add devices and outlets](docs/drivers/kasa-lan.md#install-a-new-device) |
| `tuya-local` | [Tuya LAN Integration](apps/tuya-local.groovy) | [Local discovery](docs/operations/lan-reconcile.md) |
| `kitchen-scene-buttons` | [Kitchen Scene Buttons](apps/kitchen-scene-buttons.groovy) | [Zooz gestures and presets](docs/apps/kitchen-scenes.md) |
| `motion-lights` | [Room Motion Lights](apps/motion-lights.groovy) | [Per-room setup](docs/apps/motion-lights.md) |

For a first install, paste the selected driver into **Drivers Code** and
save. Assign it under **Devices**, configure its preferences and check
its reported state. For an app, save the source under **Apps Code**, then
use **Apps → Add User App** to configure an instance. Check the linked
guide for device-specific setup and protocol requirements.

## Discover and repair

```sh
./discover --all
./discover --apply
```

Preview first. Applying repeats discovery and saves verified repairs
across the fleet. No schedule is installed. Use `--cloud` only when you
want a Tuya Cloud key lookup. See [the recovery guide](docs/operations/lan-reconcile.md)
for key verification, hardware bindings and audit logs. Keep credentials
and private inventories outside the checkout. The original
`./reconcile-devices` command remains available.

## Verify and deploy

```sh
./verify
./verify --worktree kasa-lan
./deploy kasa-lan
./deploy kasa-lan --apply
./verify --worktree kasa-lan
```

Verification is read-only. It ignores surrounding whitespace, reports hub
revisions and exits nonzero on drift, identity errors or unhealthy LAN
status. It reads the last reported device states without switching loads.
Use `--worktree` for edits that have yet to be committed.

Deployment reads the selected local files, including uncommitted edits.
Pass one or more target names. Review any live edits before applying.
With `--apply`, the tool checks identity, backs up all changed sources under
`~/.config/hubitat/backups/<hub>/<timestamp>/`, rechecks revisions before
each save and verifies the saved source. Matching entries are skipped.
Saving shared code affects every instance using it. The tool does not
create devices, run Initialize or change preferences.

A failed batch stops at the first error. Earlier saves remain in place.
Run `./verify --worktree` to see which targets differ. To roll back, keep
your current edits safe, copy the appropriate private backup over its
inventory path, preview and apply that target, then restore your checkout.
Backups contain source only. Use Hubitat's own backup facility for hub
settings and device data.

## Measure and maintain

Run `venv/bin/python -B -m tools.benchmarking.lan_benchmark --minutes 45`
to sample the hub without operating devices. See the
[performance report](docs/performance/lan-performance.md), [original review](docs/performance/lan-driver-review.md)
and [benchmark data](benchmarks/). Device-specific utilities are in
[tools/devices](tools/devices/). [Archived sources](archive/README.md)
are excluded from deployment. Preserve the original source notices and
[TPAP license](licenses/TPAP-GPL-3.0.txt) when redistributing files.
