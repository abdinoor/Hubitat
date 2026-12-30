# Changelog

Selected changes by Git commit date, newest first. Drivers have independent
versions. The project has no repository-wide release tags yet.

## Unreleased

- Guest Bath and Powder Room now restart a 15-minute backup shutoff on
  motion reports or light activation, including manual use. This covers
  missed motion-clear reports while preserving normal shutoff timers.

- Zooz single Up now restores the current kitchen mode even when lights
  are already on. Double taps still adjust lit kitchen dimmers by up to
  20 percentage points, bounded at 1% and 100%.
- Mudroom now follows the Island, Sink and Undercabinet brightness in
  every mode and participates in both double-tap directions when lit.

- Added this changelog and a [Kasa LAN driver guide](docs/drivers/kasa-lan.md).

## 2026-12-30

- Separated active drivers, apps, tools, tests and documentation. Moved
  unused drivers and historical Tuya tests to the [archive](archive/README.md).
  Update any saved raw GitHub import URLs using the [current source list](README.md#configure-the-hub).
- Added shared hub configuration, a deployment inventory, source backups,
  read-only drift checks and offline GitHub Actions tests. The standard
  commands are `./test`, `./discover`, `./verify` and `./deploy`.
  The previous `./reconcile-devices` launcher still works.
- Added a three-second window for skipping commands that match confirmed
  LAN state. Scheduled polls can reuse a recent write confirmation. Kitchen
  scenes skip recently confirmed matching levels. Repeated failed Tapo
  reads now slow periodic polling. See the [live comparison](docs/performance/lan-performance.md#december-29-live-deployment-and-measurement).
- Documented [Tuya key recovery](docs/operations/lan-reconcile.md#tuya-key-recovery)
  when discovery succeeds but local status requests fail.

## 2026-12-28

- Added on-demand LAN discovery and verified Hubitat preference repairs.
  Applying changes requires `--apply`. Tuya Cloud lookup is optional.
- Consolidated Guest Bath motion lighting and the independent 15-minute
  shutoff. The shower light remains under manual control for activation.
- Changed kitchen single Up to advance through presets, set Day to 64%,
  and stopped Up gestures from sending commands at confirmed Full.
- Cancelled Kasa timeouts after successful refreshes, refined Tuya
  confirmation retries and improved Tapo KLAP session renewal.

## 2026-12-27

- Added the Aqara P1 motion driver and direct room motion lighting.
- Grouped kitchen scene commands, repaired double-tap dimming and
  staggered LAN polls and Tapo renewals.
- Added failure backoff for Kasa and Tuya and recorded [C-7 benchmarks](docs/performance/lan-benchmark.md).

## September 2026

- Added the experimental Tapo TPAP driver and offline protocol tests.
- Moved KLAP sessions to asynchronous callbacks and improved Tuya LAN
  framing, socket transport and confirmation handling.

## Earlier milestones

- **November 2025** — Added Tapo KLAP support.
- **June 2025** — Improved Tuya message parsing and dimmer control.
- **November 2024** — Began tracking Kasa switch and dimmer drivers.
