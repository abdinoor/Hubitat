# Historical sources

The December 30 inventory showed no C-7 device assignments for Kasa LAN
Switch, Matter Dimmer, Matter LAN Device or Tuya IoT Platform (Cloud).
Their previous source is preserved in [drivers](drivers/). The active Kasa
integration remains under [apps](../apps/).

On January 1 the unused [Tuya integration](apps/tuya-local.groovy) was
retired from the hub after checking subscriptions, jobs and child devices.
All seven Tuya devices use the independent [driver](../drivers/tuya/tuya-lan.groovy).
Use [local discovery](../docs/operations/lan-reconcile.md) for reconciliation.
The archived code includes obsolete diagnostic logging and placeholder
discovery. Do not reinstall it for discovery.

The [older Tuya suites](tests/) contain copied implementations and
historical fixtures. Use the [current driver tests](../tests/drivers/tuya-driver-tests.groovy)
for regression work. Archived files retain their historical references.
The deployment inventory, default test command and CI exclude this folder.
