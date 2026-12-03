# Backups, confirmation and recovery

Native transactions store root-controlled manifests and backups under `/var/lib/vpsfortify`.
A write-ahead backup captures original bytes, existence, owner and permissions before a
configuration write. Locking refuses concurrent transactions. Atomic replacement and path
validation protect known file writes; package transactions are explicitly not reversible.

For SSH/firewall changes, a separate systemd rollback deadline is armed. Configuration,
service health and access are verified before commitment. A fresh administrative SSH login
must confirm the generated run ID/token; the original connection cannot confirm itself.
Unconfirmed changes are restored on the deadline. The restoration result is recorded.

```sh
sudo vpsfortify backup list
sudo vpsfortify rollback --run-id RUN_ID
```

Use the actual ID from protected state/tool output. Do not paste a report or finding into
an administrative command. If rollback fails, retain state and console access, inspect the
reported failure, and restore the reviewed saved configuration using administrator recovery.
A partial restoration must not be interpreted as recovery success. Do not remove backups,
locks or run state merely to make an installer proceed.

The rollback timer for a pending transaction is transient and does not survive reboot.
Finish or explicitly roll back before rebooting. Reboot persistence tests cover committed
managed controls, not boot-persistent recovery of an interrupted pending transaction.
Uninstall intentionally refuses outstanding native run state and active rollback timers.
