# Troubleshooting

| Symptom | Action |
|---|---|
| Audit returns 2 or 3 | Review findings / unavailable observations; do not relabel the result as clean |
| Existing installation refused | Verify identical release and trusted ownership; follow the reviewed upgrade procedure |
| Quota refusal | Prepare supported ext4 storage and active finite UID/inode quotas; missing quota_v2 may require kernel modules |
| systemd/isolation refusal | Use a supported guest/kernel; inspect unit failure as administrator; never remove sandbox controls |
| Grype DB invalid/stale | Use a separately approved DB job; retain checksum/schema/age validation and inspect actual failure |
| Grype timeout | Check CPU/memory/storage budgets and DB size; timeout is not an integrity failure |
| No current report | Check the service result and invocation; a previous success may be stale |
| Lynis missing checks | Compare documented restricted coverage; privileged UID checks and hidden files can be unavailable |
| Account workspace refused after removal | Retained data is quarantined to root; archive it explicitly before reusing the name |
| ClamAV unavailable | Current resource tier refuses its memory requirement; do not weaken limits to force execution |
| Uninstall refused | Complete/review native transactions and revoke jobs; never delete state to bypass safety |
| Lost SSH access | Use independent provider console/recovery; preserve backups and inspect rollback result |

`systemctl status vpsfortify-job-JOB.service` and `sudo vpsfortify security report JOB`
refer to an approved job ID. Raw scanner stdout is not retained; reports intentionally
contain bounded limitations rather than raw secrets. Do not post production output in issues.
