# Update Policy & Freshness Rules

## Automated Cadence

| Operation | Frequency | Trigger |
| --- | --- | --- |
| Upstream source check (`v2fly`, `PSL`, `bootmortis`) | **Daily** (`03:00 UTC`) | GitHub Actions schedule |
| RIPEstat `IR` IPv4/IPv6 ranges refresh | **Weekly** (Sundays) | GitHub Actions schedule / `workflow_dispatch` |
| Live independent domain revalidation (Apex + `www.` + BGP IR ASN) | **Every 14 days** (1st & 15th UTC) | GitHub Actions schedule / `workflow_dispatch` |
| Client manifest check (after explicit user opt-in) | **Every 24 hours** | Extension alarm (Chrome / Firefox) |

## Freshness, Quarantine & Fail-Safe Guarantees

1. **Hard 90-day domain routing list TTL:** Every assessed or revalidated routing list carries its real verification date (`verifiedAt`). Lists older than 90 days automatically expire fail-safe (`unknown` -> normal proxy route).
2. **14-day expiry warning:** Clients warn users 14 days before the earliest routing list expiry.
3. **No synthetic freshness:** Publication timestamps NEVER renew `verifiedAt` on unverified upstream data or quarantined domains.
4. **Quarantine, Retry & Automatic Recovery (`state/domain-health.json`):**
   - **Transient DNS errors / timeouts / `SERVFAIL`:** Active domains move to `quarantine_transient` while preserving their **original unextended `verifiedAt`**. They are never permanently deleted on a single DNS glitch and automatically return to `active` once healthy (retiring only after 3 consecutive transient failures or 90-day TTL expiry).
   - **Confirmed dual-resolver `NXDOMAIN` (`1.1.1.1` + `8.8.8.8`):** Moves to `quarantine_suspect` on Strike 1 and `retired` on Strike 2, with automatic recovery if the domain resolves to Iran again.
   - **Foreign IP / Sinkhole:** Exits active `routingLists` immediately (safety-first) while remaining in `quarantine_suspect` for up to 3 cycles for automatic recovery if hosting returns to Iran.
5. **Fail-closed publishing & failure alerts:** If runner transient DNS error rate exceeds `25%`, active coverage drops by more than `40%`, schema/public-IP/global-exclusion checks fail, or anti-downgrade verification fails, the automation aborts immediately, preserves the last known-good release, and opens/updates a deduplicated `automation-alert` GitHub Issue (auto-closing upon recovery).
