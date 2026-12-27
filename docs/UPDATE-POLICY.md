# Update Policy & Freshness Rules

## Automated Cadence

| Operation | Frequency | Trigger |
| --- | --- | --- |
| Upstream source check (`v2fly`, `PSL`, `bootmortis`) | **Daily** (`03:00 UTC`) | GitHub Actions schedule |
| RIPEstat `IR` IPv4/IPv6 ranges refresh | **Weekly** (Sundays) | GitHub Actions schedule / `workflow_dispatch` |
| Live independent domain revalidation (Apex + `www.` + BGP IR ASN) | **Every 14 days** (1st & 15th UTC) | GitHub Actions schedule / `workflow_dispatch` |
| Client manifest check (after explicit user opt-in) | **Every 24 hours** | Extension alarm (Chrome / Firefox) |

## Freshness & Fail-Safe Guarantees

1. **Hard 90-day domain routing list TTL:** Every assessed or revalidated routing list carries its real verification date (`verifiedAt`). Lists older than 90 days automatically expire fail-safe (`unknown` -> normal proxy route).
2. **14-day expiry warning:** Clients warn users 14 days before the earliest routing list expiry.
3. **No synthetic freshness:** Publication timestamps NEVER renew `verifiedAt` on unverified upstream data. If an upstream source stops updating, its original date is preserved honestly until expiry.
4. **Fail-closed publishing:** If required upstream checks fail, schema/public-IP/global-exclusion checks fail, or coverage drops by more than `40%` unexpectedly, the automation aborts immediately and leaves the last known-good release untouched.
