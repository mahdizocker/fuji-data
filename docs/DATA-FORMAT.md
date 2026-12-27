# Fuji Data Format Specification

## Directory Structure & Extensibility

Top-level namespaces separate independent data domains and schema versions:

```text
routing/
  iran/
    v1/
      manifest.json
      manifest.sig
      domains.json
      ip-ranges.json
      CHECKSUMS.sha256
# Reserved future namespaces (not yet published):
# privacy/blocklists/v1/
# routing/<region>/v1/
```

Breaking schema changes MUST introduce a new version directory (e.g., `v2/`), keeping `v1/` intact for deployed clients.

## `manifest.json` (Schema v1)

| Field | Type | Contract |
| --- | --- | --- |
| `schemaVersion` | `1` | Fixed integer schema version |
| `dataset` | `"routing/iran/v1"` | Dataset identifier |
| `channel` | `"stable"` | Release channel |
| `repository` | `"mahdizocker/fuji-data"` | Expected repository identity |
| `releaseSequence` | `integer >= 1` | Strictly monotonic sequence number; clients reject downgrades and enforce a non-decreasing high-water floor across rollbacks |
| `dataVersion` | `string` | Human-readable version (e.g., `2026.12.27`) |
| `publishedAt` | `ISO-8601 UTC` | Exact publication timestamp (never future-dated) |
| `minExtensionVersion` | `integer` | Minimum Fuji Proxy major version (`1`) |
| `minClients` | `{ fujiProxy: 1, fujiVpn: 1 }` | Multi-client compatibility floor shared by Fuji Proxy and Fuji VPN |
| `files.domains` | `{ path, sha256, bytes, dataVersion, updatedAt }` | Exact relative path, lowercase 64-hex SHA-256, and exact UTF-8 byte length of `domains.json` |
| `files.ipRanges` | `{ path, sha256, bytes, dataVersion, updatedAt }` | Exact relative path, lowercase 64-hex SHA-256, and exact UTF-8 byte length of `ip-ranges.json` |
| `coverage` | `object` | Transparent domain & IP counts by provenance tier |
| `sources` | `array` | Upstream source URLs, revisions, licenses, update timestamps, and SHA-256 hashes |

## `manifest.sig` (Version 1)

```json
{
  "version": 1,
  "algorithm": "ECDSA-P256-SHA256",
  "keyId": "fuji-data-prod-2026-v1",
  "manifestSha256": "<64-hex sha256 of exact manifest.json UTF-8 bytes>",
  "signature": "<base64 of 64-byte IEEE P1363 raw (r || s) ECDSA P-256 signature>"
}
```

## Multi-Client Compatibility (Fuji Proxy & Fuji VPN)

- **Fuji Proxy (Chrome & Firefox MV3):** Verifies `manifest.sig` via Web Crypto `crypto.subtle.verify`, enforces exact SHA-256 and byte lengths, downloads only changed files, and applies snapshots atomically with two-step rollback.
- **Fuji VPN (Future Rust / Core Client):** Can verify the exact same `manifest.sig` using standard `p256`/`ring` ECDSA P-256 verification and consume `ip-ranges.json` (`ipv4Prefixes`, `ipv6Prefixes`, `ipv4Ranges`, `ipv6Ranges`, `asnCount`) and `domains.json` directly.
