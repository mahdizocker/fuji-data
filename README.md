# Fuji Data (`mahdizocker/fuji-data`)

Shared, versioned, cryptographically signed static routing datasets for **Fuji Proxy** and **Fuji VPN**.

- **Zero authentication required** — public read-only HTTPS access via GitHub Raw (`raw.githubusercontent.com`).
- **Zero executable code** — strictly static JSON payloads, detached cryptographic signatures, and SHA-256 checksums.
- **Zero telemetry** — clients fetch static manifests only; no browsing history, domains, or identifiers are ever sent.
- **Extensible layout** — publishes Iranian domestic routing data (`routing/iran/v1/`) and privacy content-blocking filter lists (`privacy/filters/v1/`) independently without breaking existing clients.

## Published Datasets

### `routing/iran/v1/`

| File | Description | URL |
| --- | --- | --- |
| `manifest.json` | Signed release metadata, monotonic `releaseSequence`, source provenance, client compatibility (`fujiProxy`, `fujiVpn`), and exact SHA-256 + byte lengths | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/routing/iran/v1/manifest.json` |
| `manifest.sig` | Detached `ECDSA-P256-SHA256` signature (IEEE P1363 64-byte `r\|\|s`, base64) over exact UTF-8 bytes of `manifest.json` | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/routing/iran/v1/manifest.sig` |
| `domains.json` | Non-`.ir` Iranian domain catalog: curated records, verified `.ir` aliases, independently revalidated Iran-hosted domains, community routing lists, and conservative `withheldDomains` | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/routing/iran/v1/domains.json` |
| `ip-ranges.json` | Compact public Iranian IPv4 & IPv6 ranges and CIDRs derived from RIPEstat Country Resource List (`IR`) | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/routing/iran/v1/ip-ranges.json` |
| `CHECKSUMS.sha256` | Standard `sha256sum` file for CLI verification | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/routing/iran/v1/CHECKSUMS.sha256` |

### `privacy/filters/v1/`

| File | Description | URL |
| --- | --- | --- |
| `manifest.json` | Signed release metadata, monotonic `releaseSequence`, 90-day `expiresAt`, client compatibility (`fujiProxy`, `fujiVpn`), source provenance, and exact SHA-256 + byte lengths | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/privacy/filters/v1/manifest.json` |
| `manifest.sig` | Detached `ECDSA-P256-SHA256` signature (IEEE P1363 64-byte `r\|\|s`, base64) over exact UTF-8 bytes of `manifest.json` | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/privacy/filters/v1/manifest.sig` |
| `{ads,trackers,malware,social,cookie-banners,annoyances}.json` | Categorized, anti-FP-filtered static domain/path blocklists (zero executable code, `< 0.50 MB` total) | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/privacy/filters/v1/ads.json` |
| `safeguards.json` | Protected payment gateways, CAPTCHA, OAuth/SSO, video CDN, and core platform exclusions | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/privacy/filters/v1/safeguards.json` |
| `CHECKSUMS.sha256` | Standard `sha256sum` file for CLI verification | `https://raw.githubusercontent.com/mahdizocker/fuji-data/main/privacy/filters/v1/CHECKSUMS.sha256` |

## Current Release Snapshot

- **Data Version:** `2026.12.27`
- **Release Sequence:** `1`
- **Published At:** `2026-12-27T03:03:05Z`
- **Signing Key ID:** `fuji-data-prod-2026-v1` (`ECDSA-P256-SHA256`)
- **Pinned Public Key (SPKI Base64):** `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWhRfPi62nfm7gseCbs4RHTjnEitY1cFgAT6n35pGRvNFyI0tCE+sSsJwrobX5+cEcWK0Z/WQDYOlww2rTjWMDg==`
- **Coverage:** `35` curated records, `2` verified `.ir` aliases, `32,072` independently revalidated Iran-hosted domains, `98` `v2fly` domains, `25,319` legacy `bootmortis`-only tail domains, `571` withheld exclusions, `1,751` IPv4 ranges, `578` IPv6 ranges.

## Offline Verification

```bash
# 1. Verify file SHA-256 checksums
cd routing/iran/v1 && shasum -a 256 -c CHECKSUMS.sha256

# 2. Verify ECDSA-P256-SHA256 cryptographic signature against pinned public key
python3 scripts/sign_release.py verify \
  --repo-dir . \
  --public-key-spki "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWhRfPi62nfm7gseCbs4RHTjnEitY1cFgAT6n35pGRvNFyI0tCE+sSsJwrobX5+cEcWK0Z/WQDYOlww2rTjWMDg=="
```

## Documentation

- [Data Format Specification](docs/DATA-FORMAT.md)
- [Privacy Filter Lists Specification](docs/PRIVACY-FILTERS.md)
- [Update Policy & Cadence](docs/UPDATE-POLICY.md)
- [Security & Key Management](docs/SECURITY-AND-KEYS.md)
- [Third-Party Licenses & Provenance](THIRD-PARTY-LICENSES.md)
- [Changelog](CHANGELOG.md)
