# Privacy Filter Lists Specification (`privacy/filters/v1/`)

Independent, cryptographically signed, zero-code domain filter lists for **Fuji Proxy** (Chrome MV3 & Firefox MV3) and future **Fuji VPN** clients.

## 1. Layout

| File | Description |
| --- | --- |
| `privacy/filters/v1/manifest.json` | Signed release manifest (`dataset: "privacy/filters/v1"`, monotonic `releaseSequence`, 90-day `expiresAt`, `minClients`, exact SHA-256 + byte lengths, source provenance) |
| `privacy/filters/v1/manifest.sig` | Detached `ECDSA-P256-SHA256` IEEE P1363 64-byte raw signature (`keyId: "fuji-data-prod-2026-v1"`) over exact UTF-8 bytes of `manifest.json` |
| `privacy/filters/v1/CHECKSUMS.sha256` | Standard SHA-256 verification file |
| `privacy/filters/v1/{ads,trackers,malware,social,cookie-banners,annoyances}.json` | Static domain/path payloads (zero JavaScript, zero scriptlets, zero remote code) |
| `privacy/filters/v1/safeguards.json` | Protected payment gateways, CAPTCHA providers, OAuth/SSO endpoints, video CDNs, and core platforms excluded from blocking |
| `privacy/filters/v1/curated-seed.json` | First-party MIT curated baseline (Global + Iran) |

## 2. Safety & Budget Guarantees

- **Strict License Hygiene:** Only formal `MIT` and `MPL-2.0` (Public Suffix List filter-only) sources are consumed. Copyleft (`GPL`, `AGPL`, `CC-BY-SA`), non-commercial (`CC-BY-NC`), and unlicensed feeds are excluded.
- **Anti-False-Positive Invariants:** Every published domain is verified against `safeguards.json`, ICANN Public Suffix boundaries, and multi-tenant hosting/dynamic-DNS platforms (`000webhostapp.com`, `blogspot.*`, `duckdns.org`, `pages.dev`, `github.io`, etc.).
- **Browser Budgets:** Hard-capped at `<= 14,000` total domains and `<= 0.50 MB` total JSON across all 6 categories, mapping to `< 50` delta DNR rules at `250` domains/rule (well under Firefox's 5,000 and Chrome's 30,000 dynamic rule limits).
- **Fail-Closed CI Guards:** Rejects any category drop `> 35%`, spike `> 250%`, curated baseline regression, signature mismatch, or `releaseSequence` downgrade while preserving the last known-good signed release.

## 3. Offline Verification

```bash
cd privacy/filters/v1 && shasum -a 256 -c CHECKSUMS.sha256
python3 scripts/sign_privacy_release.py verify \
  --repo-dir . \
  --public-key-spki "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWhRfPi62nfm7gseCbs4RHTjnEitY1cFgAT6n35pGRvNFyI0tCE+sSsJwrobX5+cEcWK0Z/WQDYOlww2rTjWMDg=="
```
