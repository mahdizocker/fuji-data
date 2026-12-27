# Security Model & Key Management

## Cryptographic Verification

- **Algorithm:** `ECDSA-P256-SHA256` (NIST P-256 / secp256r1, IEEE P1363 64-byte raw `r || s` signature over exact UTF-8 bytes of `routing/iran/v1/manifest.json`).
- **Active Production Key ID:** `fuji-data-prod-2026-v1`
- **Pinned Public Key (SPKI Base64):** `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWhRfPi62nfm7gseCbs4RHTjnEitY1cFgAT6n35pGRvNFyI0tCE+sSsJwrobX5+cEcWK0Z/WQDYOlww2rTjWMDg==`
- **Private Key Custody:** Stored strictly outside all Git repositories (offline owner vault + encrypted GitHub Actions Repository Secret `FUJI_DATA_SIGNING_PRIVATE_KEY`, scoped ONLY to the single signing step after all validation gates pass). Never committed, logged, or embedded in clients.
- **Workflow Supply-Chain Hardening:** Workflow uses top-level `permissions: {}`, immutable 40-char commit-SHA pinned actions (`actions/checkout`, `actions/setup-python`), pinned wheel-only `cryptography==51.0.1`, pre-publish unit tests, `--prev-manifest` anti-replay/downgrade checks, and automatic `automation-alert` GitHub Issue alerting on failure with auto-closure upon recovery.
- **Test Key Isolation:** Ephemeral test keys (`fuji-data-test-v1`) are used exclusively in local CI/E2E tests and are explicitly blocked from production builds by `release_preflight.py`.

## Client-Side Protections

1. **Manifest-first verification:** Clients fetch and verify `manifest.sig` before downloading any data file.
2. **Pre-request redirect validation:** Clients use `redirect: 'manual'` and validate redirect targets against the strict `mahdizocker/fuji-data` allowlist *before* issuing any redirected request.
3. **Mandatory integrity:** Both exact `sha256` and exact UTF-8 `bytes` from the signed manifest are verified before parsing JSON.
4. **Rollback-safe anti-downgrade floor:** Clients persist a monotonic `highWaterReleaseSequence` that is **never lowered** when a user rolls back to a previous snapshot or bundled data. Deliberate rollback also blocks automatic re-application of the rolled-back sequence until a strictly newer signed release is published.

## Key Rotation Procedure (Planned)

1. Generate a new offline keypair: `python3 scripts/sign_release.py keygen --out-dir ~/.config/fuji-data/signing-keys --key-id fuji-data-prod-2027-v2`.
2. Add the new public SPKI to `IRANIAN_LIST_TRUSTED_PUBLIC_KEYS` in Fuji Proxy (and Fuji VPN) **alongside** `fuji-data-prod-2026-v1` (dual-key overlap window).
3. Ship updated client builds so active users trust both keys.
4. Update GitHub Secret `FUJI_DATA_SIGNING_PRIVATE_KEY` and `SIGNING_KEY_ID` in `mahdizocker/fuji-data` to sign new releases with the new key.
5. After the client migration window completes, retire `fuji-data-prod-2026-v1` from the trusted key ring.

## Key Compromise / Emergency Revocation

1. Immediately delete `FUJI_DATA_SIGNING_PRIVATE_KEY` from GitHub Actions Secrets and pause the workflow.
2. Generate a replacement offline keypair and ship an emergency client update removing the compromised `keyId` from `IRANIAN_LIST_TRUSTED_PUBLIC_KEYS`.
3. Audit `git log` on `mahdizocker/fuji-data` and revert any unauthorized commit on `main`; publish a clean signed release with a strictly higher `releaseSequence`.

## Key Recovery

Keep an encrypted offline backup of `~/.config/fuji-data/signing-keys/fuji-data-prod-2026-v1.private.pem` (e.g., encrypted external USB / password manager secure note). If the key is permanently lost (without compromise), follow the Key Rotation procedure above: add a new `keyId` to clients and switch signing to the new key.
