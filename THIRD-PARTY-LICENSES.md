# Third-Party Data Sources & Licenses

Only sources with clear, redistribution-compatible open licenses are included in `fuji-data`.
Sources under incompatible copyleft licenses (such as `GPL-3.0`) or without an explicit license are excluded.

| Source | License | Role in `routing/iran/v1` | Redistribution Status |
| --- | --- | --- | --- |
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) (`category-ir`, `category-ads-ir`) | **MIT** | Active daily community routing list & ad exclusions | Permitted with copyright/license notice |
| [RIPEstat Country Resource List (`IR`)](https://stat.ripe.net/data/country-resource-list/data.json?resource=ir&v4_format=prefix) | **RIPE NCC Open Registry Data** | Authoritative Iranian IPv4, IPv6 prefixes and ASN allocations | Permitted with attribution |
| [Public Suffix List](https://github.com/publicsuffix/list) | **MPL-2.0** | Excludes shared public registry boundaries from domestic routing | Permitted; data file unmodified, license preserved |
| [bootmortis/ito-gov-mirror](https://github.com/bootmortis/ito-gov-mirror) | **MIT** | Candidate registry discovery corroborated live via DNS + RIPEstat | Permitted with MIT attribution |
| [bootmortis/enamad-mirror](https://github.com/bootmortis/enamad-mirror) | **MIT** | Candidate registry discovery corroborated live via DNS + RIPEstat | Permitted with MIT attribution |
| [Chocolate4U/iwmf.ir-Mirror](https://github.com/Chocolate4U/iwmf.ir-Mirror) | **MIT** | Candidate registry discovery corroborated live via DNS + RIPEstat | Permitted with MIT attribution |
| [bootmortis/iran-hosted-domains](https://github.com/bootmortis/iran-hosted-domains) | **MIT** | Legacy fallback routing tail & proxy/ads exclusions (honestly dated; expires after 90 days if upstream stays stalled) | Permitted with MIT attribution |
| [ipverse/rir-ip](https://github.com/ipverse/rir-ip) | **CC0-1.0** | Independent cross-verification reference for RIPEstat IP ranges | Public domain dedication |

## Explicitly Excluded Sources

- **`Chocolate4U/Iran-v2ray-rules` / `Iran-clash-rules` / `Iran-sing-box-rules`:** Excluded due to `GPL-3.0` license incompatibility and inclusion of ad networks and public suffix boundaries.
- **`kaldaun/iran-directory`:** Excluded due to absence of an open redistribution license.

## Additional Sources for `privacy/filters/v1`

| Source | License | Role in `privacy/filters/v1` | Redistribution Status |
| --- | --- | --- | --- |
| Fuji Proxy Curated Privacy Lists (`curated-seed.json`) | **MIT** | Global + Iranian ad/tracker/malware/social/CMP/annoyance baseline and anti-FP safeguards | First-party MIT |
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) (`category-ads-all`, `category-ads-ir`, `category-telemetry`) | **MIT** | Global & Iranian advertising and telemetry domain enrichment | Permitted with MIT notice |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (`data/StevenBlack/hosts`, `data/add.Risk/hosts`, `data/add.2o7Net/hosts` ONLY) | **MIT** | Own MIT-licensed ad, tracker, and risk sub-files (third-party non-MIT sub-lists excluded) | Permitted with MIT notice |
| [anudeepND/blacklist](https://github.com/anudeepND/blacklist) (`adservers.txt`, `CoinMiner.txt`) | **MIT** | Capped high-signal root ad servers and cryptominer domains | Permitted with MIT notice |
| [mitchellkrogza/Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) (`phishing-domains-ACTIVE`, `phishing-domains-NEW-today`) | **MIT** | Dedicated active phishing root domains filtered against PSL & multi-tenant platforms | Permitted with MIT notice |
| [Public Suffix List](https://github.com/publicsuffix/list) | **MPL-2.0** | Excludes ICANN public suffixes and private multi-tenant hosting boundaries from blocking | Permitted; filter-only |

### Explicitly Excluded Privacy Filter Sources

- **AdGuard Filters, HaGeZi DNS Blocklists, Phishing Army:** Excluded due to `GPL-3.0` copyleft incompatibility.
- **PersianBlocker (`MasterKia/PersianBlocker`):** Excluded due to `AGPL-3.0` copyleft incompatibility.
- **Disconnect.me:** Excluded due to `CC BY-NC-SA 4.0` non-commercial restriction.
- **EasyList / EasyPrivacy / Fanboy:** Excluded from this MIT pipeline due to `GPL-3.0 / CC-BY-SA 3.0` share-alike obligations.
- **Peter Lowe (`pgl.yoyo.org`):** Excluded because the feed carries no formal OSI open-source redistribution license.
