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
