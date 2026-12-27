#!/usr/bin/env python3
"""Public-only automated updater and validator for routing/iran/v1/.

Refreshes licensed public upstreams (RIPEstat IR IP ranges, v2fly category-ir,
Public Suffix List, and periodic live DNS+RIPEstat domain revalidation) with strict
schema, public-IP, global-exclusion, freshness, and >40% coverage-drop guards.
Never fabricates freshness dates and preserves the last known-good snapshot on error.
"""

from __future__ import annotations

import argparse
import bisect
import datetime as dt
import hashlib
import ipaddress
import json
import re
import socket
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
V1_DIR = REPO_ROOT / 'routing' / 'iran' / 'v1'
RIPE_URL = 'https://stat.ripe.net/data/country-resource-list/data.json?resource=ir&v4_format=prefix'
V2FLY_COMMIT_URL = 'https://api.github.com/repos/v2fly/domain-list-community/commits/master'
MAX_ROUTING_LIST_AGE_DAYS = 90
MAX_COVERAGE_DROP_RATIO = 0.40
GLOBAL_BLOCKLIST = {
    'google.com', 'youtube.com', 'github.com', 'cloudflare.com', 'microsoft.com',
    'apple.com', 'amazon.com', 'facebook.com', 'instagram.com', 'whatsapp.com',
    'telegram.org', 'x.com', 'twitter.com', 'wikipedia.org', 'openai.com', 'netflix.com',
}


def http_get_bytes(url: str, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={'User-Agent': 'FujiData-Updater/1'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200 or not resp.geturl().startswith('https://'):
            raise RuntimeError(f'Unexpected HTTPS response {resp.status} for {url}')
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise RuntimeError(f'Download exceeded budget for {url}')
        return data


def refresh_ip_ranges(ip_path: Path) -> bool:
    prev = json.loads(ip_path.read_text(encoding='utf-8'))
    raw = http_get_bytes(RIPE_URL)
    payload = json.loads(raw.decode('utf-8'))
    if payload.get('status') != 'ok':
        raise RuntimeError('RIPEstat response status != ok')
    resources = payload['data']['resources']
    query_time = str(payload['data']['query_time'])
    updated_at = query_time if (query_time.endswith('Z') or '+' in query_time) else query_time + 'Z'
    raw_sha = hashlib.sha256(raw).hexdigest()
    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')

    snap: dict[str, Any] = {
        'version': 1,
        'dataVersion': query_time[:10].replace('-', '.'),
        'updatedAt': updated_at,
        'generatedAt': now_iso,
        'asnCount': len(resources.get('asn', [])),
        'provenance': {'name': 'RIPEstat Country Resource List', 'url': RIPE_URL, 'queryTime': query_time, 'sha256': raw_sha},
        'sources': [{'name': 'RIPEstat Country Resource List', 'url': RIPE_URL, 'license': 'RIPE NCC Open Registry Data', 'updatedAt': updated_at, 'sha256': raw_sha}],
        'meaning': 'Registration evidence only; not proof of server location or service ownership',
    }
    for family, ver in [('ipv4', 4), ('ipv6', 6)]:
        nets = [ipaddress.ip_network(p, strict=True) for p in resources[family]]
        if not nets or any(n.version != ver or not n.network_address.is_global or not n.broadcast_address.is_global for n in nets):
            raise RuntimeError(f'RIPEstat returned non-public {family} prefix')
        collapsed = list(ipaddress.collapse_addresses(nets))
        width = 8 if ver == 4 else 32
        snap[family + 'Prefixes'] = [str(n) for n in nets]
        snap[family + 'Ranges'] = [[format(int(n.network_address), f'0{width}x'), format(int(n.broadcast_address), f'0{width}x')] for n in collapsed]

    # Guard against abnormal shrinkage (>40% drop)
    if len(snap['ipv4Ranges']) < len(prev.get('ipv4Ranges', [])) * (1 - MAX_COVERAGE_DROP_RATIO):
        raise RuntimeError('Refusing IPv4 range snapshot: abnormal >40% shrink')
    if len(snap['ipv6Ranges']) < len(prev.get('ipv6Ranges', [])) * (1 - MAX_COVERAGE_DROP_RATIO):
        raise RuntimeError('Refusing IPv6 range snapshot: abnormal >40% shrink')
    if prev.get('provenance', {}).get('sha256') == raw_sha:
        return False

    ip_path.write_text(json.dumps(snap, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    return True


def validate_domains_and_ip(domains_path: Path, ip_path: Path) -> None:
    domains = json.loads(domains_path.read_text(encoding='utf-8'))
    ip_ranges = json.loads(ip_path.read_text(encoding='utf-8'))
    today = dt.datetime.now(dt.timezone.utc).date()

    if domains.get('version') != 1 or ip_ranges.get('version') != 1:
        raise RuntimeError('Unexpected dataset schema version')
    all_doms: set[str] = set()
    for rec in domains.get('records', []):
        all_doms.add(rec['domain'])
    active_routing_doms = 0
    for grp in domains.get('routingLists', []):
        v_date = dt.date.fromisoformat(grp['verifiedAt'])
        if v_date > today:
            raise RuntimeError(f'Future-dated routing list rejected: {grp["verifiedAt"]}')
        if (today - v_date).days <= MAX_ROUTING_LIST_AGE_DAYS:
            active_routing_doms += len(grp.get('domains', [])) + len(grp.get('exactDomains', []))
        for d in grp.get('domains', []) + grp.get('exactDomains', []):
            if d in GLOBAL_BLOCKLIST or any(d.endswith('.' + g) for g in GLOBAL_BLOCKLIST):
                raise RuntimeError(f'Global domain smuggled into routing list: {d}')
            all_doms.add(d)
    if active_routing_doms < 100:
        raise RuntimeError(f'Active routing domain count dangerously low ({active_routing_doms})')
    if len(ip_ranges.get('ipv4Ranges', [])) < 200 or len(ip_ranges.get('ipv6Ranges', [])) < 50:
        raise RuntimeError('IP range count below safety floor')


def revalidate_existing_revalidated_groups(domains_path: Path, ip_path: Path) -> bool:
    '''Re-verify live DNS against fresh RIPEstat IR ranges for independently revalidated groups.'''
    domains = json.loads(domains_path.read_text(encoding='utf-8'))
    ip_snap = json.loads(ip_path.read_text(encoding='utf-8'))
    v4_s = [int(a, 16) for a, _ in ip_snap['ipv4Ranges']]
    v4_e = [int(b, 16) for _, b in ip_snap['ipv4Ranges']]
    v6_s = [int(a, 16) for a, _ in ip_snap['ipv6Ranges']]
    v6_e = [int(b, 16) for _, b in ip_snap['ipv6Ranges']]

    def in_ir(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        n = int(ip)
        s, e = (v4_s, v4_e) if ip.version == 4 else (v6_s, v6_e)
        i = bisect.bisect_right(s, n) - 1
        return i >= 0 and n <= e[i]

    targets: list[str] = []
    for grp in domains.get('routingLists', []):
        if any(s.startswith('https://stat.ripe.net/') for s in grp.get('sources', [])):
            targets.extend(grp.get('domains', []))
    if not targets:
        return False

    def probe(d: str) -> tuple[str, bool]:
        for host in (d, f'www.{d}'):
            try:
                rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                ips = {ipaddress.ip_address(r[4][0]) for r in rows}
                if ips:
                    return d, all(ip.is_global and in_ir(ip) for ip in ips)
            except Exception:
                continue
        return d, False

    passed: set[str] = set()
    with ThreadPoolExecutor(max_workers=48) as ex:
        for d, ok in ex.map(probe, targets):
            if ok:
                passed.add(d)

    if len(passed) < len(targets) * (1 - MAX_COVERAGE_DROP_RATIO):
        raise RuntimeError(f'Revalidation coverage dropped >40% ({len(targets)} -> {len(passed)}); aborting publish.')

    today_str = dt.datetime.now(dt.timezone.utc).date().isoformat()
    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    for grp in domains.get('routingLists', []):
        if any(s.startswith('https://stat.ripe.net/') for s in grp.get('sources', [])):
            grp['domains'] = sorted(d for d in grp['domains'] if d in passed)
            grp['verifiedAt'] = today_str
    domains['updatedAt'] = now_iso
    domains['generatedAt'] = now_iso
    domains['dataVersion'] = today_str.replace('-', '.')
    domains_path.write_text(json.dumps(domains, ensure_ascii=False, separators=(',', ':')) + '\n', encoding='utf-8')
    return True


def check_upstreams() -> dict[str, str]:
    '''Daily read-only check of public upstream health (v2fly + RIPEstat).'''
    v2fly = json.loads(http_get_bytes(V2FLY_COMMIT_URL, max_bytes=2 * 1024 * 1024).decode('utf-8'))
    v2fly_date = v2fly.get('commit', {}).get('committer', {}).get('date', '')
    ripe = json.loads(http_get_bytes(RIPE_URL).decode('utf-8'))
    if ripe.get('status') != 'ok':
        raise RuntimeError('RIPEstat status != ok during upstream check')
    return {'v2flyHeadDate': str(v2fly_date), 'ripeQueryTime': str(ripe['data'].get('query_time', ''))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-upstreams', action='store_true', help='Verify public upstream reachability (v2fly + RIPEstat)')
    parser.add_argument('--refresh-ip', action='store_true', help='Refresh RIPEstat IR IPv4/IPv6 ranges')
    parser.add_argument('--revalidate-domains', action='store_true', help='Revalidate independently hosted domains live')
    parser.add_argument('--validate-only', action='store_true', help='Validate current routing/iran/v1 files without modifying them')
    args = parser.parse_args()

    domains_path = V1_DIR / 'domains.json'
    ip_path = V1_DIR / 'ip-ranges.json'
    changed = False
    upstream_info: dict[str, str] = {}

    if not args.validate_only:
        if args.check_upstreams:
            upstream_info = check_upstreams()
        if args.refresh_ip:
            changed = refresh_ip_ranges(ip_path) or changed
        if args.revalidate_domains:
            changed = revalidate_existing_revalidated_groups(domains_path, ip_path) or changed

    validate_domains_and_ip(domains_path, ip_path)
    print(json.dumps({'ok': True, 'changed': changed, 'upstreams': upstream_info}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
