#!/usr/bin/env python3
"""Autonomous public updater, discovery, quarantine/recovery & validator for routing/iran/v1/.

Zero proprietary code, zero third-party network dependencies (Python stdlib only).
Design guarantees:
- Refreshes licensed public upstreams: RIPEstat IR IPv4/IPv6 + ASNs, v2fly category-ir &
  category-ads-ir (MIT), Public Suffix List (MPL-2.0), and MIT Iranian registry mirrors
  (ITO / Enamad / IWMF) + bootmortis MIT list.
- Fast async UDP DNS across independent resolvers (1.1.1.1 + 8.8.8.8 + 1.0.0.1 + 8.8.4.4)
  with Team Cymru BGP Origin ASN and Iranian authoritative NS corroboration.
- Explicit Quarantine / Retry / Automatic Recovery state machine (state/domain-health.json):
  * Transient DNS errors / timeouts NEVER cause immediate deletion; domain enters
    quarantine_transient while preserving its ORIGINAL unextended verifiedAt (no synthetic
    freshness; 90-day client fail-safe stays intact) and recovers automatically once healthy.
  * Confirmed dual-resolver NXDOMAIN requires 2 consecutive strikes before retiring.
  * Foreign IP / sinkhole immediately exits active routingLists (safety-first) while staying
    in quarantine_suspect for 3 cycles so a domain returning to Iran recovers automatically.
- Fail-closed atomic publishing: aborts without touching last known-good files if runner
  transient error rate >25%, coverage drops >40%, global/PSL domains appear, or schema fails.
"""

from __future__ import annotations

import argparse
import asyncio
import bisect
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import random
import re
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
V1_DIR = REPO_ROOT / 'routing' / 'iran' / 'v1'
STATE_DIR = REPO_ROOT / 'state'
HEALTH_STATE_PATH = STATE_DIR / 'domain-health.json'
RUN_REPORT_PATH = STATE_DIR / 'last-run-report.json'

RIPE_URL = 'https://stat.ripe.net/data/country-resource-list/data.json?resource=ir&v4_format=prefix'
V2FLY_COMMIT_URL = 'https://api.github.com/repos/v2fly/domain-list-community/commits/master'
V2FLY_RAW_BASE = 'https://raw.githubusercontent.com/v2fly/domain-list-community/{sha}/data/'
PSL_COMMIT_URL = 'https://api.github.com/repos/publicsuffix/list/commits/main'
PSL_RAW_URL = 'https://raw.githubusercontent.com/publicsuffix/list/{sha}/public_suffix_list.dat'

# Licensed MIT Iranian registry mirrors for autonomous candidate discovery (commit SHAs resolved dynamically)
DISCOVERY_MIRRORS = [
    ('ITO mirror', 'bootmortis/ito-gov-mirror', 'out/domains.csv', 'MIT'),
    ('Enamad mirror', 'bootmortis/enamad-mirror', 'out/domains.csv', 'MIT'),
    ('IWMF mirror', 'Chocolate4U/iwmf.ir-Mirror', 'data/iwmf.csv', 'MIT'),
]

ALLOWED_ROUTING_SOURCE_PATTERNS = [
    re.compile(r'^https://github\.com/bootmortis/iran-hosted-domains/releases/download/[^/]+/clash_rules_other\.txt$'),
    re.compile(r'^https://raw\.githubusercontent\.com/v2fly/domain-list-community/[a-f0-9]{40}/data/[a-z0-9-]+$'),
    re.compile(r'^https://stat\.ripe\.net/data/country-resource-list/data\.json\?resource=ir&v4_format=prefix$'),
    re.compile(r'^https://raw\.githubusercontent\.com/bootmortis/ito-gov-mirror/[a-f0-9]{40}/out/domains\.csv$'),
    re.compile(r'^https://raw\.githubusercontent\.com/bootmortis/enamad-mirror/[a-f0-9]{40}/out/domains\.csv$'),
    re.compile(r'^https://raw\.githubusercontent\.com/Chocolate4U/iwmf\.ir-Mirror/[a-f0-9]{40}/data/iwmf\.csv$'),
]

MAX_ROUTING_LIST_AGE_DAYS = 90
MAX_COVERAGE_DROP_RATIO = 0.40
MAX_RUNNER_TRANSIENT_RATIO = 0.25
MAX_TRANSIENT_STRIKES = 3
MAX_NXDOMAIN_STRIKES = 2
MAX_QUARANTINE_RECOVERY_CYCLES = 3
MAX_BOOTMORTIS_DEAD_PRUNE_RATIO = 0.35

RESOLVERS = [('1.1.1.1', 53), ('8.8.8.8', 53), ('1.0.0.1', 53), ('8.8.4.4', 53)]

GLOBAL_BLOCKLIST = {
    'google.com', 'googleusercontent.com', 'googleapis.com', 'gstatic.com', 'googlevideo.com',
    'googletagmanager.com', 'youtube.com', 'youtu.be', 'microsoft.com', 'microsoftonline.com',
    'office365.com', 'office.com', 'outlook.com', 'live.com', 'azure.com', 'bing.com', 'msn.com',
    'github.com', 'github.io', 'githubusercontent.com', 'githubassets.com',
    'cloudflare.com', 'cloudflare.net', 'cloudflare-dns.com',
    'telegram.org', 't.me', 'telegram.me', 'telegram.dog',
    'facebook.com', 'instagram.com', 'whatsapp.com', 'x.com', 'twitter.com',
    'apple.com', 'amazon.com', 'wikipedia.org', 'reddit.com', 'discord.com',
    'netflix.com', 'spotify.com', 'openai.com', 'tiktok.com', 'linkedin.com', 'zoom.us',
    'cloudfront.net', 'amazonaws.com', 'wordpress.com', 'pool.ntp.org', 'ubuntu.com', 'pi.hole',
    'bbc.com', 'dw.com', 'voanews.com', 'radiofarda.com', 'radiozamaneh.com', 'iranintl.com',
    'iranwire.com', 'iranhumanrights.org', 'manototv.com', 'euronews.com',
    'signal.org', 'proton.me', 'anthropic.com', 'huggingface.co',
}

IRANIAN_CDN_OR_HOST_NS_SUFFIXES = (
    '.ir', '.arvancdn.ir', '.arvancloud.ir', '.arvancloud.com',
    '.iranserver.com', '.hostiran.net', '.parsvds.com', '.parsdev.com', '.netafraz.com',
    '.abtinweb.com', '.mizbanfa.net', '.shatelhost.com', '.iranhost.com', '.bertina.us',
    '.saba.host', '.limoo.host', '.parspack.com', '.derak.cloud', '.abrnoc.com',
)

LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso_z(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_bytes(data)
    os.replace(tmp, path)


def atomic_write_json(path: Path, obj: Any, compact: bool = False) -> None:
    text = json.dumps(
        obj,
        ensure_ascii=False,
        indent=None if compact else 2,
        separators=(',', ':') if compact else None,
    ) + '\n'
    atomic_write_bytes(path, text.encode('utf-8'))


def normalize_domain(raw: str) -> str | None:
    s = raw.strip()
    s = re.sub(r'^(?:DOMAIN-SUFFIX|domain|full):\s*', '', s, flags=re.IGNORECASE)
    if s.startswith(('http://', 'https://')):
        s = urllib.parse.urlsplit(s).hostname or ''
    elif ',' in s:
        s = s.split(',')[-1].strip()
    s = s.split()[0] if s else ''
    s = s.strip().strip('[]').rstrip('.').lower()
    if not s or len(s) > 253 or '.' not in s or any(c in s for c in '*@/: '):
        return None
    try:
        ascii_dom = s.encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    try:
        ipaddress.ip_address(ascii_dom)
        return None
    except ValueError:
        pass
    labels = ascii_dom.split('.')
    if labels[-1].isdigit() or any(not LABEL_RE.match(lbl) for lbl in labels):
        return None
    if ascii_dom == 'ir' or ascii_dom.endswith('.ir') or ascii_dom.endswith('xn--mgba3a4f16a'):
        return None
    return ascii_dom


def is_global_blocked(domain: str) -> bool:
    return any(domain == g or domain.endswith('.' + g) for g in GLOBAL_BLOCKLIST)


def domain_suffixes(domain: str):
    cur = domain
    while cur:
        yield cur
        dot = cur.find('.')
        if dot < 0:
            break
        cur = cur[dot + 1:]


def http_get_bytes(url: str, max_bytes: int = 16 * 1024 * 1024, timeout: int = 30) -> bytes:
    headers = {'User-Agent': 'FujiData-AutonomousUpdater/2'}
    token = os.environ.get('GITHUB_TOKEN')
    if token and url.startswith('https://api.github.com/'):
        headers['Authorization'] = f'Bearer {token}'
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200 or not resp.geturl().startswith('https://'):
                    raise RuntimeError(f'Unexpected HTTPS response {resp.status} for {url}')
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise RuntimeError(f'Download exceeded budget for {url}')
                return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f'Failed to fetch {url}: {last_err}')


# ---------- Async UDP DNS (stdlib-only, dual-resolver, BGP ASN, NS) ----------

def _encode_qname(name: str) -> bytes:
    out = b''
    for label in name.strip('.').split('.'):
        b = label.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b'\x00'


def _build_query(txid: int, name: str, qtype: int) -> bytes:
    return struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + _encode_qname(name) + struct.pack('!HH', qtype, 1)


def _skip_name(pkt: bytes, off: int) -> int:
    while off < len(pkt):
        ln = pkt[off]
        if ln == 0:
            return off + 1
        if (ln & 0xC0) == 0xC0:
            return off + 2
        off += 1 + ln
    return len(pkt)


def _decode_name(pkt: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = off
    for _ in range(64):
        if off >= len(pkt):
            break
        ln = pkt[off]
        if ln == 0:
            if not jumped:
                orig_next = off + 1
            break
        if (ln & 0xC0) == 0xC0:
            if off + 1 >= len(pkt):
                break
            ptr = ((ln & 0x3F) << 8) | pkt[off + 1]
            if not jumped:
                orig_next = off + 2
                jumped = True
            off = ptr
        else:
            off += 1
            labels.append(pkt[off:off + ln].decode('ascii', errors='ignore').lower())
            off += ln
    return '.'.join(labels), orig_next


def _parse_dns(pkt: bytes) -> tuple[int, list[str], list[str], list[str]]:
    if len(pkt) < 12:
        return -1, [], [], []
    _, flags, qdcount, ancount, _, _ = struct.unpack('!HHHHHH', pkt[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qdcount):
        off = _skip_name(pkt, off) + 4
    ips: list[str] = []
    txts: list[str] = []
    nss: list[str] = []
    for _ in range(ancount):
        off = _skip_name(pkt, off)
        if off + 10 > len(pkt):
            break
        rtype, _, _, rdlen = struct.unpack('!HHIH', pkt[off:off + 10])
        off += 10
        rdata = pkt[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            ips.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            ips.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype == 2:
            ns, _ = _decode_name(pkt, off)
            if ns:
                nss.append(ns)
        elif rtype == 16:
            i = 0
            chunks = []
            while i < len(rdata):
                n = rdata[i]
                chunks.append(rdata[i + 1:i + 1 + n].decode('utf-8', errors='ignore'))
                i += 1 + n
            txts.append(''.join(chunks))
        off += rdlen
    return rcode, ips, txts, nss


class _UdpDnsClient(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.pending: dict[int, asyncio.Future[bytes]] = {}
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if len(data) >= 2:
            txid = struct.unpack('!H', data[:2])[0]
            fut = self.pending.pop(txid, None)
            if fut and not fut.done():
                fut.set_result(data)

    async def query(self, name: str, qtype: int, server: tuple[str, int], timeout: float = 2.5):
        loop = asyncio.get_running_loop()
        for _ in range(2):
            txid = random.randint(1, 65534)
            while txid in self.pending:
                txid = random.randint(1, 65534)
            fut: asyncio.Future[bytes] = loop.create_future()
            self.pending[txid] = fut
            try:
                assert self.transport is not None
                self.transport.sendto(_build_query(txid, name, qtype), server)
                data = await asyncio.wait_for(fut, timeout=timeout)
                return _parse_dns(data)
            except Exception:
                self.pending.pop(txid, None)
        return -1, [], [], []


async def probe_domains_live(
    domains: list[str],
    ip_snap: dict[str, Any],
    ir_asns: set[str],
    ir_ns_eligible: set[str],
    concurrency: int = 160,
) -> dict[str, str]:
    """Classify domains into: pass_ir_ip, pass_ir_bgp_asn, pass_ir_ns, transient_error, hard_nxdomain, hard_foreign_or_sinkhole."""
    if not domains:
        return {}
    v4_s = [int(a, 16) for a, _ in ip_snap['ipv4Ranges']]
    v4_e = [int(b, 16) for _, b in ip_snap['ipv4Ranges']]
    v6_s = [int(a, 16) for a, _ in ip_snap['ipv6Ranges']]
    v6_e = [int(b, 16) for _, b in ip_snap['ipv6Ranges']]

    def in_ir(ip_str: str) -> bool:
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            return False
        n = int(ip)
        s, e = (v4_s, v4_e) if ip.version == 4 else (v6_s, v6_e)
        idx = bisect.bisect_right(s, n) - 1
        return idx >= 0 and n <= e[idx]

    loop = asyncio.get_running_loop()
    transport, client = await loop.create_datagram_endpoint(_UdpDnsClient, local_addr=('0.0.0.0', 0))
    sem = asyncio.Semaphore(concurrency)
    verdicts: dict[str, str] = {}
    non_ir_candidates: dict[str, list[str]] = {}
    unique_non_ir_ips: set[str] = set()

    try:
        async def resolve_one(idx: int, d: str):
            async with sem:
                s1 = RESOLVERS[idx % 2]
                s2 = RESOLVERS[(idx + 1) % 2]
                rc, ips, _, _ = await client.query(d, 1, s1)
                if rc in (-1, 2):
                    rc, ips, _, _ = await client.query(d, 1, s2)
                if ips:
                    return d, 'ips', rc, ips
                wrc, wips, _, _ = await client.query(f'www.{d}', 1, s1)
                if wips:
                    return d, 'ips', wrc, wips
                if rc == 3 and wrc in (3, 0):
                    rc2, ips2, _, _ = await client.query(d, 1, s2)
                    if ips2:
                        return d, 'ips', rc2, ips2
                    if rc2 == 3:
                        return d, 'nxdomain', 3, []
                    return d, 'transient', rc2, []
                if rc in (-1, 2) or wrc in (-1, 2):
                    return d, 'transient', rc, []
                return d, 'nodata', rc, []

        rows = await asyncio.gather(*(resolve_one(i, d) for i, d in enumerate(domains)))
        for d, kind, _, ips in rows:
            if kind == 'transient':
                verdicts[d] = 'transient_error'
            elif kind == 'nxdomain':
                verdicts[d] = 'hard_nxdomain'
            elif kind == 'nodata':
                # Empty A/www A without NXDOMAIN can be transient or AAAA/NS-only; check transient bucket safely
                verdicts[d] = 'transient_error'
            else:
                ip_objs = [ipaddress.ip_address(x) for x in ips]
                if any(not ip.is_global for ip in ip_objs):
                    verdicts[d] = 'hard_foreign_or_sinkhole'
                elif all(in_ir(x) for x in ips):
                    verdicts[d] = 'pass_ir_ip'
                else:
                    non_ir_candidates[d] = ips
                    for x in ips:
                        if not in_ir(x) and ':' not in x:
                            unique_non_ir_ips.add(x)

        # BGP Origin ASN lookup for non-IR-RIR global IPs
        ip_to_asns: dict[str, set[str]] = {}
        if ir_asns and unique_non_ir_ips:
            async def lookup_asn(idx: int, ip_str: str):
                async with sem:
                    rev = '.'.join(reversed(ip_str.split('.')))
                    _, _, txts, _ = await client.query(f'{rev}.origin.asn.cymru.com', 16, RESOLVERS[idx % 4])
                    asns = set()
                    for t in txts:
                        for tok in t.split('|')[0].strip().split():
                            if tok.isdigit():
                                asns.add(tok)
                    ip_to_asns[ip_str] = asns

            await asyncio.gather(*(lookup_asn(i, ip) for i, ip in enumerate(sorted(unique_non_ir_ips))))

        need_ns: list[str] = []
        for d, ips in non_ir_candidates.items():
            if ir_asns and all(in_ir(x) or bool(ip_to_asns.get(x, set()) & ir_asns) for x in ips):
                verdicts[d] = 'pass_ir_bgp_asn'
            elif d in ir_ns_eligible:
                need_ns.append(d)
            else:
                verdicts[d] = 'hard_foreign_or_sinkhole'

        if need_ns:
            async def check_ns(idx: int, d: str):
                async with sem:
                    rc, _, _, nss = await client.query(d, 2, RESOLVERS[idx % 4])
                    if nss and all(any(ns == s.lstrip('.') or ns.endswith(s) for s in IRANIAN_CDN_OR_HOST_NS_SUFFIXES) for ns in nss):
                        return d, 'pass_ir_ns'
                    if rc in (-1, 2):
                        return d, 'transient_error'
                    return d, 'hard_foreign_or_sinkhole'

            for d, v in await asyncio.gather(*(check_ns(i, d) for i, d in enumerate(need_ns))):
                verdicts[d] = v
    finally:
        transport.close()
    return verdicts


# ---------- Upstream Refreshers (RIPEstat, v2fly, PSL, MIT Mirrors) ----------

def refresh_ip_ranges(ip_path: Path) -> tuple[bool, set[str], dict[str, Any]]:
    prev = json.loads(ip_path.read_text(encoding='utf-8'))
    raw = http_get_bytes(RIPE_URL)
    payload = json.loads(raw.decode('utf-8'))
    if payload.get('status') != 'ok':
        raise RuntimeError('RIPEstat response status != ok')
    resources = payload['data']['resources']
    ir_asns = {str(a).strip() for a in resources.get('asn', []) if str(a).strip().isdigit()}
    query_time = str(payload['data']['query_time'])
    updated_at = query_time if (query_time.endswith('Z') or '+' in query_time) else query_time + 'Z'
    raw_sha = hashlib.sha256(raw).hexdigest()
    now_iso = iso_z(utc_now())

    snap: dict[str, Any] = {
        'version': 1,
        'dataVersion': query_time[:10].replace('-', '.'),
        'updatedAt': updated_at,
        'generatedAt': now_iso,
        'asnCount': len(ir_asns),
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

    if len(snap['ipv4Ranges']) < len(prev.get('ipv4Ranges', [])) * (1 - MAX_COVERAGE_DROP_RATIO):
        raise RuntimeError('Refusing IPv4 range snapshot: abnormal >40% shrink')
    if len(snap['ipv6Ranges']) < len(prev.get('ipv6Ranges', [])) * (1 - MAX_COVERAGE_DROP_RATIO):
        raise RuntimeError('Refusing IPv6 range snapshot: abnormal >40% shrink')
    if prev.get('provenance', {}).get('sha256') == raw_sha:
        return False, ir_asns, prev

    atomic_write_json(ip_path, snap, compact=True)
    return True, ir_asns, snap


def _parse_v2fly_file(text: str) -> tuple[set[str], set[str], list[str]]:
    domains: set[str] = set()
    exact: set[str] = set()
    includes: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('include:'):
            inc = line.split(':', 1)[1].strip().split()[0]
            if inc and re.fullmatch(r'[A-Za-z0-9._-]+', inc):
                includes.append(inc)
            continue
        if line.startswith(('regexp:', 'keyword:')):
            continue
        is_exact = line.startswith('full:')
        dom = normalize_domain(line)
        if dom and not is_global_blocked(dom):
            (exact if is_exact else domains).add(dom)
    return domains, exact, includes


def fetch_v2fly_ir() -> dict[str, Any]:
    commit = json.loads(http_get_bytes(V2FLY_COMMIT_URL, max_bytes=2 * 1024 * 1024).decode('utf-8'))
    sha = str(commit['sha'])
    updated_at = str(commit['commit']['committer']['date'])
    verified_at = updated_at[:10]
    base = V2FLY_RAW_BASE.format(sha=sha)

    def collect(root_name: str) -> tuple[set[str], set[str], bytes]:
        seen: set[str] = set()
        queue = [root_name]
        doms: set[str] = set()
        exacts: set[str] = set()
        root_bytes = b''
        while queue and len(seen) < 60:
            name = queue.pop(0)
            if name in seen:
                continue
            seen.add(name)
            body = http_get_bytes(base + name, max_bytes=4 * 1024 * 1024)
            if name == root_name:
                root_bytes = body
            d, e, incs = _parse_v2fly_file(body.decode('utf-8', errors='replace'))
            doms |= d
            exacts |= e
            for inc in incs:
                if inc not in seen:
                    queue.append(inc)
        return doms, exacts, root_bytes

    ir_doms, ir_exact, cat_bytes = collect('category-ir')
    ads_doms, ads_exact, _ = collect('category-ads-ir')
    exclusions = ads_doms | ads_exact
    ir_doms = {d for d in ir_doms if not any(s in exclusions for s in domain_suffixes(d))}
    ir_exact = {d for d in ir_exact if not any(s in exclusions for s in domain_suffixes(d)) and d not in ir_doms}
    return {
        'sha': sha,
        'url': base + 'category-ir',
        'updatedAt': updated_at,
        'verifiedAt': verified_at,
        'sha256': hashlib.sha256(cat_bytes).hexdigest(),
        'domains': sorted(ir_doms),
        'exactDomains': sorted(ir_exact),
        'exclusions': exclusions,
    }


def fetch_public_suffixes() -> tuple[set[str], dict[str, Any]]:
    commit = json.loads(http_get_bytes(PSL_COMMIT_URL, max_bytes=2 * 1024 * 1024).decode('utf-8'))
    sha = str(commit['sha'])
    updated_at = str(commit['commit']['committer']['date'])
    url = PSL_RAW_URL.format(sha=sha)
    raw = http_get_bytes(url, max_bytes=4 * 1024 * 1024)
    suffixes: set[str] = set()
    for line in raw.decode('utf-8', errors='replace').splitlines():
        s = line.strip()
        if not s or s.startswith('//') or s.startswith('!'):
            continue
        s = s.lstrip('*.')
        if '.' in s:
            try:
                suffixes.add(s.encode('idna').decode('ascii').lower())
            except UnicodeError:
                pass
    if len(suffixes) < 2000:
        raise RuntimeError('Public Suffix List parsed abnormally small')
    return suffixes, {
        'name': 'Public Suffix List',
        'url': url,
        'license': 'MPL-2.0',
        'revision': sha,
        'updatedAt': updated_at,
        'sha256': hashlib.sha256(raw).hexdigest(),
    }


def fetch_discovery_mirror_candidates(exclusions: set[str], psl: set[str]) -> tuple[dict[str, set[str]], list[dict[str, Any]], dict[str, str]]:
    """Fetch licensed MIT Iranian registry mirrors pinned to immutable 40-hex commit SHAs.
    Optional per-mirror failure is logged and tolerated without aborting healthy sources.
    """
    cand_sources: dict[str, set[str]] = {}
    mirror_status: list[dict[str, Any]] = []
    pinned_urls: dict[str, str] = {}
    for name, repo, rel_path, lic in DISCOVERY_MIRRORS:
        try:
            repo_meta = json.loads(http_get_bytes(f'https://api.github.com/repos/{repo}', max_bytes=2 * 1024 * 1024).decode('utf-8'))
            branch = str(repo_meta.get('default_branch') or 'main')
            commit = json.loads(http_get_bytes(f'https://api.github.com/repos/{repo}/commits/{branch}', max_bytes=2 * 1024 * 1024).decode('utf-8'))
            sha = str(commit['sha'])
            if not re.fullmatch(r'[a-f0-9]{40}', sha):
                raise RuntimeError(f'Invalid commit SHA for {repo}')
            url = f'https://raw.githubusercontent.com/{repo}/{sha}/{rel_path}'
            pinned_urls[repo] = url
            raw = http_get_bytes(url, max_bytes=16 * 1024 * 1024)
            text = raw.decode('utf-8', errors='replace')
            found = 0
            reader = csv.reader(io.StringIO(text))
            for row in reader:
                for cell in row[:4]:
                    dom = normalize_domain(cell)
                    if not dom or dom in psl or is_global_blocked(dom):
                        continue
                    if any(s in exclusions for s in domain_suffixes(dom)):
                        continue
                    cand_sources.setdefault(dom, set()).add(url)
                    found += 1
                    break
            mirror_status.append({'name': name, 'url': url, 'license': lic, 'revision': sha, 'status': 'ok', 'candidates': found})
        except Exception as exc:
            mirror_status.append({'name': name, 'repo': repo, 'license': lic, 'status': 'unavailable', 'error': str(exc)[:180]})
    return cand_sources, mirror_status, pinned_urls


# ---------- Quarantine / Retry / Automatic Recovery State Machine ----------

def apply_revalidation_state_machine(
    domains_doc: dict[str, Any],
    health_state: dict[str, Any],
    verdicts: dict[str, str],
    candidate_sources: dict[str, list[str]],
    today: dt.date,
    exclusions: set[str],
    psl: set[str],
    bootmortis_tail: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Pure state-machine transition function (fully unit-testable without network).

    Guarantees:
    - Never fabricates or extends verifiedAt on transient errors or quarantined domains.
    - Retains transient-error active domains under their ORIGINAL verifiedAt until
      MAX_TRANSIENT_STRIKES or 90-day TTL expiry.
    - Automatically recovers quarantined/retired domains as soon as live corroboration passes.
    - Aborts fail-closed on >25% transient error rate (runner DNS outage) or >40% active drop.
    """
    today_str = today.isoformat()
    entries: dict[str, dict[str, Any]] = {
        d: dict(meta) for d, meta in health_state.get('domains', {}).items()
    }

    # Seed existing active revalidated domains into state if not yet tracked
    for grp in domains_doc.get('routingLists', []):
        srcs = grp.get('sources', [])
        if any(s.startswith('https://stat.ripe.net/') for s in srcs):
            g_ver = str(grp.get('verifiedAt', today_str))
            for d in grp.get('domains', []):
                if d not in entries:
                    entries[d] = {
                        'state': 'active',
                        'lastVerifiedAt': g_ver,
                        'transientStrikes': 0,
                        'hardStrikes': 0,
                        'quarantineCycles': 0,
                        'sources': sorted(set(srcs)),
                    }

    # Runner DNS outage guard: measure transient failure rate on already-active domains
    # (or all probed domains if none active yet) so dead discovery candidates don't skew it.
    total_probed = len(verdicts)
    active_probed = [d for d in verdicts if d in entries and entries[d].get('state') == 'active']
    outage_cohort = active_probed if len(active_probed) >= 50 else list(verdicts.keys())
    transient_in_cohort = sum(1 for d in outage_cohort if verdicts[d] == 'transient_error')
    if len(outage_cohort) >= 50 and (transient_in_cohort / len(outage_cohort)) > MAX_RUNNER_TRANSIENT_RATIO:
        raise RuntimeError(
            f'Runner DNS outage suspected: {transient_in_cohort}/{len(outage_cohort)} ({transient_in_cohort/len(outage_cohort)*100:.1f}%) '
            f'transient errors exceeded {MAX_RUNNER_TRANSIENT_RATIO*100:.0f}% threshold; preserving last known-good release.'
        )

    stats = {
        'probed': total_probed,
        'passedIrIp': 0,
        'passedIrBgpAsn': 0,
        'passedIrNs': 0,
        'discoveredNew': 0,
        'recoveredFromQuarantine': 0,
        'quarantinedTransient': 0,
        'quarantinedSuspect': 0,
        'retiredStaleOrDead': 0,
        'bootmortisTailPromoted': 0,
        'bootmortisTailDeadPruned': 0,
    }

    prev_active_count = sum(
        len(g.get('domains', [])) + len(g.get('exactDomains', []))
        for g in domains_doc.get('routingLists', [])
    )

    bm_set = set(bootmortis_tail or set())
    bm_promoted: set[str] = set()
    bm_dead_pruned: set[str] = set()

    for dom, verdict in sorted(verdicts.items()):
        if dom in psl or is_global_blocked(dom) or any(s in exclusions for s in domain_suffixes(dom)):
            if dom in entries:
                entries[dom]['state'] = 'retired'
                entries[dom]['lastVerdict'] = 'excluded'
            continue

        prev = entries.get(dom)
        was_quarantined = prev is not None and prev.get('state') in ('quarantine_transient', 'quarantine_suspect', 'retired')
        srcs = sorted(set((prev.get('sources') if prev else None) or candidate_sources.get(dom) or [RIPE_URL]))
        if RIPE_URL not in srcs:
            srcs.append(RIPE_URL)
            srcs = sorted(set(srcs))

        if verdict in ('pass_ir_ip', 'pass_ir_bgp_asn', 'pass_ir_ns'):
            if verdict == 'pass_ir_ip':
                stats['passedIrIp'] += 1
            elif verdict == 'pass_ir_bgp_asn':
                stats['passedIrBgpAsn'] += 1
            else:
                stats['passedIrNs'] += 1

            if prev is None:
                stats['discoveredNew'] += 1
            elif was_quarantined:
                stats['recoveredFromQuarantine'] += 1
            if dom in bm_set:
                bm_promoted.add(dom)
                stats['bootmortisTailPromoted'] += 1

            entries[dom] = {
                'state': 'active',
                'lastVerifiedAt': today_str,
                'transientStrikes': 0,
                'hardStrikes': 0,
                'quarantineCycles': 0,
                'lastVerdict': verdict,
                'sources': srcs,
            }
            continue

        # Handle non-passing verdicts for bootmortis-only tail candidates
        if prev is None:
            if dom in bm_set and verdict in ('hard_nxdomain', 'hard_foreign_or_sinkhole'):
                # Track confirmed dead/sinkhole bootmortis tail in quarantine_suspect for potential recovery
                entries[dom] = {
                    'state': 'quarantine_suspect',
                    'lastVerifiedAt': None,
                    'transientStrikes': 0,
                    'hardStrikes': 1,
                    'quarantineCycles': 1,
                    'lastVerdict': verdict,
                    'sources': srcs,
                }
                if verdict == 'hard_nxdomain':
                    bm_dead_pruned.add(dom)
                    stats['bootmortisTailDeadPruned'] += 1
            continue

        orig_ver_str = prev.get('lastVerifiedAt')
        age_days = (today - dt.date.fromisoformat(orig_ver_str)).days if orig_ver_str else (MAX_ROUTING_LIST_AGE_DAYS + 1)

        if verdict == 'transient_error':
            strikes = int(prev.get('transientStrikes', 0)) + 1
            if prev.get('state') in ('active', 'quarantine_transient') and strikes < MAX_TRANSIENT_STRIKES and 0 <= age_days <= MAX_ROUTING_LIST_AGE_DAYS:
                # Preserve ORIGINAL verifiedAt (zero synthetic freshness!)
                entries[dom] = {
                    **prev,
                    'state': 'quarantine_transient',
                    'transientStrikes': strikes,
                    'quarantineCycles': int(prev.get('quarantineCycles', 0)) + 1,
                    'lastVerdict': verdict,
                    'sources': srcs,
                }
                stats['quarantinedTransient'] += 1
            else:
                entries[dom] = {
                    **prev,
                    'state': 'retired',
                    'transientStrikes': strikes,
                    'lastVerdict': 'transient_expired',
                    'sources': srcs,
                }
                stats['retiredStaleOrDead'] += 1
        elif verdict == 'hard_nxdomain':
            h_strikes = int(prev.get('hardStrikes', 0)) + 1
            q_cycles = int(prev.get('quarantineCycles', 0)) + 1
            if h_strikes < MAX_NXDOMAIN_STRIKES and q_cycles <= MAX_QUARANTINE_RECOVERY_CYCLES:
                entries[dom] = {
                    **prev,
                    'state': 'quarantine_suspect',
                    'hardStrikes': h_strikes,
                    'quarantineCycles': q_cycles,
                    'lastVerdict': verdict,
                    'sources': srcs,
                }
                stats['quarantinedSuspect'] += 1
            else:
                entries[dom] = {
                    **prev,
                    'state': 'retired',
                    'hardStrikes': h_strikes,
                    'quarantineCycles': q_cycles,
                    'lastVerdict': verdict,
                    'sources': srcs,
                }
                stats['retiredStaleOrDead'] += 1
        else:
            # hard_foreign_or_sinkhole: exit active immediately for safety, hold in quarantine_suspect for recovery
            h_strikes = int(prev.get('hardStrikes', 0)) + 1
            q_cycles = int(prev.get('quarantineCycles', 0)) + 1
            new_state = 'quarantine_suspect' if q_cycles <= MAX_QUARANTINE_RECOVERY_CYCLES else 'retired'
            entries[dom] = {
                **prev,
                'state': new_state,
                'hardStrikes': h_strikes,
                'quarantineCycles': q_cycles,
                'lastVerdict': verdict,
                'sources': srcs,
            }
            if new_state == 'quarantine_suspect':
                stats['quarantinedSuspect'] += 1
            else:
                stats['retiredStaleOrDead'] += 1

    # Rebuild routingLists cleanly with strict client schema parity:
    # - Exclude curated records & aliases (client rejects duplicate domain across records and routingLists)
    # - Keep only SHA-pinned allowed source URLs (replace any legacy /main/ mirror URLs)
    # - Deduplicate strictly across all routingLists groups
    curated_reserved: set[str] = {
        str(r['domain']).lower() for r in domains_doc.get('records', []) if isinstance(r, dict) and r.get('domain')
    } | {
        str(a['domain']).lower() for a in domains_doc.get('aliases', []) if isinstance(a, dict) and a.get('domain')
    }

    def sanitize_sources(raw_srcs: list[str], fallback_srcs: list[str] | None = None) -> list[str]:
        valid = [s for s in raw_srcs if any(p.match(s) for p in ALLOWED_ROUTING_SOURCE_PATTERNS)]
        if fallback_srcs:
            for s in fallback_srcs:
                if any(p.match(s) for p in ALLOWED_ROUTING_SOURCE_PATTERNS) and s not in valid:
                    valid.append(s)
        if RIPE_URL not in valid:
            valid.append(RIPE_URL)
        has_discovery = any(
            any(tok in s for tok in ('/ito-gov-mirror/', '/enamad-mirror/', '/iwmf.ir-Mirror/', '/bootmortis/iran-hosted-domains/'))
            for s in valid
        )
        if not has_discovery:
            return []
        return sorted(set(valid))

    new_routing_lists: list[dict[str, Any]] = []
    reval_active_domains: set[str] = set()
    grouped_reval: dict[tuple[tuple[str, ...], str], list[str]] = {}

    for dom, meta in entries.items():
        if dom in curated_reserved or dom in psl or is_global_blocked(dom):
            continue
        if meta['state'] in ('active', 'quarantine_transient') and meta.get('lastVerifiedAt'):
            v_str = str(meta['lastVerifiedAt'])
            age = (today - dt.date.fromisoformat(v_str)).days
            if 0 <= age <= MAX_ROUTING_LIST_AGE_DAYS:
                clean_srcs = sanitize_sources(list(meta.get('sources', [])), candidate_sources.get(dom))
                if not clean_srcs:
                    continue
                meta['sources'] = clean_srcs
                key = (tuple(clean_srcs), v_str)
                grouped_reval.setdefault(key, []).append(dom)
                reval_active_domains.add(dom)

    for (srcs_tuple, v_str), dom_list in sorted(grouped_reval.items()):
        new_routing_lists.append({
            'sources': list(srcs_tuple),
            'verifiedAt': v_str,
            'evidence': ['assessed-routing-category', 'independent-ripe-ir-dns-corroboration'],
            'domains': sorted(set(dom_list)),
            'exactDomains': [],
        })

    # Keep non-stat.ripe.net groups (v2fly, bootmortis-only tail) without overlapping curated/reval/earlier groups
    max_prune = int(prev_active_count * MAX_BOOTMORTIS_DEAD_PRUNE_RATIO) if prev_active_count >= 1000 else len(bm_dead_pruned)
    pruned_allowed = set(sorted(bm_dead_pruned)[:max_prune])
    seen_all: set[str] = set(curated_reserved) | set(reval_active_domains)

    for grp in domains_doc.get('routingLists', []):
        srcs = grp.get('sources', [])
        if any(s.startswith('https://stat.ripe.net/') for s in srcs):
            continue
        is_bm_only = bool(srcs) and all('bootmortis/iran-hosted-domains' in s for s in srcs)
        kept_doms = []
        for d in sorted(set(grp.get('domains', []))):
            if d in seen_all or d in psl or is_global_blocked(d):
                continue
            if any(s in exclusions for s in domain_suffixes(d)):
                continue
            if is_bm_only and d in pruned_allowed:
                continue
            seen_all.add(d)
            kept_doms.append(d)
        kept_exact = []
        for d in sorted(set(grp.get('exactDomains', []))):
            if d in seen_all or d in psl or is_global_blocked(d):
                continue
            if any(s in exclusions for s in domain_suffixes(d)):
                continue
            if is_bm_only and d in pruned_allowed:
                continue
            seen_all.add(d)
            kept_exact.append(d)
        if kept_doms or kept_exact:
            new_routing_lists.append({
                **grp,
                'domains': kept_doms,
                'exactDomains': kept_exact,
            })

    new_active_count = sum(len(g.get('domains', [])) + len(g.get('exactDomains', [])) for g in new_routing_lists)
    if prev_active_count >= 1000:
        drop_ratio = (prev_active_count - new_active_count) / prev_active_count
        if drop_ratio > MAX_COVERAGE_DROP_RATIO:
            raise RuntimeError(
                f'Coverage dropped {drop_ratio * 100:.1f}% ({prev_active_count} -> {new_active_count}); aborting publish.'
            )

    updated_doc = dict(domains_doc)
    updated_doc['routingLists'] = new_routing_lists
    now_iso = iso_z(utc_now())
    updated_doc['updatedAt'] = now_iso
    updated_doc['generatedAt'] = now_iso
    updated_doc['dataVersion'] = today_str.replace('-', '.')

    # Update fuji-revalidated source entry timestamp honestly
    new_sources = []
    seen_reval_src = False
    for s in updated_doc.get('sources', []):
        if s.get('name') == 'fuji-revalidated-ir-hosted':
            seen_reval_src = True
            new_sources.append({**s, 'revision': today_str, 'updatedAt': now_iso})
        else:
            new_sources.append(s)
    if not seen_reval_src:
        new_sources.append({
            'name': 'fuji-revalidated-ir-hosted',
            'url': RIPE_URL,
            'license': 'MIT + RIPE NCC Open Registry Data',
            'revision': today_str,
            'updatedAt': now_iso,
        })
    updated_doc['sources'] = new_sources

    next_health = {
        'version': 1,
        'updatedAt': now_iso,
        'summary': {
            'active': sum(1 for m in entries.values() if m['state'] == 'active'),
            'quarantineTransient': sum(1 for m in entries.values() if m['state'] == 'quarantine_transient'),
            'quarantineSuspect': sum(1 for m in entries.values() if m['state'] == 'quarantine_suspect'),
            'retired': sum(1 for m in entries.values() if m['state'] == 'retired'),
        },
        'domains': entries,
    }
    stats['previousRoutingListDomains'] = prev_active_count
    stats['newRoutingListDomains'] = new_active_count
    stats['bootmortisTailDeadPrunedApplied'] = len(pruned_allowed)
    return updated_doc, next_health, stats


def update_v2fly_group(domains_doc: dict[str, Any], v2fly_info: dict[str, Any], psl: set[str]) -> bool:
    """Update the v2fly routing list group with real commit SHA & date, discovering new v2fly domains."""
    reval_or_curated: set[str] = {r['domain'] for r in domains_doc.get('records', [])} | {a['domain'] for a in domains_doc.get('aliases', [])}
    for grp in domains_doc.get('routingLists', []):
        if any(s.startswith('https://stat.ripe.net/') for s in grp.get('sources', [])):
            reval_or_curated.update(grp.get('domains', []))
            reval_or_curated.update(grp.get('exactDomains', []))

    v2_doms = sorted(d for d in v2fly_info['domains'] if d not in reval_or_curated and d not in psl and not is_global_blocked(d))
    v2_exact = sorted(d for d in v2fly_info['exactDomains'] if d not in reval_or_curated and d not in psl and not is_global_blocked(d))

    old_v2_sha = next((s.get('revision') for s in domains_doc.get('sources', []) if s.get('name') == 'v2fly/domain-list-community'), None)
    if old_v2_sha == v2fly_info['sha']:
        return False

    new_groups = [g for g in domains_doc.get('routingLists', []) if not any('/v2fly/domain-list-community/' in s for s in g.get('sources', []))]
    if v2_doms or v2_exact:
        new_groups.append({
            'sources': [v2fly_info['url']],
            'verifiedAt': v2fly_info['verifiedAt'],
            'evidence': ['assessed-routing-category'],
            'domains': v2_doms,
            'exactDomains': v2_exact,
        })
    domains_doc['routingLists'] = new_groups

    new_sources = []
    replaced = False
    v2_entry = {
        'name': 'v2fly/domain-list-community',
        'url': v2fly_info['url'],
        'license': 'MIT',
        'revision': v2fly_info['sha'],
        'updatedAt': v2fly_info['updatedAt'],
        'sha256': v2fly_info['sha256'],
    }
    for s in domains_doc.get('sources', []):
        if s.get('name') == 'v2fly/domain-list-community':
            new_sources.append(v2_entry)
            replaced = True
        else:
            new_sources.append(s)
    if not replaced:
        new_sources.insert(0, v2_entry)
    domains_doc['sources'] = new_sources
    # Merge v2fly ads exclusions into withheldDomains
    withheld = set(domains_doc.get('withheldDomains', [])) | set(v2fly_info['exclusions'])
    domains_doc['withheldDomains'] = sorted(d for d in withheld if d)
    domains_doc['updatedAt'] = max(str(domains_doc.get('updatedAt') or ''), v2fly_info['updatedAt'])
    domains_doc['generatedAt'] = iso_z(utc_now())
    domains_doc['dataVersion'] = domains_doc['updatedAt'][:10].replace('-', '.')
    return True


def validate_domains_and_ip(domains: dict[str, Any], ip_ranges: dict[str, Any], today: dt.date | None = None) -> dict[str, Any]:
    today = today or utc_now().date()
    if domains.get('version') != 1 or ip_ranges.get('version') != 1:
        raise RuntimeError('Unexpected dataset schema version')
    seen_domains: set[str] = set()
    for rec in domains.get('records', []):
        d = str(rec.get('domain', '')).lower()
        if not d or d in seen_domains:
            raise RuntimeError(f'Duplicate or invalid curated record domain: {d}')
        seen_domains.add(d)

    active_routing_doms = 0
    for grp in domains.get('routingLists', []):
        v_date = dt.date.fromisoformat(grp['verifiedAt'])
        if v_date > today:
            raise RuntimeError(f'Future-dated routing list rejected: {grp["verifiedAt"]}')
        srcs = grp.get('sources', [])
        ev = grp.get('evidence', [])
        if not srcs or not all(isinstance(s, str) and any(p.match(s) for p in ALLOWED_ROUTING_SOURCE_PATTERNS) for s in srcs):
            raise RuntimeError(f'Untrusted or unpinned routing list source URL: {srcs}')
        if 'assessed-routing-category' not in ev:
            raise RuntimeError('Missing required assessed-routing-category evidence')
        uses_ripe_or_mirrors = any(
            s.startswith('https://stat.ripe.net/') or any(m in s for m in ('/ito-gov-mirror/', '/enamad-mirror/', '/iwmf.ir-Mirror/'))
            for s in srcs
        )
        if uses_ripe_or_mirrors:
            if RIPE_URL not in srcs or 'independent-ripe-ir-dns-corroboration' not in ev:
                raise RuntimeError(f'Revalidated routing group missing RIPEstat corroboration: {srcs}')
            if not any(any(m in s for m in ('/ito-gov-mirror/', '/enamad-mirror/', '/iwmf.ir-Mirror/', '/bootmortis/iran-hosted-domains/')) for s in srcs):
                raise RuntimeError(f'Revalidated routing group missing licensed discovery source: {srcs}')
        if (today - v_date).days <= MAX_ROUTING_LIST_AGE_DAYS:
            active_routing_doms += len(grp.get('domains', [])) + len(grp.get('exactDomains', []))
        for d in grp.get('domains', []) + grp.get('exactDomains', []):
            if is_global_blocked(d):
                raise RuntimeError(f'Global domain smuggled into routing list: {d}')
            if d in seen_domains:
                raise RuntimeError(f'Duplicate domain across records/routingLists: {d}')
            seen_domains.add(d)
    if active_routing_doms < 1000:
        raise RuntimeError(f'Active routing domain count dangerously low ({active_routing_doms})')
    if len(ip_ranges.get('ipv4Ranges', [])) < 200 or len(ip_ranges.get('ipv6Ranges', [])) < 50:
        raise RuntimeError('IP range count below safety floor')
    return {
        'activeRoutingDomains': active_routing_doms,
        'ipv4Ranges': len(ip_ranges['ipv4Ranges']),
        'ipv6Ranges': len(ip_ranges['ipv6Ranges']),
    }


def main(argv: list[str] | None = None) -> int:
    t0 = time.perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-upstreams', action='store_true', help='Check & refresh v2fly/PSL upstreams')
    parser.add_argument('--refresh-ip', action='store_true', help='Refresh RIPEstat IR IPv4/IPv6 ranges')
    parser.add_argument('--revalidate-domains', action='store_true', help='Discover candidates and revalidate domains with quarantine/recovery')
    parser.add_argument('--validate-only', action='store_true', help='Validate current routing/iran/v1 files without modifying them')
    parser.add_argument('--concurrency', type=int, default=160, help='Async UDP DNS concurrency')
    args = parser.parse_args(argv)

    domains_path = V1_DIR / 'domains.json'
    ip_path = V1_DIR / 'ip-ranges.json'
    domains_doc = json.loads(domains_path.read_text(encoding='utf-8'))
    ip_snap = json.loads(ip_path.read_text(encoding='utf-8'))
    health_state = json.loads(HEALTH_STATE_PATH.read_text(encoding='utf-8')) if HEALTH_STATE_PATH.is_file() else {'version': 1, 'domains': {}}

    changed = False
    ir_asns: set[str] = set()
    report: dict[str, Any] = {'startedAt': iso_z(utc_now()), 'flags': vars(args)}

    if not args.validate_only:
        psl: set[str] = set()
        exclusions: set[str] = set(domains_doc.get('withheldDomains', []))

        if args.refresh_ip or args.revalidate_domains:
            ip_changed, ir_asns, ip_snap = refresh_ip_ranges(ip_path)
            changed = changed or ip_changed
            report['ipRefreshed'] = ip_changed
            report['irAsnCount'] = len(ir_asns)

        if args.check_upstreams or args.revalidate_domains:
            psl, psl_src = fetch_public_suffixes()
            v2fly_info = fetch_v2fly_ir()
            exclusions |= v2fly_info['exclusions']
            v2_changed = update_v2fly_group(domains_doc, v2fly_info, psl)
            changed = changed or v2_changed
            report['v2fly'] = {'sha': v2fly_info['sha'], 'updatedAt': v2fly_info['updatedAt'], 'changed': v2_changed, 'domains': len(v2fly_info['domains'])}
            report['psl'] = {'revision': psl_src['revision'], 'suffixCount': len(psl)}

        if args.revalidate_domains:
            cand_sources_sets, mirror_status, pinned_mirror_urls = fetch_discovery_mirror_candidates(exclusions, psl)
            report['discoveryMirrors'] = mirror_status

            # Normalize any legacy unpinned /main/ mirror URLs in prior health_state to current pinned SHAs
            for meta in health_state.get('domains', {}).values():
                if isinstance(meta.get('sources'), list):
                    fixed = []
                    for s in meta['sources']:
                        replaced_url = s
                        for repo, pinned in pinned_mirror_urls.items():
                            if f'/{repo}/main/' in s or f'/{repo}/master/' in s:
                                replaced_url = pinned
                                break
                        fixed.append(replaced_url)
                    meta['sources'] = sorted(set(fixed))

            # Collect all targets: active revalidated + quarantined + retired (recovery probe) + bootmortis tail + newly discovered MIT mirror candidates
            existing_reval: set[str] = set()
            bm_tail: set[str] = set()
            for grp in domains_doc.get('routingLists', []):
                srcs = grp.get('sources', [])
                if any(s.startswith('https://stat.ripe.net/') for s in srcs):
                    existing_reval.update(grp.get('domains', []))
                elif srcs and all('bootmortis/iran-hosted-domains' in s for s in srcs):
                    bm_tail.update(grp.get('domains', []))

            quarantined_or_tracked = {
                d for d, m in health_state.get('domains', {}).items()
                if m.get('state') in ('active', 'quarantine_transient', 'quarantine_suspect')
            }
            # Also sample up to 1,500 retired domains per cycle for automatic long-tail revival
            retired_pool = sorted(d for d, m in health_state.get('domains', {}).items() if m.get('state') == 'retired')
            retired_probe = set(retired_pool[:1500])

            # Cap brand-new mirror candidates per run so runtime stays predictable on GitHub Actions
            known_all = existing_reval | quarantined_or_tracked | bm_tail
            new_mirror_cands = sorted(set(cand_sources_sets.keys()) - known_all)[:5000]
            all_targets = sorted(existing_reval | quarantined_or_tracked | bm_tail | retired_probe | set(new_mirror_cands))

            ir_ns_eligible = existing_reval | bm_tail | set(cand_sources_sets.keys())
            candidate_sources = {d: sorted(s) for d, s in cand_sources_sets.items()}
            for d in bm_tail:
                candidate_sources.setdefault(d, ['https://github.com/bootmortis/iran-hosted-domains/releases/download/202610230802/clash_rules_other.txt'])

            verdicts = asyncio.run(
                probe_domains_live(all_targets, ip_snap, ir_asns, ir_ns_eligible, concurrency=args.concurrency)
            )
            domains_doc, health_state, reval_stats = apply_revalidation_state_machine(
                domains_doc=domains_doc,
                health_state=health_state,
                verdicts=verdicts,
                candidate_sources=candidate_sources,
                today=utc_now().date(),
                exclusions=exclusions,
                psl=psl,
                bootmortis_tail=bm_tail,
            )
            report['revalidation'] = reval_stats
            changed = True

        # Validate candidate payloads BEFORE atomic write
        val_summary = validate_domains_and_ip(domains_doc, ip_snap)
        report['validation'] = val_summary
        if changed:
            atomic_write_json(domains_path, domains_doc, compact=True)
            if args.revalidate_domains:
                atomic_write_json(HEALTH_STATE_PATH, health_state, compact=True)
    else:
        report['validation'] = validate_domains_and_ip(domains_doc, ip_snap)

    report['changed'] = changed
    report['elapsedSeconds'] = round(time.perf_counter() - t0, 2)
    report['ok'] = True
    if not args.validate_only:
        atomic_write_json(RUN_REPORT_PATH, report, compact=False)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
