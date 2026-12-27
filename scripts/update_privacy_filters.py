#!/usr/bin/env python3
"""Autonomous public updater & validator for privacy/filters/v1/ in mahdizocker/fuji-data.

Zero proprietary code, zero third-party network dependencies (Python stdlib only).
License policy:
  - ONLY formal redistribution-compatible open sources:
    * Fuji Proxy curated baseline (MIT)
    * v2fly/domain-list-community (MIT)
    * StevenBlack/hosts own MIT sub-files ONLY: data/{StevenBlack,add.Risk,add.2o7Net}/hosts (MIT)
    * anudeepND/blacklist adservers.txt & CoinMiner.txt (MIT)
    * mitchellkrogza/Phishing.Database active phishing domains (MIT)
    * Public Suffix List (MPL-2.0, anti-FP exclusion filter only)
  - Strictly excludes GPL, AGPL, CC-BY-NC-SA, and unlicensed feeds.

Safety invariants (fail-closed):
  - Rejects any domain colliding with safeguards.json (payment gateways, CAPTCHAs, OAuth/SSO,
    video CDNs, core platforms), ICANN/Private Public Suffixes, or multi-tenant hosting platforms.
  - Enforces strict per-category and total size/domain budgets (< 0.50 MB total, <= 14,000 domains)
    so Chrome MV3 (30k dynamic) and Firefox MV3 (5k dynamic) + storage.local remain tiny.
  - Enforces >35% drop / >250% spike anomaly guards against the prior published release.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
V1_DIR = REPO_ROOT / 'privacy' / 'filters' / 'v1'
CURATED_SEED_PATH = V1_DIR / 'curated-seed.json'
STATE_DIR = REPO_ROOT / 'state'
REPORT_PATH = STATE_DIR / 'privacy-filters-report.json'

CATEGORIES: list[tuple[str, bool, int]] = [
    # (category_id, block_main_frame, max_domains)
    ('ads', False, 5500),
    ('trackers', False, 3000),
    ('malware', True, 2500),
    ('social', False, 500),
    ('cookie-banners', False, 500),
    ('annoyances', False, 500),
]

MAX_TOTAL_DOMAINS = 14_000
MAX_TOTAL_BYTES = 500_000  # 0.50 MB decimal hard cap
MAX_DROP_RATIO = 0.35
MAX_SPIKE_RATIO = 2.50

HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')

# Always-excluded shared multi-tenant hosting / dynamic DNS / free-blog suffixes
# (in addition to the live Public Suffix List ICANN + PRIVATE sections).
MULTI_TENANT_PLATFORM_SUFFIXES = {
    '000webhostapp.com', 'appspot.com', 'azurewebsites.net', 'blogspot.com',
    'blogspot.co.uk', 'blogspot.de', 'blogspot.fr', 'blogspot.hr', 'blogspot.md',
    'blogspot.sn', 'cloudfront.net', 'ddns.net', 'duckdns.org', 'firebaseapp.com',
    'fly.dev', 'github.io', 'gitlab.io', 'glitch.me', 'godaddysites.com',
    'herokuapp.com', 'myshopify.com', 'neocities.org', 'netlify.app', 'ngrok.io',
    'no-ip.org', 'onrender.com', 'pages.dev', 'railway.app', 'repl.co',
    's3.amazonaws.com', 'serveo.net', 'surge.sh', 'trycloudflare.com',
    'tumblr.com', 'vercel.app', 'w3spaces.com', 'web.app', 'weeblysite.com',
    'wix.com', 'wixsite.com', 'wordpress.com', 'workers.dev',
}

CORE_PUBLIC_SUFFIXES = {
    'com', 'net', 'org', 'io', 'co', 'ir', 'uk', 'de', 'fr', 'ru', 'cn', 'jp',
    'info', 'biz', 'xyz', 'me', 'tv', 'cc', 'app', 'dev', 'ai', 'gg', 'pro',
    'co.uk', 'org.uk', 'co.ir', 'com.ir', 'ac.ir', 'gov.ir', 'org.ir', 'net.ir',
    'sch.ir', 'id.ir', 'com.au', 'com.br', 'com.cn', 'com.tr', 'co.jp', 'co.kr',
    'co.nz', 'co.in', 'com.mx', 'com.sg', 'com.hk', 'com.tw',
}

TRACKER_KEYWORDS = (
    'track', 'metric', 'analytic', 'telemetry', 'stat', 'pixel', 'beacon',
    'log.', 'logs.', 'collect', 'event', 'report', 'monitor', 'sentry',
    '2o7', 'omtrdc', 'demdex', 'scorecard', 'quant', 'chartbeat', 'mixpanel',
    'segment', 'amplitude', 'hotjar', 'clarity', 'fingerprint', 'fpjs', 'trace',
    'insight', 'measure', 'tag.', 'tags.', 'dtm.', 'utm', 'counter',
)

AD_KEYWORDS = (
    'ad', 'banner', 'pop', 'click', 'bid', 'promo', 'sponsor', 'affil',
    'rev', 'offer', 'serve', 'pub', 'rtb', 'dsp', 'ssp', 'monetiz', 'yield',
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_bytes(data)
    os.replace(tmp, path)


def fetch_bytes(url: str, timeout: int = 25) -> bytes:
    headers = {'User-Agent': 'fuji-data-privacy-updater/1.0'}
    token = os.environ.get('GITHUB_TOKEN')
    if token and url.startswith('https://api.github.com/'):
        headers['Authorization'] = f'Bearer {token}'
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_text(url: str, timeout: int = 25) -> str:
    return fetch_bytes(url, timeout=timeout).decode('utf-8', errors='replace')


def resolve_github_commit(repo: str, branch: str = 'master') -> tuple[str, str]:
    meta = json.loads(fetch_text(f'https://api.github.com/repos/{repo}/commits/{branch}'))
    sha = str(meta['sha'])
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise RuntimeError(f'Unexpected commit SHA from {repo}: {sha!r}')
    date = str(meta.get('commit', {}).get('committer', {}).get('date') or '')
    return sha, date


def covers(parent: str, child: str) -> bool:
    return parent == child or child.endswith('.' + parent)


def normalize_host(raw: str) -> str | None:
    host = raw.strip().lower().rstrip('.')
    if not host or len(host) > 120 or not HOST_RE.fullmatch(host):
        return None
    if host.startswith('xn--') or re.search(r'(?:^|\.)\d+$', host):
        return None
    return host


def parse_psl(psl_text: str) -> tuple[set[str], set[str]]:
    """Parse Public Suffix List into (icann_suffixes, private_suffixes)."""
    icann: set[str] = set(CORE_PUBLIC_SUFFIXES)
    private: set[str] = set(MULTI_TENANT_PLATFORM_SUFFIXES)
    in_private = False
    for raw in psl_text.splitlines():
        line = raw.strip()
        if '===BEGIN PRIVATE DOMAINS===' in line:
            in_private = True
            continue
        if '===END PRIVATE DOMAINS===' in line:
            in_private = False
            continue
        if not line or line.startswith('//') or line.startswith('!'):
            continue
        rule = line.lstrip('*.').lower().rstrip('.')
        if not rule or not re.fullmatch(r'[a-z0-9.-]+', rule):
            continue
        if in_private:
            private.add(rule)
        else:
            icann.add(rule)
    return icann, private


def has_suffix_match(host: str, suffixes: set[str]) -> bool:
    if host in suffixes:
        return True
    parts = host.split('.')
    for i in range(1, len(parts)):
        if '.'.join(parts[i:]) in suffixes:
            return True
    return False


def is_public_suffix_only(host: str, icann: set[str]) -> bool:
    return host in icann or host in CORE_PUBLIC_SUFFIXES


def is_safe_domain(
    host: str,
    protected_full: set[str],
    protected_roots: set[str],
    icann_psl: set[str],
    private_psl: set[str],
    *,
    allow_curated_root_subdomain: bool = False,
) -> bool:
    if is_public_suffix_only(host, icann_psl):
        return False
    for safe in protected_full:
        if covers(host, safe) or covers(safe, host):
            return False
    for root in protected_roots:
        if covers(host, root):
            return False
        if not allow_curated_root_subdomain and covers(root, host):
            return False
    if not allow_curated_root_subdomain and has_suffix_match(host, private_psl):
        return False
    return True


def collapse_subdomains(domains: list[str]) -> list[str]:
    unique = sorted(set(domains), key=lambda h: (h.count('.'), h))
    kept: list[str] = []
    kept_set: set[str] = set()
    for host in unique:
        labels = host.split('.')
        if not any('.'.join(labels[i:]) in kept_set for i in range(1, len(labels) - 1)):
            kept.append(host)
            kept_set.add(host)
    return sorted(kept)


def parse_hosts_file(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1'):
            tok = parts[1].strip().lower().rstrip('.')
            if tok.startswith('www.'):
                tok = tok[4:]
            host = normalize_host(tok)
            if host and host not in ('localhost', 'localhost.localdomain', 'broadcasthost'):
                out.append(host)
    return out


def parse_plain_domain_list(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        tok = line.split()[0].lower().rstrip('.')
        if tok.startswith('www.'):
            tok = tok[4:]
        host = normalize_host(tok)
        if host:
            out.append(host)
    return out


def parse_v2fly_tarball(tar_bytes: bytes) -> tuple[list[str], list[str], list[str]]:
    tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode='r:gz')
    files: dict[str, str] = {}
    for member in tf.getmembers():
        if '/data/' in member.name and member.isfile():
            extracted = tf.extractfile(member)
            if extracted is not None:
                files[member.name.split('/data/', 1)[1]] = extracted.read().decode('utf-8', errors='replace')

    cache: dict[tuple[str, str | None], list[str]] = {}

    def walk(name: str, attr: str | None = None) -> list[str]:
        key = (name, attr)
        if key in cache:
            return cache[key]
        cache[key] = []
        result: list[str] = []
        for raw in files.get(name, '').splitlines():
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            head, attrs = parts[0], set(parts[1:])
            if head.startswith('include:'):
                inc_attr = next((a for a in attrs if a.startswith('@')), attr)
                result.extend(walk(head.split(':', 1)[1], inc_attr))
                continue
            if attr and attr not in attrs:
                continue
            if head.startswith(('regexp:', 'keyword:')):
                continue
            if head.startswith('full:'):
                head = head[5:]
            host = normalize_host(head)
            if host:
                result.append(host)
        cache[key] = result
        return result

    return walk('category-ads-all'), walk('category-ads-ir'), walk('category-telemetry')


def fetch_mit_upstreams() -> dict[str, Any]:
    """Fetch pinned-at-runtime MIT + MPL-2.0 upstream feeds and record full provenance."""
    sources: list[dict[str, Any]] = []

    # 1. Public Suffix List (MPL-2.0 — anti-FP & multi-tenant exclusion filter only)
    psl_sha, psl_date = resolve_github_commit('publicsuffix/list', 'main')
    psl_url = f'https://raw.githubusercontent.com/publicsuffix/list/{psl_sha}/public_suffix_list.dat'
    psl_bytes = fetch_bytes(psl_url)
    icann_psl, private_psl = parse_psl(psl_bytes.decode('utf-8', errors='replace'))
    sources.append({
        'name': 'Public Suffix List',
        'url': psl_url,
        'license': 'MPL-2.0',
        'role': 'anti-fp-filter',
        'revision': psl_sha,
        'updatedAt': psl_date,
        'sha256': sha256_hex(psl_bytes),
    })

    # 2. v2fly/domain-list-community (MIT)
    v2_sha, v2_date = resolve_github_commit('v2fly/domain-list-community', 'master')
    v2_url = f'https://codeload.github.com/v2fly/domain-list-community/tar.gz/{v2_sha}'
    v2_bytes = fetch_bytes(v2_url, timeout=35)
    v2_ads_all, v2_ads_ir, v2_telemetry = parse_v2fly_tarball(v2_bytes)
    sources.append({
        'name': 'v2fly/domain-list-community',
        'url': f'https://github.com/v2fly/domain-list-community/tree/{v2_sha}',
        'license': 'MIT',
        'role': 'ads-and-telemetry',
        'revision': v2_sha,
        'updatedAt': v2_date,
        'sha256': sha256_hex(v2_bytes),
    })

    # 3. StevenBlack/hosts own MIT sub-files ONLY (never mixes third-party CC-BY-SA sub-lists!)
    sb_sha, sb_date = resolve_github_commit('StevenBlack/hosts', 'master')
    sb_lists: dict[str, list[str]] = {}
    for sub in ('StevenBlack', 'add.Risk', 'add.2o7Net'):
        url = f'https://raw.githubusercontent.com/StevenBlack/hosts/{sb_sha}/data/{sub}/hosts'
        raw = fetch_bytes(url)
        sb_lists[sub] = parse_hosts_file(raw.decode('utf-8', errors='replace'))
        sources.append({
            'name': f'StevenBlack/hosts (data/{sub})',
            'url': url,
            'license': 'MIT',
            'role': 'malware' if sub == 'add.Risk' else ('trackers' if sub == 'add.2o7Net' else 'ads-and-trackers'),
            'revision': sb_sha,
            'updatedAt': sb_date,
            'sha256': sha256_hex(raw),
        })

    # 4. anudeepND/blacklist (MIT)
    anu_sha, anu_date = resolve_github_commit('anudeepND/blacklist', 'master')
    anu_lists: dict[str, list[str]] = {}
    for fname in ('adservers.txt', 'CoinMiner.txt'):
        url = f'https://raw.githubusercontent.com/anudeepND/blacklist/{anu_sha}/{fname}'
        raw = fetch_bytes(url)
        anu_lists[fname] = parse_hosts_file(raw.decode('utf-8', errors='replace'))
        sources.append({
            'name': f'anudeepND/blacklist ({fname})',
            'url': url,
            'license': 'MIT',
            'role': 'malware' if fname == 'CoinMiner.txt' else 'ads',
            'revision': anu_sha,
            'updatedAt': anu_date,
            'sha256': sha256_hex(raw),
        })

    # 5. mitchellkrogza/Phishing.Database (MIT) — active phishing domains (sharded)
    phish_sha, phish_date = resolve_github_commit('mitchellkrogza/Phishing.Database', 'master')
    phish_domains: list[str] = []
    for rel in (
        'phishing-domains-ACTIVE/phishing-domains-ACTIVE2.txt',
        'phishing-domains-NEW-today/phishing-domains-NEW-today1.txt',
    ):
        url = f'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/{phish_sha}/{rel}'
        try:
            raw = fetch_bytes(url, timeout=30)
            phish_domains.extend(parse_plain_domain_list(raw.decode('utf-8', errors='replace')))
            sources.append({
                'name': f'mitchellkrogza/Phishing.Database ({rel.split("/")[-1]})',
                'url': url,
                'license': 'MIT',
                'role': 'malware',
                'revision': phish_sha,
                'updatedAt': phish_date,
                'sha256': sha256_hex(raw),
            })
        except urllib.error.HTTPError:
            continue

    return {
        'icann_psl': icann_psl,
        'private_psl': private_psl,
        'v2_ads_all': v2_ads_all,
        'v2_ads_ir': v2_ads_ir,
        'v2_telemetry': v2_telemetry,
        'sb_own': sb_lists['StevenBlack'],
        'sb_risk': sb_lists['add.Risk'],
        'sb_2o7': sb_lists['add.2o7Net'],
        'anu_ads': anu_lists['adservers.txt'],
        'anu_miners': anu_lists['CoinMiner.txt'],
        'phish_active': phish_domains,
        'sources': sources,
    }


def merge_and_cap_categories(
    seed: dict[str, Any],
    upstreams: dict[str, Any] | None,
    now_iso: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    protected_full = {h for h in (normalize_host(d) for d in seed.get('safeguardProtectedRequestDomains', [])) if h}
    protected_roots = {h for h in (normalize_host(d) for d in seed.get('safeguardProtectedRootDomains', [])) if h}
    excluded_initiators = sorted({h for h in (normalize_host(d) for d in seed.get('safeguardExcludedInitiators', [])) if h})

    icann_psl = upstreams['icann_psl'] if upstreams else set(CORE_PUBLIC_SUFFIXES)
    private_psl = upstreams['private_psl'] if upstreams else set(MULTI_TENANT_PLATFORM_SUFFIXES)

    # Start with Fuji Proxy curated baseline (preserving explicit curated subdomains like adservice.google.com)
    seed_cats = seed.get('categories', {})
    cat_domains: dict[str, list[str]] = {}
    cat_paths: dict[str, list[str]] = {}
    curated_floors: dict[str, int] = {}

    for cat_id, _block_main, _cap in CATEGORIES:
        raw_doms = seed_cats.get(cat_id, {}).get('domains', [])
        clean = [
            h for h in (normalize_host(d) for d in raw_doms)
            if h and is_safe_domain(h, protected_full, protected_roots, icann_psl, private_psl, allow_curated_root_subdomain=True)
        ]
        cat_domains[cat_id] = collapse_subdomains(clean)
        curated_floors[cat_id] = len(cat_domains[cat_id])
        cat_paths[cat_id] = sorted(set(seed_cats.get(cat_id, {}).get('pathPatterns', [])))

    already_placed: set[str] = {d for doms in cat_domains.values() for d in doms}
    sources: list[dict[str, Any]] = [{
        'name': 'Fuji Proxy Curated Privacy Lists (Global + Iran)',
        'license': 'MIT',
        'role': 'curated-baseline',
        'revision': str(seed.get('version') or now_iso[:10].replace('-', '.')),
        'updatedAt': str(seed.get('updatedAt') or now_iso),
    }]

    if upstreams:
        sources.extend(upstreams['sources'])

        def add_candidates(target: str, candidates: list[str], limit: int, *, root_only: bool = False) -> None:
            pool = list(cat_domains[target])
            added = 0
            for raw in sorted(set(candidates)):
                if len(pool) >= limit:
                    break
                if raw in already_placed:
                    continue
                if root_only and raw.count('.') > 2:
                    continue
                if not is_safe_domain(raw, protected_full, protected_roots, icann_psl, private_psl):
                    continue
                pool.append(raw)
                already_placed.add(raw)
                added += 1
            cat_domains[target] = collapse_subdomains(pool)

        # Priority 1: v2fly Iranian + global ads & telemetry (MIT)
        add_candidates('ads', upstreams['v2_ads_ir'], 5500)
        add_candidates('trackers', upstreams['v2_telemetry'], 3000)
        v2_ads_only = [d for d in upstreams['v2_ads_all'] if not any(k in d for k in TRACKER_KEYWORDS)]
        v2_tr_only = [d for d in upstreams['v2_ads_all'] if any(k in d for k in TRACKER_KEYWORDS)]
        add_candidates('ads', v2_ads_only, 5500)
        add_candidates('trackers', v2_tr_only, 3000)

        # Priority 2: StevenBlack own MIT sections (StevenBlack, add.2o7Net, add.Risk)
        sb_tr = [d for d in upstreams['sb_own'] if any(k in d for k in TRACKER_KEYWORDS)]
        sb_ads = [d for d in upstreams['sb_own'] if any(k in d for k in AD_KEYWORDS) and d not in sb_tr]
        sb_2o7_clean = [
            d for d in upstreams['sb_2o7']
            if not d.endswith(('.2o7.net', '.omtrdc.net'))
            and d.startswith(('smetrics.', 'metrics.', 'om.', 'omniture.', 'stats.', 'analytics.'))
        ]
        add_candidates('trackers', sb_tr + sb_2o7_clean, 3000)
        add_candidates('ads', sb_ads, 5500)
        add_candidates('malware', upstreams['sb_risk'], 2500, root_only=True)

        # Priority 3: anudeepND/blacklist MIT (CoinMiner + high-signal root adservers)
        add_candidates('malware', upstreams['anu_miners'], 1800, root_only=True)
        anu_root_ads = [d for d in upstreams['anu_ads'] if d.count('.') == 1]
        add_candidates('ads', anu_root_ads, 5500, root_only=True)

        # Priority 4: mitchellkrogza/Phishing.Database MIT (dedicated 2-label root domains only, PSL/multi-tenant filtered)
        phish_dedicated = [d for d in upstreams['phish_active'] if d.count('.') == 1]
        add_candidates('malware', phish_dedicated, 2500, root_only=True)

    # Final hard validation & payload assembly
    payloads: dict[str, dict[str, Any]] = {}
    total_domains = 0
    for cat_id, block_main_frame, cap in CATEGORIES:
        doms = cat_domains[cat_id][:cap]
        if len(doms) < curated_floors[cat_id]:
            raise RuntimeError(f'Category {cat_id} fell below curated baseline floor ({len(doms)} < {curated_floors[cat_id]}).')
        # Re-verify zero safeguard / public-suffix collisions before publishing
        for d in doms:
            if not is_safe_domain(d, protected_full, protected_roots, icann_psl, private_psl, allow_curated_root_subdomain=True):
                raise RuntimeError(f'Safeguard invariant violation in {cat_id}: {d}')
        total_domains += len(doms)
        payloads[cat_id] = {
            'schemaVersion': 1,
            'category': cat_id,
            'domainType': 'all' if block_main_frame else 'thirdParty',
            'blockMainFrame': block_main_frame,
            'updatedAt': now_iso,
            'domains': doms,
            'pathPatterns': cat_paths[cat_id],
        }

    if total_domains > MAX_TOTAL_DOMAINS:
        raise RuntimeError(f'Total domains exceed cap ({total_domains} > {MAX_TOTAL_DOMAINS}).')

    safeguards_payload = {
        'schemaVersion': 1,
        'updatedAt': now_iso,
        'protectedRequestDomains': sorted(protected_full),
        'protectedRootDomains': sorted(protected_roots),
        'excludedInitiators': excluded_initiators,
    }
    return payloads, safeguards_payload, sources


def validate_against_previous(
    v1_dir: Path,
    new_payloads: dict[str, dict[str, Any]],
    *,
    allow_anomaly: bool = False,
) -> dict[str, dict[str, int]]:
    deltas: dict[str, dict[str, int]] = {}
    for cat_id, _block_main, _cap in CATEGORIES:
        prev_path = v1_dir / f'{cat_id}.json'
        new_count = len(new_payloads[cat_id]['domains'])
        prev_count = 0
        if prev_path.is_file():
            prev = json.loads(prev_path.read_text(encoding='utf-8'))
            prev_count = len(prev.get('domains', []))
            if not allow_anomaly and prev_count >= 50:
                if new_count < prev_count * (1.0 - MAX_DROP_RATIO):
                    raise RuntimeError(
                        f'Fail-closed anomaly guard: {cat_id} dropped >35% ({prev_count} -> {new_count}).'
                    )
                if new_count > prev_count * MAX_SPIKE_RATIO:
                    raise RuntimeError(
                        f'Fail-closed anomaly guard: {cat_id} spiked >250% ({prev_count} -> {new_count}).'
                    )
        deltas[cat_id] = {'previous': prev_count, 'current': new_count}
    return deltas


def validate_existing_v1(v1_dir: Path, seed: dict[str, Any]) -> dict[str, Any]:
    protected_full = {h for h in (normalize_host(d) for d in seed.get('safeguardProtectedRequestDomains', [])) if h}
    protected_roots = {h for h in (normalize_host(d) for d in seed.get('safeguardProtectedRootDomains', [])) if h}
    total_bytes = 0
    total_domains = 0
    summary: dict[str, Any] = {}
    for cat_id, block_main_frame, cap in CATEGORIES:
        p = v1_dir / f'{cat_id}.json'
        if not p.is_file():
            raise RuntimeError(f'Missing privacy filter payload: {p}')
        raw = p.read_bytes()
        total_bytes += len(raw)
        data = json.loads(raw.decode('utf-8'))
        if data.get('schemaVersion') != 1 or data.get('category') != cat_id:
            raise RuntimeError(f'Invalid schema/category in {p}')
        if bool(data.get('blockMainFrame')) != block_main_frame:
            raise RuntimeError(f'blockMainFrame mismatch in {p}')
        doms = data.get('domains')
        if not isinstance(doms, list) or not doms or len(doms) > cap:
            raise RuntimeError(f'Invalid domain list or cap exceeded in {p}')
        for d in doms:
            h = normalize_host(str(d))
            if not h or not is_safe_domain(
                h, protected_full, protected_roots, CORE_PUBLIC_SUFFIXES, MULTI_TENANT_PLATFORM_SUFFIXES,
                allow_curated_root_subdomain=True,
            ):
                raise RuntimeError(f'Invalid or safeguard-colliding domain {d!r} in {p}')
        total_domains += len(doms)
        summary[cat_id] = {'domains': len(doms), 'bytes': len(raw), 'sha256': sha256_hex(raw)}

    if total_bytes > MAX_TOTAL_BYTES:
        raise RuntimeError(f'Total category payload size exceeds 0.50 MB budget ({total_bytes} bytes).')
    if total_domains > MAX_TOTAL_DOMAINS:
        raise RuntimeError(f'Total domains exceed cap ({total_domains} > {MAX_TOTAL_DOMAINS}).')
    return {'totalDomains': total_domains, 'totalBytes': total_bytes, 'categories': summary}


def run_update(
    repo_dir: Path = REPO_ROOT,
    *,
    check_upstreams: bool = False,
    validate_only: bool = False,
    allow_anomaly: bool = False,
    now_iso: str | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    v1_dir = repo_dir / 'privacy' / 'filters' / 'v1'
    seed_path = v1_dir / 'curated-seed.json'
    report_path = repo_dir / 'state' / 'privacy-filters-report.json'
    seed = json.loads(seed_path.read_text(encoding='utf-8'))

    if validate_only:
        res = validate_existing_v1(v1_dir, seed)
        return {'mode': 'validate-only', 'ok': True, **res}

    ts = now_iso or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    upstreams = fetch_mit_upstreams() if check_upstreams else None
    payloads, safeguards_payload, sources = merge_and_cap_categories(seed, upstreams, ts)

    # Check total serialized byte budget BEFORE touching any file on disk (fail-closed)
    serialized: dict[str, bytes] = {}
    total_bytes = 0
    for cat_id, _block_main, _cap in CATEGORIES:
        raw = (json.dumps(payloads[cat_id], separators=(',', ':'), ensure_ascii=True) + '\n').encode('utf-8')
        serialized[f'{cat_id}.json'] = raw
        total_bytes += len(raw)
    if total_bytes > MAX_TOTAL_BYTES:
        raise RuntimeError(f'Total compiled privacy filter bytes exceed 0.50 MB cap ({total_bytes} > {MAX_TOTAL_BYTES}).')

    safeguards_raw = (json.dumps(safeguards_payload, indent=2, ensure_ascii=True) + '\n').encode('utf-8')
    deltas = validate_against_previous(v1_dir, payloads, allow_anomaly=allow_anomaly)

    changed = False
    for fname, raw in serialized.items():
        target = v1_dir / fname
        if not target.is_file() or target.read_bytes() != raw:
            atomic_write_bytes(target, raw)
            changed = True
    sg_target = v1_dir / 'safeguards.json'
    if not sg_target.is_file() or sg_target.read_bytes() != safeguards_raw:
        atomic_write_bytes(sg_target, safeguards_raw)
        changed = True

    report = {
        'schemaVersion': 1,
        'dataset': 'privacy/filters/v1',
        'runAt': ts,
        'elapsedSeconds': round(time.monotonic() - started, 2),
        'checkedUpstreams': check_upstreams,
        'changed': changed,
        'totalDomains': sum(len(p['domains']) for p in payloads.values()),
        'totalPathPatterns': sum(len(p['pathPatterns']) for p in payloads.values()),
        'totalBytes': total_bytes,
        'totalMegabytesDecimal': round(total_bytes / 1_000_000, 4),
        'deltas': deltas,
        'sources': sources,
    }
    atomic_write_bytes(report_path, (json.dumps(report, indent=2, ensure_ascii=True) + '\n').encode('utf-8'))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo-dir', default=str(REPO_ROOT))
    parser.add_argument('--check-upstreams', action='store_true', help='Fetch live pinned MIT/MPL-2.0 upstream filter feeds')
    parser.add_argument('--validate-only', action='store_true', help='Validate existing privacy/filters/v1 payloads without mutating files')
    parser.add_argument('--allow-anomaly', action='store_true', help='Bypass >35% drop / >250% spike guard (manual bootstrap only)')
    args = parser.parse_args(argv)
    report = run_update(
        Path(args.repo_dir).resolve(),
        check_upstreams=args.check_upstreams,
        validate_only=args.validate_only,
        allow_anomaly=args.allow_anomaly,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
