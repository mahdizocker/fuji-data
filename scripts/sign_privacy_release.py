#!/usr/bin/env python3
"""Sign and verify privacy/filters/v1/ releases using ECDSA-P256-SHA256 (IEEE P1363)."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

DATASET_ID = 'privacy/filters/v1'
DATASET_SUBPATH = Path('privacy') / 'filters' / 'v1'
DEFAULT_REPO = 'mahdizocker/fuji-data'
DEFAULT_KEY_ID = 'fuji-data-prod-2026-v1'
MAX_VALID_DAYS = 90
CATEGORY_IDS = ('ads', 'trackers', 'malware', 'social', 'cookie-banners', 'annoyances')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_p256_p1363(private_key: ec.EllipticCurvePrivateKey, payload: bytes) -> bytes:
    der_sig = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def verify_p256_p1363(spki_b64: str, signature_b64: str, payload: bytes) -> bool:
    try:
        spki_bytes = base64.b64decode(spki_b64, validate=True)
        raw_sig = base64.b64decode(signature_b64, validate=True)
        if len(raw_sig) != 64:
            return False
        pub = serialization.load_der_public_key(spki_bytes)
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False
        r = int.from_bytes(raw_sig[:32], 'big')
        s = int.from_bytes(raw_sig[32:], 'big')
        pub.verify(encode_dss_signature(r, s), payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def load_private_key(path: str | None) -> ec.EllipticCurvePrivateKey:
    pem_bytes: bytes | None = None
    if path:
        pem_bytes = Path(path).read_bytes()
    elif os.environ.get('FUJI_DATA_SIGNING_PRIVATE_KEY'):
        pem_bytes = os.environ['FUJI_DATA_SIGNING_PRIVATE_KEY'].encode('utf-8')
    if not pem_bytes:
        raise SystemExit('Private key not provided via --private-key or FUJI_DATA_SIGNING_PRIVATE_KEY.')
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise SystemExit('Signing key must be an ECDSA P-256 private key.')
    return key


def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_bytes(data)
    os.replace(tmp, path)


def build_manifest_payload(
    repo_dir: Path,
    *,
    release_sequence: int,
    data_version: str,
    published_at: str,
    valid_days: int = MAX_VALID_DAYS,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    v1_dir = repo_dir / DATASET_SUBPATH
    pub_dt = dt.datetime.fromisoformat(published_at.replace('Z', '+00:00'))
    expires_dt = pub_dt + dt.timedelta(days=min(valid_days, MAX_VALID_DAYS))
    expires_at = expires_dt.replace(microsecond=0).isoformat().replace('+00:00', 'Z')

    files_meta: dict[str, Any] = {}
    raw_files: dict[str, bytes] = {}
    coverage: dict[str, int] = {}
    total_domains = 0
    total_bytes = 0

    for cat_id in CATEGORY_IDS:
        fname = f'{cat_id}.json'
        raw = (v1_dir / fname).read_bytes()
        parsed = json.loads(raw.decode('utf-8'))
        dom_count = len(parsed.get('domains', []))
        path_count = len(parsed.get('pathPatterns', []))
        files_meta[cat_id] = {
            'path': f'{DATASET_ID}/{fname}',
            'sha256': sha256_hex(raw),
            'bytes': len(raw),
            'domainCount': dom_count,
            'pathPatternCount': path_count,
            'updatedAt': parsed.get('updatedAt') or published_at,
        }
        raw_files[fname] = raw
        coverage[cat_id] = dom_count
        total_domains += dom_count
        total_bytes += len(raw)

    sg_raw = (v1_dir / 'safeguards.json').read_bytes()
    raw_files['safeguards.json'] = sg_raw
    sg_parsed = json.loads(sg_raw.decode('utf-8'))

    report_path = repo_dir / 'state' / 'privacy-filters-report.json'
    sources: list[dict[str, Any]] = []
    if report_path.is_file():
        sources = list(json.loads(report_path.read_text(encoding='utf-8')).get('sources', []))

    manifest: dict[str, Any] = {
        'schemaVersion': 1,
        'dataset': DATASET_ID,
        'channel': 'stable',
        'repository': DEFAULT_REPO,
        'releaseSequence': release_sequence,
        'dataVersion': data_version,
        'publishedAt': published_at,
        'expiresAt': expires_at,
        'maxValidDays': MAX_VALID_DAYS,
        'minExtensionVersion': 1,
        'minClients': {'fujiProxy': 1, 'fujiVpn': 1},
        'files': files_meta,
        'safeguards': {
            'path': f'{DATASET_ID}/safeguards.json',
            'sha256': sha256_hex(sg_raw),
            'bytes': len(sg_raw),
            'protectedCount': len(sg_parsed.get('protectedRequestDomains', [])) + len(sg_parsed.get('protectedRootDomains', [])),
        },
        'coverage': {
            **coverage,
            'totalDomains': total_domains,
            'totalBytes': total_bytes,
        },
        'sources': sources,
    }
    return manifest, raw_files


def cmd_sign(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    v1_dir = repo_dir / DATASET_SUBPATH
    prev_manifest_path = v1_dir / 'manifest.json'
    prev_sig_path = v1_dir / 'manifest.sig'
    prev_seq = 0
    prev_manifest: dict[str, Any] | None = None

    if prev_manifest_path.is_file() and prev_sig_path.is_file():
        prev_manifest = json.loads(prev_manifest_path.read_text(encoding='utf-8'))
        prev_seq = int(prev_manifest.get('releaseSequence', 0))

    published_at = args.published_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    data_version = args.data_version or published_at[:10].replace('-', '.')
    candidate_seq = args.sequence if args.sequence is not None else prev_seq + 1

    manifest, raw_files = build_manifest_payload(
        repo_dir,
        release_sequence=candidate_seq,
        data_version=data_version,
        published_at=published_at,
    )

    if prev_manifest is not None and not args.force:
        same_payload = all(
            prev_manifest.get('files', {}).get(cat_id, {}).get('sha256') == manifest['files'][cat_id]['sha256']
            for cat_id in CATEGORY_IDS
        ) and prev_manifest.get('safeguards', {}).get('sha256') == manifest['safeguards']['sha256']
        # Also refresh before expiry (within 14 days of expiry) so releases never go stale.
        prev_exp_str = str(prev_manifest.get('expiresAt') or '')
        expiring_soon = False
        if prev_exp_str:
            try:
                prev_exp = dt.datetime.fromisoformat(prev_exp_str.replace('Z', '+00:00'))
                now_dt = dt.datetime.fromisoformat(published_at.replace('Z', '+00:00'))
                expiring_soon = (prev_exp - now_dt).total_seconds() <= 14 * 24 * 60 * 60
            except ValueError:
                expiring_soon = True
        if same_payload and not expiring_soon:
            print(json.dumps({'changed': False, 'releaseSequence': prev_seq}))
            return 0

    if candidate_seq <= prev_seq and not args.force:
        raise SystemExit(f'Refusing non-monotonic releaseSequence ({candidate_seq} <= {prev_seq}).')

    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + '\n').encode('utf-8')
    priv_key = load_private_key(args.private_key)
    raw_sig = sign_p256_p1363(priv_key, manifest_bytes)
    sig_obj = {
        'version': 1,
        'algorithm': 'ECDSA-P256-SHA256',
        'keyId': args.key_id,
        'manifestSha256': sha256_hex(manifest_bytes),
        'signature': base64.b64encode(raw_sig).decode('ascii'),
    }
    sig_bytes = (json.dumps(sig_obj, indent=2) + '\n').encode('utf-8')

    atomic_write(v1_dir / 'manifest.json', manifest_bytes)
    atomic_write(v1_dir / 'manifest.sig', sig_bytes)
    checksum_lines = [
        f'{sha256_hex(manifest_bytes)}  manifest.json',
        f'{sha256_hex(sig_bytes)}  manifest.sig',
    ]
    for fname in [*[f'{c}.json' for c in CATEGORY_IDS], 'safeguards.json']:
        checksum_lines.append(f'{sha256_hex(raw_files[fname])}  {fname}')
    atomic_write(v1_dir / 'CHECKSUMS.sha256', ('\n'.join(checksum_lines) + '\n').encode('utf-8'))

    print(json.dumps({
        'changed': True,
        'dataset': DATASET_ID,
        'releaseSequence': candidate_seq,
        'dataVersion': data_version,
        'expiresAt': manifest['expiresAt'],
        'keyId': args.key_id,
    }))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    v1_dir = repo_dir / DATASET_SUBPATH
    manifest_bytes = (v1_dir / 'manifest.json').read_bytes()
    sig_obj = json.loads((v1_dir / 'manifest.sig').read_text(encoding='utf-8'))

    if sig_obj.get('version') != 1 or sig_obj.get('algorithm') != 'ECDSA-P256-SHA256':
        print('FAIL: unsupported signature version/algorithm', file=sys.stderr)
        return 1
    if sig_obj.get('manifestSha256') != sha256_hex(manifest_bytes):
        print('FAIL: manifest.json sha256 mismatch', file=sys.stderr)
        return 1
    if not verify_p256_p1363(args.public_key_spki.strip(), sig_obj['signature'], manifest_bytes):
        print('FAIL: ECDSA-P256-SHA256 signature verification failed', file=sys.stderr)
        return 1

    manifest = json.loads(manifest_bytes.decode('utf-8'))
    if manifest.get('schemaVersion') != 1 or manifest.get('dataset') != DATASET_ID:
        print('FAIL: invalid schemaVersion or dataset binding', file=sys.stderr)
        return 1

    pub_dt = dt.datetime.fromisoformat(str(manifest['publishedAt']).replace('Z', '+00:00'))
    exp_dt = dt.datetime.fromisoformat(str(manifest['expiresAt']).replace('Z', '+00:00'))
    now_dt = dt.datetime.fromisoformat(args.now.replace('Z', '+00:00')) if args.now else dt.datetime.now(dt.timezone.utc)
    if exp_dt <= pub_dt or (exp_dt - pub_dt).total_seconds() > (MAX_VALID_DAYS + 1) * 24 * 60 * 60:
        print('FAIL: invalid manifest validity window (>90 days)', file=sys.stderr)
        return 1
    if exp_dt <= now_dt:
        print('FAIL: manifest is expired', file=sys.stderr)
        return 1

    for cat_id in CATEGORY_IDS:
        entry = manifest.get('files', {}).get(cat_id)
        if not isinstance(entry, dict) or entry.get('path') != f'{DATASET_ID}/{cat_id}.json':
            print(f'FAIL: missing or invalid file entry for {cat_id}', file=sys.stderr)
            return 1
        raw = (repo_dir / entry['path']).read_bytes()
        if len(raw) != entry['bytes'] or sha256_hex(raw) != entry['sha256']:
            print(f'FAIL: {cat_id} hash or byte-length mismatch', file=sys.stderr)
            return 1

    sg = manifest.get('safeguards')
    if isinstance(sg, dict) and sg.get('path'):
        sg_raw = (repo_dir / sg['path']).read_bytes()
        if len(sg_raw) != sg['bytes'] or sha256_hex(sg_raw) != sg['sha256']:
            print('FAIL: safeguards.json hash or byte-length mismatch', file=sys.stderr)
            return 1

    if getattr(args, 'prev_manifest', None):
        prev_path = Path(args.prev_manifest)
        if prev_path.is_file():
            prev = json.loads(prev_path.read_text(encoding='utf-8'))
            prev_seq = int(prev.get('releaseSequence', 0))
            cur_seq = int(manifest.get('releaseSequence', 0))
            same_payload = all(
                prev.get('files', {}).get(c, {}).get('sha256') == manifest['files'][c]['sha256']
                for c in CATEGORY_IDS
            )
            if cur_seq < prev_seq:
                print(f'FAIL: releaseSequence downgrade ({cur_seq} < {prev_seq})', file=sys.stderr)
                return 1
            if not same_payload and cur_seq <= prev_seq:
                print(f'FAIL: payload changed without incrementing releaseSequence ({cur_seq} <= {prev_seq})', file=sys.stderr)
                return 1
            if str(manifest.get('publishedAt', '')) < str(prev.get('publishedAt', '')):
                print('FAIL: publishedAt timestamp moved backwards', file=sys.stderr)
                return 1

    print(json.dumps({
        'ok': True,
        'dataset': DATASET_ID,
        'releaseSequence': manifest['releaseSequence'],
        'dataVersion': manifest['dataVersion'],
        'expiresAt': manifest['expiresAt'],
        'keyId': sig_obj['keyId'],
    }))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_s = sub.add_parser('sign')
    p_s.add_argument('--repo-dir', default='.')
    p_s.add_argument('--private-key', default=None)
    p_s.add_argument('--key-id', default=os.environ.get('SIGNING_KEY_ID', DEFAULT_KEY_ID))
    p_s.add_argument('--sequence', type=int, default=None)
    p_s.add_argument('--data-version', default=None)
    p_s.add_argument('--published-at', default=None)
    p_s.add_argument('--force', action='store_true')

    p_v = sub.add_parser('verify')
    p_v.add_argument('--repo-dir', default='.')
    p_v.add_argument('--public-key-spki', required=True)
    p_v.add_argument('--prev-manifest', default=None)
    p_v.add_argument('--now', default=None)

    args = parser.parse_args(argv)
    if args.cmd == 'sign':
        return cmd_sign(args)
    return cmd_verify(args)


if __name__ == '__main__':
    raise SystemExit(main())
