#!/usr/bin/env python3
"""Sign and verify routing/iran/v1 releases using ECDSA-P256-SHA256 (IEEE P1363)."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import stat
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

DATASET_SUBPATH = Path('routing') / 'iran' / 'v1'
DEFAULT_REPO = 'mahdizocker/fuji-data'
DEFAULT_KEY_ID = 'fuji-data-prod-2026-v1'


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


def summarize_coverage(domains: dict[str, Any], ip_ranges: dict[str, Any]) -> dict[str, Any]:
    indep = v2fly = boot = 0
    for group in domains.get('routingLists', []):
        cnt = len(group.get('domains', [])) + len(group.get('exactDomains', []))
        srcs = group.get('sources', [])
        if any('/v2fly/domain-list-community/' in s for s in srcs):
            v2fly += cnt
        elif any(s.startswith('https://stat.ripe.net/') for s in srcs):
            indep += cnt
        else:
            boot += cnt
    return {
        'verifiedRecords': len(domains.get('records', [])),
        'aliases': len(domains.get('aliases', [])),
        'routingListDomains': indep + v2fly + boot,
        'independentRevalidatedDomains': indep,
        'v2flyDomains': v2fly,
        'bootmortisOnlyDomains': boot,
        'withheldDomains': len(domains.get('withheldDomains', [])),
        'ipv4Ranges': len(ip_ranges.get('ipv4Ranges', [])),
        'ipv6Ranges': len(ip_ranges.get('ipv6Ranges', [])),
    }


def cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, stat.S_IRWXU)
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_path = out_dir / f'{args.key_id}.private.pem'
    pub_pem_path = out_dir / f'{args.key_id}.public.pem'
    pub_spki_path = out_dir / f'{args.key_id}.public.spki.b64'
    priv_path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
    pub_pem_path.write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    spki_b64 = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode('ascii')
    pub_spki_path.write_text(spki_b64 + '\n', encoding='utf-8')
    print(json.dumps({'keyId': args.key_id, 'algorithm': 'ECDSA-P256-SHA256', 'publicSpkiBase64': spki_b64}, indent=2))
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    v1_dir = repo_dir / DATASET_SUBPATH
    domains_bytes = (v1_dir / 'domains.json').read_bytes()
    ip_bytes = (v1_dir / 'ip-ranges.json').read_bytes()
    domains = json.loads(domains_bytes.decode('utf-8'))
    ip_ranges = json.loads(ip_bytes.decode('utf-8'))

    prev_manifest_path = v1_dir / 'manifest.json'
    prev_seq = 0
    if prev_manifest_path.is_file():
        prev_manifest = json.loads(prev_manifest_path.read_text(encoding='utf-8'))
        prev_seq = int(prev_manifest.get('releaseSequence', 0))
        if (
            not args.force
            and prev_manifest.get('files', {}).get('domains', {}).get('sha256') == sha256_hex(domains_bytes)
            and prev_manifest.get('files', {}).get('ipRanges', {}).get('sha256') == sha256_hex(ip_bytes)
        ):
            print(json.dumps({'changed': False, 'releaseSequence': prev_seq}))
            return 0

    next_seq = args.sequence if args.sequence is not None else prev_seq + 1
    if next_seq <= prev_seq and not args.force:
        raise SystemExit(f'Refusing non-monotonic releaseSequence ({next_seq} <= {prev_seq}).')

    published_at = args.published_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    data_version = args.data_version or max(
        str(domains.get('dataVersion') or ''),
        str(ip_ranges.get('dataVersion') or ''),
    ) or published_at[:10].replace('-', '.')

    manifest = {
        'schemaVersion': 1,
        'dataset': 'routing/iran/v1',
        'channel': 'stable',
        'repository': DEFAULT_REPO,
        'releaseSequence': next_seq,
        'dataVersion': data_version,
        'publishedAt': published_at,
        'minExtensionVersion': 1,
        'minClients': {'fujiProxy': 1, 'fujiVpn': 1},
        'files': {
            'domains': {
                'path': 'routing/iran/v1/domains.json',
                'sha256': sha256_hex(domains_bytes),
                'bytes': len(domains_bytes),
                'dataVersion': domains.get('dataVersion'),
                'updatedAt': domains.get('updatedAt') or domains.get('generatedAt'),
            },
            'ipRanges': {
                'path': 'routing/iran/v1/ip-ranges.json',
                'sha256': sha256_hex(ip_bytes),
                'bytes': len(ip_bytes),
                'dataVersion': ip_ranges.get('dataVersion'),
                'updatedAt': ip_ranges.get('updatedAt') or ip_ranges.get('generatedAt'),
            },
        },
        'coverage': summarize_coverage(domains, ip_ranges),
        'sources': list(domains.get('sources', [])) + list(ip_ranges.get('sources', [])),
    }

    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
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

    atomic_write = lambda p, b: (p.with_suffix(p.suffix + '.tmp').write_bytes(b), os.replace(p.with_suffix(p.suffix + '.tmp'), p))
    atomic_write(v1_dir / 'manifest.json', manifest_bytes)
    atomic_write(v1_dir / 'manifest.sig', sig_bytes)
    checksums = '\n'.join([
        f"{sha256_hex(manifest_bytes)}  manifest.json",
        f"{sha256_hex(sig_bytes)}  manifest.sig",
        f"{sha256_hex(domains_bytes)}  domains.json",
        f"{sha256_hex(ip_bytes)}  ip-ranges.json",
    ]) + '\n'
    atomic_write(v1_dir / 'CHECKSUMS.sha256', checksums.encode('utf-8'))
    print(json.dumps({'changed': True, 'releaseSequence': next_seq, 'dataVersion': data_version, 'keyId': args.key_id}))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo_dir).resolve()
    v1_dir = repo_dir / DATASET_SUBPATH
    manifest_bytes = (v1_dir / 'manifest.json').read_bytes()
    sig_obj = json.loads((v1_dir / 'manifest.sig').read_text(encoding='utf-8'))
    if sig_obj.get('manifestSha256') != sha256_hex(manifest_bytes):
        print('FAIL: manifest.json sha256 mismatch', file=sys.stderr)
        return 1
    if not verify_p256_p1363(args.public_key_spki.strip(), sig_obj['signature'], manifest_bytes):
        print('FAIL: ECDSA-P256-SHA256 signature verification failed', file=sys.stderr)
        return 1
    manifest = json.loads(manifest_bytes.decode('utf-8'))
    for label, entry in manifest['files'].items():
        raw = (repo_dir / entry['path']).read_bytes()
        if len(raw) != entry['bytes'] or sha256_hex(raw) != entry['sha256']:
            print(f'FAIL: {label} hash or byte-length mismatch', file=sys.stderr)
            return 1
    if getattr(args, 'prev_manifest', None):
        prev_path = Path(args.prev_manifest)
        if prev_path.is_file():
            prev = json.loads(prev_path.read_text(encoding='utf-8'))
            prev_seq = int(prev.get('releaseSequence', 0))
            cur_seq = int(manifest.get('releaseSequence', 0))
            same_payload = (
                prev.get('files', {}).get('domains', {}).get('sha256') == manifest['files']['domains']['sha256']
                and prev.get('files', {}).get('ipRanges', {}).get('sha256') == manifest['files']['ipRanges']['sha256']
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
    print(json.dumps({'ok': True, 'releaseSequence': manifest['releaseSequence'], 'dataVersion': manifest['dataVersion'], 'keyId': sig_obj['keyId']}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_k = sub.add_parser('keygen')
    p_k.add_argument('--out-dir', required=True)
    p_k.add_argument('--key-id', default=DEFAULT_KEY_ID)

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
    p_v.add_argument('--prev-manifest', default=None, help='Optional prior manifest.json for anti-replay/downgrade verification')

    args = parser.parse_args()
    if args.cmd == 'keygen':
        return cmd_keygen(args)
    if args.cmd == 'sign':
        return cmd_sign(args)
    return cmd_verify(args)


if __name__ == '__main__':
    raise SystemExit(main())
