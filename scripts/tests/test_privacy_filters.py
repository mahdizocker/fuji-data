import base64
import copy
import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sign_privacy_release as signer  # noqa: E402
import update_privacy_filters as updater  # noqa: E402


def make_test_keypair(tmp: Path) -> tuple[Path, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_path = tmp / 'test-privacy.private.pem'
    priv_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    spki_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode('ascii')
    return priv_path, spki_b64


def make_minimal_seed() -> dict:
    return {
        'schemaVersion': 1,
        'version': '2026.12.27',
        'updatedAt': '2026-12-27T04:00:00Z',
        'releaseSequence': 1,
        'safeguardProtectedRequestDomains': [
            'shaparak.ir', 'zarinpal.com', 'stripe.com', 'paypal.com',
            'recaptcha.net', 'hcaptcha.com', 'accounts.google.com', 'arvanvod.ir',
        ],
        'safeguardProtectedRootDomains': ['google.com', 'facebook.com', 'branch.io'],
        'safeguardExcludedInitiators': ['shaparak.ir', 'zarinpal.com', 'checkout.stripe.com'],
        'categories': {
            'ads': {'domains': ['doubleclick.net', 'yektanet.com', 'adservice.google.com'], 'pathPatterns': []},
            'trackers': {'domains': ['google-analytics.com', 'api.branch.io', 'metrix.ir'], 'pathPatterns': []},
            'malware': {'domains': ['coinhive.com', 'webminepool.com'], 'pathPatterns': []},
            'social': {'domains': ['connect.facebook.net'], 'pathPatterns': ['facebook.com/tr/']},
            'cookie-banners': {'domains': ['cdn.cookielaw.org'], 'pathPatterns': []},
            'annoyances': {'domains': ['onesignal.com', 'najva.com'], 'pathPatterns': ['sendpulse.com/push']},
        },
    }


class PrivacyFiltersPipelineTests(unittest.TestCase):
    def test_safeguards_psl_and_multitenant_exclusions_prevent_false_positives(self):
        seed = make_minimal_seed()
        icann_psl, private_psl = updater.parse_psl(
            '// ===BEGIN ICANN DOMAINS===\ncom\nir\ncom.ir\n'
            '// ===BEGIN PRIVATE DOMAINS===\n000webhostapp.com\nduckdns.org\npages.dev\n'
        )
        upstreams = {
            'icann_psl': icann_psl,
            'private_psl': private_psl,
            'v2_ads_all': ['new-ad.example', 'shaparak.ir', 'pay.stripe.com', 'branch.io', 'com.ir'],
            'v2_ads_ir': ['mediaad.org'],
            'v2_telemetry': ['telemetry-new.example', 'accounts.google.com', 'google.com'],
            'sb_own': ['ad-banner.example', 'metrics-sb.example', 'hcaptcha.com'],
            'sb_risk': ['evil-risk.example', 'zarinpal.com'],
            'sb_2o7': ['smetrics.shop.example', 'sub.2o7.net'],
            'anu_ads': ['rootad.example', 'deep.sub.ad.example'],
            'anu_miners': ['newminer.example'],
            'phish_active': [
                'dedicated-phish.example',
                'scam.000webhostapp.com',
                'bad.duckdns.org',
                'evil.pages.dev',
                'phish.blogspot.com',
            ],
            'sources': [{'name': 'test-mit', 'license': 'MIT', 'revision': 'a' * 40}],
        }

        payloads, safeguards, sources = updater.merge_and_cap_categories(seed, upstreams, '2026-12-27T04:00:00Z')
        self.assertTrue(all(s['license'] in ('MIT', 'MPL-2.0') for s in sources))

        # Curated explicit subdomains preserved
        self.assertIn('adservice.google.com', payloads['ads']['domains'])
        self.assertIn('api.branch.io', payloads['trackers']['domains'])
        # Valid upstream domains included
        self.assertIn('mediaad.org', payloads['ads']['domains'])
        self.assertIn('new-ad.example', payloads['ads']['domains'])
        self.assertIn('telemetry-new.example', payloads['trackers']['domains'])
        self.assertIn('dedicated-phish.example', payloads['malware']['domains'])
        self.assertIn('newminer.example', payloads['malware']['domains'])

        # Protected safeguards, public suffixes, and multi-tenant platforms MUST be excluded
        all_blocked = {d for p in payloads.values() for d in p['domains']}
        for forbidden in (
            'shaparak.ir', 'zarinpal.com', 'pay.stripe.com', 'hcaptcha.com',
            'accounts.google.com', 'google.com', 'branch.io', 'com.ir',
            'scam.000webhostapp.com', 'bad.duckdns.org', 'evil.pages.dev', 'phish.blogspot.com',
        ):
            self.assertNotIn(forbidden, all_blocked)
        self.assertIn('shaparak.ir', safeguards['protectedRequestDomains'])

    def test_anomaly_drop_and_spike_guards_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            v1_dir = Path(tmp)
            # Previous release had 100 domains in ads
            prev_ads = {'schemaVersion': 1, 'category': 'ads', 'domains': [f'ad{i}.example' for i in range(100)]}
            (v1_dir / 'ads.json').write_text(json.dumps(prev_ads), encoding='utf-8')
            base_payloads = {
                cat_id: {'domains': [f'{cat_id}{i}.example' for i in range(100)]}
                for cat_id, _, _ in updater.CATEGORIES
            }
            # >35% drop must fail closed
            dropped = copy.deepcopy(base_payloads)
            dropped['ads']['domains'] = [f'ad{i}.example' for i in range(50)]
            with self.assertRaisesRegex(RuntimeError, 'dropped >35%'):
                updater.validate_against_previous(v1_dir, dropped)

            # >250% spike must fail closed
            spiked = copy.deepcopy(base_payloads)
            spiked['ads']['domains'] = [f'ad{i}.example' for i in range(300)]
            with self.assertRaisesRegex(RuntimeError, 'spiked >250%'):
                updater.validate_against_previous(v1_dir, spiked)

            # Within bounds passes
            healthy = copy.deepcopy(base_payloads)
            healthy['ads']['domains'] = [f'ad{i}.example' for i in range(120)]
            deltas = updater.validate_against_previous(v1_dir, healthy)
            self.assertEqual(deltas['ads'], {'previous': 100, 'current': 120})

    def test_sign_verify_tamper_expiry_and_anti_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            v1_dir = repo / 'privacy' / 'filters' / 'v1'
            v1_dir.mkdir(parents=True)
            (v1_dir / 'curated-seed.json').write_text(json.dumps(make_minimal_seed()), encoding='utf-8')
            updater.run_update(repo, check_upstreams=False, now_iso='2026-12-27T04:00:00Z')

            priv_path, spki_b64 = make_test_keypair(repo)

            # Sign sequence 1
            rc = signer.main([
                'sign', '--repo-dir', str(repo), '--private-key', str(priv_path),
                '--key-id', 'test-v1', '--published-at', '2026-12-27T04:00:00Z',
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((v1_dir / 'manifest.json').is_file())
            self.assertTrue((v1_dir / 'manifest.sig').is_file())
            self.assertTrue((v1_dir / 'CHECKSUMS.sha256').is_file())

            # Verify valid sequence 1
            self.assertEqual(
                signer.main([
                    'verify', '--repo-dir', str(repo), '--public-key-spki', spki_b64,
                    '--now', '2026-12-27T05:00:00Z',
                ]),
                0,
            )

            # Verify CHECKSUMS.sha256 matches exact file bytes
            for line in (v1_dir / 'CHECKSUMS.sha256').read_text(encoding='utf-8').splitlines():
                expected_sha, fname = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((v1_dir / fname).read_bytes()).hexdigest(), expected_sha)

            # Reject expired manifest (>90 days later)
            self.assertEqual(
                signer.main([
                    'verify', '--repo-dir', str(repo), '--public-key-spki', spki_b64,
                    '--now', '2027-04-01T00:00:00Z',
                ]),
                1,
            )

            # Save seq 1 as prev-manifest, mutate payload, and verify replay on seq 1 is rejected
            prev_mf = repo / 'prev-manifest.json'
            prev_mf.write_bytes((v1_dir / 'manifest.json').read_bytes())

            ads_data = json.loads((v1_dir / 'ads.json').read_text(encoding='utf-8'))
            ads_data['domains'].append('extra-ad.example')
            (v1_dir / 'ads.json').write_text(json.dumps(ads_data) + '\n', encoding='utf-8')

            # Tampered ads.json fails verification against signed seq 1 manifest
            self.assertEqual(
                signer.main([
                    'verify', '--repo-dir', str(repo), '--public-key-spki', spki_b64,
                    '--now', '2026-12-27T05:00:00Z',
                ]),
                1,
            )

            # Re-signing without incrementing sequence (--force --sequence 1) MUST fail --prev-manifest check
            self.assertEqual(
                signer.main([
                    'sign', '--repo-dir', str(repo), '--private-key', str(priv_path),
                    '--key-id', 'test-v1', '--sequence', '1', '--force',
                    '--published-at', '2026-12-28T04:00:00Z',
                ]),
                0,
            )
            self.assertEqual(
                signer.main([
                    'verify', '--repo-dir', str(repo), '--public-key-spki', spki_b64,
                    '--prev-manifest', str(prev_mf), '--now', '2026-12-28T05:00:00Z',
                ]),
                1,
            )

            # Signing monotonic sequence 2 passes --prev-manifest verification
            self.assertEqual(
                signer.main([
                    'sign', '--repo-dir', str(repo), '--private-key', str(priv_path),
                    '--key-id', 'test-v1', '--sequence', '2', '--force',
                    '--published-at', '2026-12-28T04:00:00Z',
                ]),
                0,
            )
            self.assertEqual(
                signer.main([
                    'verify', '--repo-dir', str(repo), '--public-key-spki', spki_b64,
                    '--prev-manifest', str(prev_mf), '--now', '2026-12-28T05:00:00Z',
                ]),
                0,
            )

    def test_repo_privacy_v1_payloads_pass_validation_if_present(self):
        v1_dir = updater.V1_DIR
        if (v1_dir / 'ads.json').is_file():
            res = updater.run_update(updater.REPO_ROOT, validate_only=True)
            self.assertTrue(res['ok'])
            self.assertLessEqual(res['totalBytes'], updater.MAX_TOTAL_BYTES)
            self.assertLessEqual(res['totalDomains'], updater.MAX_TOTAL_DOMAINS)


if __name__ == '__main__':
    unittest.main()
