#!/usr/bin/env python3
"""Behavior-level unit tests for autonomous fuji-data quarantine, recovery, discovery & signing."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_DIR))

import sign_release  # noqa: E402
import update_iran_routing as updater  # noqa: E402


PINNED_ITO_URL = 'https://raw.githubusercontent.com/bootmortis/ito-gov-mirror/' + 'a' * 40 + '/out/domains.csv'


def make_base_domains(initial_domains: list[str], verified_at: str = '2026-12-01') -> dict:
    return {
        'version': 1,
        'dataVersion': verified_at.replace('-', '.'),
        'updatedAt': f'{verified_at}T00:00:00Z',
        'generatedAt': f'{verified_at}T00:00:00Z',
        'sources': [],
        'records': [{'domain': 'digikala.com', 'level': 'verified-iranian-service', 'verifiedAt': verified_at}],
        'aliases': [],
        'routingLists': [{
            'sources': [PINNED_ITO_URL, updater.RIPE_URL],
            'verifiedAt': verified_at,
            'evidence': ['assessed-routing-category', 'independent-ripe-ir-dns-corroboration'],
            'domains': sorted(initial_domains),
            'exactDomains': [],
        }],
        'withheldDomains': ['ads.example.com'],
    }


class AutonomousQuarantineAndRecoveryTests(unittest.TestCase):
    def test_transient_dns_quarantines_preserves_original_date_and_recovers(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-12-01')
        health = {'version': 1, 'domains': {}}
        verdicts = {f'site{i}.ir-test.com': 'pass_ir_ip' for i in range(60)}
        verdicts['site0.ir-test.com'] = 'transient_error'

        # Cycle 1: transient DNS error -> quarantine_transient, ORIGINAL verifiedAt 2026-12-01 preserved (no fake freshness!)
        doc1, health1, stats1 = updater.apply_revalidation_state_machine(
            base, health, verdicts, {}, dt.date(2026, 12, 15), set(), set()
        )
        self.assertEqual(health1['domains']['site0.ir-test.com']['state'], 'quarantine_transient')
        self.assertEqual(health1['domains']['site0.ir-test.com']['lastVerifiedAt'], '2026-12-01')
        self.assertEqual(stats1['quarantinedTransient'], 1)

        # site0 stays in routingLists ONLY under its original 2026-12-01 date, while healthy sites move to 2026-12-15
        by_date = {g['verifiedAt']: set(g['domains']) for g in doc1['routingLists']}
        self.assertIn('site0.ir-test.com', by_date['2026-12-01'])
        self.assertNotIn('site0.ir-test.com', by_date['2026-12-15'])

        # Cycle 2: DNS heals -> automatic recovery to active with fresh verifiedAt 2026-12-29
        verdicts['site0.ir-test.com'] = 'pass_ir_ip'
        doc2, health2, stats2 = updater.apply_revalidation_state_machine(
            doc1, health1, verdicts, {}, dt.date(2026, 12, 29), set(), set()
        )
        self.assertEqual(health2['domains']['site0.ir-test.com']['state'], 'active')
        self.assertEqual(health2['domains']['site0.ir-test.com']['lastVerifiedAt'], '2026-12-29')
        self.assertEqual(stats2['recoveredFromQuarantine'], 1)
        all_doms2 = {d for g in doc2['routingLists'] for d in g['domains']}
        self.assertIn('site0.ir-test.com', all_doms2)

    def test_persistent_transient_expires_fail_safe_after_90_days(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-10-01')
        health = {'version': 1, 'domains': {}}
        verdicts = {f'site{i}.ir-test.com': 'pass_ir_ip' for i in range(60)}
        verdicts['site0.ir-test.com'] = 'transient_error'

        # 95 days later (> 90-day hard TTL): transient domain MUST expire fail-safe, never extend freshness
        doc, health1, stats = updater.apply_revalidation_state_machine(
            base, health, verdicts, {}, dt.date(2027, 1, 5), set(), set()
        )
        self.assertEqual(health1['domains']['site0.ir-test.com']['state'], 'retired')
        self.assertEqual(stats['retiredStaleOrDead'], 1)
        all_doms = {d for g in doc['routingLists'] for d in g['domains']}
        self.assertNotIn('site0.ir-test.com', all_doms)

    def test_nxdomain_requires_two_strikes_and_foreign_exits_active_immediately(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-12-01')
        health = {'version': 1, 'domains': {}}
        verdicts = {f'site{i}.ir-test.com': 'pass_ir_ip' for i in range(60)}
        verdicts['site1.ir-test.com'] = 'hard_nxdomain'
        verdicts['site2.ir-test.com'] = 'hard_foreign_or_sinkhole'

        doc1, health1, _ = updater.apply_revalidation_state_machine(
            base, health, verdicts, {}, dt.date(2026, 12, 15), set(), set()
        )
        self.assertEqual(health1['domains']['site1.ir-test.com']['state'], 'quarantine_suspect')
        self.assertEqual(health1['domains']['site2.ir-test.com']['state'], 'quarantine_suspect')
        active1 = {d for g in doc1['routingLists'] for d in g['domains']}
        self.assertNotIn('site2.ir-test.com', active1)

        # Cycle 2: site1 gets 2nd NXDOMAIN strike -> retired; site2 returns to Iran -> recovers automatically!
        verdicts['site2.ir-test.com'] = 'pass_ir_bgp_asn'
        doc2, health2, stats2 = updater.apply_revalidation_state_machine(
            doc1, health1, verdicts, {}, dt.date(2026, 12, 29), set(), set()
        )
        self.assertEqual(health2['domains']['site1.ir-test.com']['state'], 'retired')
        self.assertEqual(health2['domains']['site2.ir-test.com']['state'], 'active')
        self.assertEqual(stats2['recoveredFromQuarantine'], 1)
        active2 = {d for g in doc2['routingLists'] for d in g['domains']}
        self.assertIn('site2.ir-test.com', active2)

    def test_runner_dns_outage_aborts_fail_closed(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-12-01')
        verdicts = {f'site{i}.ir-test.com': ('transient_error' if i < 20 else 'pass_ir_ip') for i in range(60)}
        with self.assertRaisesRegex(RuntimeError, 'Runner DNS outage'):
            updater.apply_revalidation_state_machine(base, {'version': 1, 'domains': {}}, verdicts, {}, dt.date(2026, 12, 15), set(), set())

    def test_discovery_excludes_global_psl_and_ads_while_promoting_valid_ir_domains(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-12-01')
        verdicts = {f'site{i}.ir-test.com': 'pass_ir_ip' for i in range(60)}
        verdicts['fresh-iran.example'] = 'pass_ir_ip'
        verdicts['google.com'] = 'pass_ir_ip'
        verdicts['ads.example.com'] = 'pass_ir_ip'
        verdicts['co.uk'] = 'pass_ir_ip'
        cand_srcs = {'fresh-iran.example': [PINNED_ITO_URL]}
        doc, _, stats = updater.apply_revalidation_state_machine(
            base, {'version': 1, 'domains': {}}, verdicts, cand_srcs, dt.date(2026, 12, 15), {'ads.example.com'}, {'co.uk'}
        )
        active = {d for g in doc['routingLists'] for d in g['domains']}
        self.assertIn('fresh-iran.example', active)
        self.assertNotIn('google.com', active)
        self.assertNotIn('ads.example.com', active)
        self.assertNotIn('co.uk', active)
        self.assertEqual(stats['discoveredNew'], 1)

    def test_validator_rejects_unpinned_mirror_urls_and_duplicate_domains(self):
        ip_ok = {'version': 1, 'ipv4Ranges': [['01', '02']] * 250, 'ipv6Ranges': [['01', '02']] * 60}
        bad_unpinned = make_base_domains([f's{i}.example' for i in range(1050)], verified_at='2026-12-01')
        bad_unpinned['routingLists'][0]['sources'] = [
            'https://raw.githubusercontent.com/bootmortis/ito-gov-mirror/main/out/domains.csv',
            updater.RIPE_URL,
        ]
        with self.assertRaisesRegex(RuntimeError, 'Untrusted or unpinned'):
            updater.validate_domains_and_ip(bad_unpinned, ip_ok, today=dt.date(2026, 12, 15))

        bad_dup = make_base_domains(['digikala.com'] + [f's{i}.example' for i in range(1050)], verified_at='2026-12-01')
        with self.assertRaisesRegex(RuntimeError, 'Duplicate domain'):
            updater.validate_domains_and_ip(bad_dup, ip_ok, today=dt.date(2026, 12, 15))

    def test_sign_release_rejects_replay_and_downgrade_against_prev_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_dir = root / 'keys'
            v1 = root / 'routing' / 'iran' / 'v1'
            v1.mkdir(parents=True)
            (v1 / 'domains.json').write_text('{"version":1,"dataVersion":"2026.12.27","routingLists":[]}\n')
            (v1 / 'ip-ranges.json').write_text('{"version":1,"dataVersion":"2026.12.25","ipv4Ranges":[],"ipv6Ranges":[]}\n')

            assert sign_release.cmd_keygen(type('A', (), {'out_dir': str(key_dir), 'key_id': 'test-v1'})()) == 0
            priv = str(key_dir / 'test-v1.private.pem')
            spki = (key_dir / 'test-v1.public.spki.b64').read_text().strip()

            # Sign seq 1
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': 1, 'data_version': '2026.12.27', 'published_at': '2026-12-27T01:00:00Z', 'force': False,
            })()) == 0
            prev_mf = root / 'prev-manifest.json'
            prev_mf.write_bytes((v1 / 'manifest.json').read_bytes())

            # Mutate payload and force same sequence 1 -> verify MUST reject replay/non-increment
            (v1 / 'domains.json').write_text('{"version":1,"dataVersion":"2026.12.28","routingLists":[]}\n')
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': 1, 'data_version': '2026.12.28', 'published_at': '2026-12-27T02:00:00Z', 'force': True,
            })()) == 0
            rc_replay = sign_release.cmd_verify(type('A', (), {'repo_dir': str(root), 'public_key_spki': spki, 'prev_manifest': str(prev_mf)})())
            self.assertEqual(rc_replay, 1)

            # Restore prior manifest before normal sign -> properly increments to seq 2 and verify MUST pass
            (v1 / 'manifest.json').write_bytes(prev_mf.read_bytes())
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': None, 'data_version': '2026.12.28', 'published_at': '2026-12-27T02:00:00Z', 'force': False,
            })()) == 0
            rc_ok = sign_release.cmd_verify(type('A', (), {'repo_dir': str(root), 'public_key_spki': spki, 'prev_manifest': str(prev_mf)})())
            self.assertEqual(rc_ok, 0)


if __name__ == '__main__':
    unittest.main()
