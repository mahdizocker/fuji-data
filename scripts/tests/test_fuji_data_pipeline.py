#!/usr/bin/env python3
"""Behavior-level unit tests for autonomous fuji-data rotation, unified quarantine/recovery,
signal separation (identity / server location / CDN), anti-replay signing, and alert lifecycle.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_DIR))

import manage_alert  # noqa: E402
import sign_release  # noqa: E402
import update_iran_routing as updater  # noqa: E402

PINNED_ITO_URL = 'https://raw.githubusercontent.com/bootmortis/ito-gov-mirror/' + 'a' * 40 + '/out/domains.csv'
BM_URL = 'https://github.com/bootmortis/iran-hosted-domains/releases/download/202610230802/clash_rules_other.txt'


def make_base_domains(initial_domains: list[str], verified_at: str = '2026-12-01', bm_domains: list[str] | None = None) -> dict:
    groups = [{
        'sources': [PINNED_ITO_URL, updater.RIPE_URL],
        'verifiedAt': verified_at,
        'evidence': ['assessed-routing-category', 'independent-ripe-ir-dns-corroboration'],
        'domains': sorted(initial_domains),
        'exactDomains': [],
    }]
    if bm_domains:
        groups.append({
            'sources': [BM_URL],
            'verifiedAt': '2026-10-23',
            'evidence': ['assessed-routing-category'],
            'domains': sorted(bm_domains),
            'exactDomains': [],
        })
    return {
        'version': 1,
        'dataVersion': verified_at.replace('-', '.'),
        'updatedAt': f'{verified_at}T00:00:00Z',
        'generatedAt': f'{verified_at}T00:00:00Z',
        'sources': [],
        'records': [{'domain': 'digikala.com', 'level': 'verified-iranian-service', 'verifiedAt': verified_at}],
        'aliases': [],
        'routingLists': groups,
        'withheldDomains': ['ads.example.com'],
    }


class AutonomousPipelineCorrectnessTests(unittest.TestCase):
    # --- Finding 1: Starvation-proof round-robin rotation ---
    def test_retired_rotation_achieves_full_coverage_without_starvation_under_churn(self):
        pool = [f'ret-{i:05d}.example' for i in range(14145)]
        seen: set[str] = set()
        cursor: str | None = None
        wrapped_cycles = 0
        for cycle in range(10):
            # Simulate realistic churn (new retired domain inserted before cursor & one removed)
            if cycle == 3:
                pool.append('aaa-new-retired.example')
                pool.remove('ret-00500.example')
            batch, cursor, wrapped = updater.select_rotation_batch(pool, cursor, 1500)
            self.assertEqual(len(batch), 1500)
            seen.update(batch)
            if wrapped:
                wrapped_cycles += 1
        # Every domain in the original stable set (minus the removed one) must be visited within 10 cycles (ceil(14145/1500)=10)
        remaining_original = set(pool) - {'aaa-new-retired.example'}
        self.assertTrue(remaining_original.issubset(seen), f'Starved domains: {len(remaining_original - seen)}')
        self.assertGreaterEqual(wrapped_cycles, 1)

    # --- Finding 2: Unified zero-contradiction lifecycle across revalidated AND bootmortis-only ---
    def test_bootmortis_and_revalidated_share_unified_lifecycle_with_zero_contradiction(self):
        reval_doms = [f'site{i}.ir-test.com' for i in range(1050)]
        bm_doms = ['bm-dead.example', 'bm-foreign.example', 'bm-sinkhole.example', 'bm-timeout.example', 'bm-live.example']
        base = make_base_domains(reval_doms, verified_at='2026-12-01', bm_domains=bm_doms)
        ip_ok = {'version': 1, 'ipv4Ranges': [['01', '02']] * 250, 'ipv6Ranges': [['01', '02']] * 60}

        verdicts = {d: 'pass_ir_ip' for d in reval_doms}
        verdicts['site0.ir-test.com'] = 'transient_error'
        verdicts['site1.ir-test.com'] = 'hard_nxdomain'
        verdicts['site2.ir-test.com'] = 'hard_foreign_or_sinkhole'
        verdicts['bm-dead.example'] = 'hard_nxdomain'
        verdicts['bm-foreign.example'] = 'hard_foreign_or_sinkhole'
        verdicts['bm-sinkhole.example'] = 'hard_foreign_or_sinkhole'
        verdicts['bm-timeout.example'] = 'transient_error'
        verdicts['bm-live.example'] = 'pass_ir_ip'

        # Cycle 1
        doc1, health1, _ = updater.apply_revalidation_state_machine(
            base, {'version': 1, 'domains': {}}, verdicts, {}, dt.date(2026, 12, 15), set(), set(), bootmortis_tail=set(bm_doms)
        )
        # Validator must pass with ZERO state-vs-routingLists contradictions
        updater.validate_domains_and_ip(doc1, ip_ok, today=dt.date(2026, 12, 15), health_state=health1)
        active1 = {d for g in doc1['routingLists'] for d in g['domains']}

        # Identical behavior across BOTH paths:
        # - Foreign / sinkhole / Strike-1 NXDOMAIN exit active immediately -> quarantine_suspect
        for d in ('site1.ir-test.com', 'site2.ir-test.com', 'bm-dead.example', 'bm-foreign.example', 'bm-sinkhole.example'):
            self.assertEqual(health1['domains'][d]['state'], 'quarantine_suspect')
            self.assertNotIn(d, active1, f'Contradiction: {d} is quarantine_suspect yet still in active routingLists!')
        # - Transient timeout stays in quarantine_transient under ORIGINAL unextended verifiedAt
        self.assertEqual(health1['domains']['site0.ir-test.com']['state'], 'quarantine_transient')
        self.assertEqual(health1['domains']['site0.ir-test.com']['lastVerifiedAt'], '2026-12-01')
        self.assertIn('site0.ir-test.com', active1)
        self.assertEqual(health1['domains']['bm-timeout.example']['state'], 'quarantine_transient')
        self.assertEqual(health1['domains']['bm-timeout.example']['lastVerifiedAt'], '2026-10-23')
        self.assertIn('bm-timeout.example', active1)
        # - bm-live promoted cleanly to active revalidated
        self.assertEqual(health1['domains']['bm-live.example']['state'], 'active')
        self.assertEqual(health1['domains']['bm-live.example']['origin'], 'revalidated')
        self.assertIn('bm-live.example', active1)

        # Cycle 2: 2nd NXDOMAIN retires BOTH site1 & bm-dead; bm-foreign & site0 recover automatically!
        verdicts2 = {d: 'pass_ir_ip' for d in reval_doms + bm_doms}
        verdicts2['site1.ir-test.com'] = 'hard_nxdomain'
        verdicts2['bm-dead.example'] = 'hard_nxdomain'
        doc2, health2, stats2 = updater.apply_revalidation_state_machine(
            doc1, health1, verdicts2, {}, dt.date(2026, 12, 29), set(), set(), bootmortis_tail={'bm-timeout.example'}
        )
        updater.validate_domains_and_ip(doc2, ip_ok, today=dt.date(2026, 12, 29), health_state=health2)
        active2 = {d for g in doc2['routingLists'] for d in g['domains']}
        self.assertEqual(health2['domains']['site1.ir-test.com']['state'], 'retired')
        self.assertEqual(health2['domains']['bm-dead.example']['state'], 'retired')
        self.assertNotIn('site1.ir-test.com', active2)
        self.assertNotIn('bm-dead.example', active2)
        for recovered in ('site0.ir-test.com', 'site2.ir-test.com', 'bm-foreign.example', 'bm-timeout.example'):
            self.assertEqual(health2['domains'][recovered]['state'], 'active')
            self.assertIn(recovered, active2)
        self.assertGreaterEqual(stats2['recoveredFromQuarantine'], 4)

    def test_validator_rejects_contradiction_between_health_state_and_active_routing_lists(self):
        ip_ok = {'version': 1, 'ipv4Ranges': [['01', '02']] * 250, 'ipv6Ranges': [['01', '02']] * 60}
        doc = make_base_domains([f's{i}.example' for i in range(1050)], verified_at='2026-12-01', bm_domains=['leaked-foreign.example'])
        contradictory_health = {'version': 1, 'domains': {'leaked-foreign.example': {'state': 'quarantine_suspect'}}}
        with self.assertRaisesRegex(RuntimeError, 'State contradiction'):
            updater.validate_domains_and_ip(doc, ip_ok, today=dt.date(2026, 12, 15), health_state=contradictory_health)

    # --- Finding 3: Signal separation (Service Identity vs Server Location vs CDN Status) ---
    def test_signal_separation_rejects_foreign_cdn_ir_ns_moas_and_unverified_bgp(self):
        ir_asns = {'42337', '62048', '208006'}
        ir_range_ips = {'5.52.1.10', '185.143.232.10'}
        in_ir = lambda ip: ip in ir_range_ips

        # 1. Foreign/Hetzner IP (even if site uses Iranian NS!) -> REJECTED with foreign_cdn_or_cloud
        v, loc, cdn = updater.evaluate_network_signals(['116.202.19.215'], {'116.202.19.215': {'24940'}}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual((v, loc, cdn), ('hard_foreign_or_sinkhole', 'foreign_ip', 'foreign_cdn_or_cloud'))

        # 2. Cloudflare shared CDN IP -> REJECTED even with registry_mirror
        v, loc, cdn = updater.evaluate_network_signals(['162.159.143.30'], {'162.159.143.30': {'13335'}}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual((v, loc, cdn), ('hard_foreign_or_sinkhole', 'foreign_ip', 'foreign_cdn_or_cloud'))

        # 3. Mixed dual-stack (IR IPv4 + foreign Cloudflare IPv6) -> REJECTED
        v, loc, cdn = updater.evaluate_network_signals(
            ['5.52.1.10', '2606:4700::1'], {'2606:4700::1': {'13335'}}, in_ir, ir_asns, 'registry_mirror'
        )
        self.assertEqual(v, 'hard_foreign_or_sinkhole')

        # 4. MOAS (1 IR ASN + 1 foreign ASN on same IP) -> REJECTED (requires strict subset)
        v, loc, cdn = updater.evaluate_network_signals(['5.160.11.90'], {'5.160.11.90': {'42337', '99999'}}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual(v, 'hard_foreign_or_sinkhole')

        # 5. Leased non-IR-RIR BGP prefix WITHOUT official registry_mirror identity (bootmortis_list or none) -> REJECTED
        v, loc, cdn = updater.evaluate_network_signals(['5.160.11.90'], {'5.160.11.90': {'42337'}}, in_ir, ir_asns, 'bootmortis_list')
        self.assertEqual(v, 'hard_foreign_or_sinkhole')
        v, loc, cdn = updater.evaluate_network_signals(['5.160.11.90'], {'5.160.11.90': {'42337'}}, in_ir, ir_asns, 'none')
        self.assertEqual(v, 'hard_foreign_or_sinkhole')

        # 6. Iranian CDN IP WITHOUT registry_mirror identity -> REJECTED
        v, loc, cdn = updater.evaluate_network_signals(['185.143.232.10'], {'185.143.232.10': {'208006'}}, in_ir, ir_asns, 'bootmortis_list')
        self.assertEqual((v, loc, cdn), ('hard_foreign_or_sinkhole', 'ir_cdn_unverified_identity', 'iranian_cdn'))

        # 7. Genuine registry_mirror + 100% IR BGP Origin ASN (zero foreign MOAS) -> ACCEPTED
        v, loc, cdn = updater.evaluate_network_signals(['5.160.11.90'], {'5.160.11.90': {'42337', '62048'}}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual((v, loc, cdn), ('pass_ir_bgp_asn', 'ir_bgp_origin_asn', 'none'))

        # 8. Genuine registry_mirror + Iranian CDN on 100% IR IP -> ACCEPTED cleanly tagged iranian_cdn
        v, loc, cdn = updater.evaluate_network_signals(['185.143.232.10'], {'185.143.232.10': {'208006'}}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual((v, loc, cdn), ('pass_ir_ip', 'ir_ripe_ip', 'iranian_cdn'))

        # 9. Sinkhole / private IP -> REJECTED
        v, loc, cdn = updater.evaluate_network_signals(['10.10.34.35'], {}, in_ir, ir_asns, 'registry_mirror')
        self.assertEqual((v, loc, cdn), ('hard_foreign_or_sinkhole', 'sinkhole_or_private', 'none'))

    def test_state_machine_rejects_legacy_pass_ir_ns_verdict(self):
        base = make_base_domains([f's{i}.example' for i in range(60)], verified_at='2026-12-01')
        verdicts = {f's{i}.example': 'pass_ir_ip' for i in range(60)}
        verdicts['s0.example'] = 'pass_ir_ns'
        doc, health, _ = updater.apply_revalidation_state_machine(base, {'version': 1, 'domains': {}}, verdicts, {}, dt.date(2026, 12, 15), set(), set())
        active = {d for g in doc['routingLists'] for d in g['domains']}
        self.assertNotIn('s0.example', active)
        self.assertEqual(health['domains']['s0.example']['state'], 'quarantine_suspect')

    # --- Existing safety invariants preserved ---
    def test_persistent_transient_expires_fail_safe_after_90_days(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-10-01')
        verdicts = {f'site{i}.ir-test.com': 'pass_ir_ip' for i in range(60)}
        verdicts['site0.ir-test.com'] = 'transient_error'
        doc, health1, stats = updater.apply_revalidation_state_machine(base, {'version': 1, 'domains': {}}, verdicts, {}, dt.date(2027, 1, 5), set(), set())
        self.assertEqual(health1['domains']['site0.ir-test.com']['state'], 'retired')
        self.assertEqual(stats['retiredStaleOrDead'], 1)
        self.assertNotIn('site0.ir-test.com', {d for g in doc['routingLists'] for d in g['domains']})

    def test_runner_dns_outage_aborts_fail_closed(self):
        base = make_base_domains([f'site{i}.ir-test.com' for i in range(60)], verified_at='2026-12-01')
        verdicts = {f'site{i}.ir-test.com': ('transient_error' if i < 20 else 'pass_ir_ip') for i in range(60)}
        with self.assertRaisesRegex(RuntimeError, 'Runner DNS outage'):
            updater.apply_revalidation_state_machine(base, {'version': 1, 'domains': {}}, verdicts, {}, dt.date(2026, 12, 15), set(), set())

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
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': 1, 'data_version': '2026.12.27', 'published_at': '2026-12-27T01:00:00Z', 'force': False,
            })()) == 0
            prev_mf = root / 'prev-manifest.json'
            prev_mf.write_bytes((v1 / 'manifest.json').read_bytes())
            (v1 / 'domains.json').write_text('{"version":1,"dataVersion":"2026.12.28","routingLists":[]}\n')
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': 1, 'data_version': '2026.12.28', 'published_at': '2026-12-27T02:00:00Z', 'force': True,
            })()) == 0
            self.assertEqual(sign_release.cmd_verify(type('A', (), {'repo_dir': str(root), 'public_key_spki': spki, 'prev_manifest': str(prev_mf)})()), 1)
            (v1 / 'manifest.json').write_bytes(prev_mf.read_bytes())
            assert sign_release.cmd_sign(type('A', (), {
                'repo_dir': str(root), 'private_key': priv, 'key_id': 'test-v1',
                'sequence': None, 'data_version': '2026.12.28', 'published_at': '2026-12-27T02:00:00Z', 'force': False,
            })()) == 0
            self.assertEqual(sign_release.cmd_verify(type('A', (), {'repo_dir': str(root), 'public_key_spki': spki, 'prev_manifest': str(prev_mf)})()), 0)

    # --- Finding 5: Isolated automation-alert + deduplication + auto-recovery test ---
    def test_automation_alert_deduplicates_and_auto_closes_in_isolated_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / 'bin'
            bin_dir.mkdir()
            state_file = Path(tmp) / 'gh-issues.json'
            state_file.write_text(json.dumps({'labels': [], 'issues': []}))
            fake_gh = bin_dir / 'gh'
            fake_gh.write_text(f"""#!{sys.executable}
import json, sys
from pathlib import Path
sf = Path({str(state_file)!r})
db = json.loads(sf.read_text())
args = sys.argv[1:]
if args[:2] == ['label', 'create']:
    if args[2] not in db['labels']:
        db['labels'].append(args[2])
    sf.write_text(json.dumps(db))
elif args[:2] == ['issue', 'list']:
    open_iss = [{{'number': i['number']}} for i in db['issues'] if i['state'] == 'open']
    print(json.dumps(open_iss[:1]))
elif args[:2] == ['issue', 'create']:
    num = len(db['issues']) + 1
    body = args[args.index('--body') + 1]
    db['issues'].append({{'number': num, 'state': 'open', 'comments': [body]}})
    sf.write_text(json.dumps(db))
    print(f'https://github.com/example/fuji-data/issues/{{num}}')
elif args[:2] == ['issue', 'comment']:
    num = int(args[2])
    body = args[args.index('--body') + 1]
    for i in db['issues']:
        if i['number'] == num:
            i['comments'].append(body)
    sf.write_text(json.dumps(db))
elif args[:2] == ['issue', 'close']:
    num = int(args[2])
    comment = args[args.index('--comment') + 1]
    for i in db['issues']:
        if i['number'] == num:
            i['state'] = 'closed'
            i['comments'].append(comment)
    sf.write_text(json.dumps(db))
""")
            os.chmod(fake_gh, stat.S_IRWXU)
            env = {**os.environ, 'PATH': f'{bin_dir}:{os.environ.get("PATH", "")}'}
            script = str(SCRIPTS_DIR / 'manage_alert.py')

            # 1st failure -> creates issue #1
            r1 = json.loads(subprocess.check_output([sys.executable, script, '--action', 'alert', '--run-url', 'https://example/run/1'], env=env, text=True))
            self.assertEqual(r1['action'], 'created')
            # 2nd failure -> deduplicates by commenting on #1 (no 2nd issue!)
            r2 = json.loads(subprocess.check_output([sys.executable, script, '--action', 'alert', '--run-url', 'https://example/run/2'], env=env, text=True))
            self.assertEqual(r2['action'], 'commented')
            self.assertEqual(r2['issueNumber'], 1)
            # Recovery -> closes issue #1 automatically
            r3 = json.loads(subprocess.check_output([sys.executable, script, '--action', 'resolve', '--run-url', 'https://example/run/3'], env=env, text=True))
            self.assertEqual(r3['action'], 'closed')
            self.assertEqual(r3['issueNumber'], 1)
            # Subsequent healthy run -> noop
            r4 = json.loads(subprocess.check_output([sys.executable, script, '--action', 'resolve', '--run-url', 'https://example/run/4'], env=env, text=True))
            self.assertEqual(r4['action'], 'noop')

            db = json.loads(state_file.read_text())
            self.assertEqual(len(db['issues']), 1)
            self.assertEqual(db['issues'][0]['state'], 'closed')
            self.assertEqual(len(db['issues'][0]['comments']), 3)

    def test_pipeline_summary_sync_matches_published_counts_and_rejects_stale_summary(self):
        doc = make_base_domains([f'd{i}.example' for i in range(1100)], verified_at='2026-12-27')
        doc['pipelineSummary'] = {'catalogDomains': 99999, 'coveredSubdomains': 10, 'verified': 100009, 'rejected': 1, 'ambiguous': 2, 'candidates': 100012}
        doc['withheldDomains'] = ['blocked.example']
        ip_snap = {'version': 1, 'ipv4Ranges': [['05000000', '050000ff']] * 210, 'ipv6Ranges': [['2a000000' + '0' * 24, '2a000000' + 'f' * 24]] * 60}
        with self.assertRaises(RuntimeError):
            updater.validate_domains_and_ip(doc, ip_snap, today=dt.date(2026, 12, 27))
        self.assertTrue(updater.sync_pipeline_summary(doc))
        self.assertEqual(doc['pipelineSummary']['catalogDomains'], 1101)
        self.assertEqual(doc['pipelineSummary']['verified'], 1101)
        self.assertEqual(doc['pipelineSummary']['rejected'], 1)
        self.assertEqual(doc['pipelineSummary']['candidates'], 1104)
        self.assertFalse(updater.sync_pipeline_summary(doc))
        res = updater.validate_domains_and_ip(doc, ip_snap, today=dt.date(2026, 12, 27))
        self.assertEqual(res['activeRoutingDomains'], 1100)


if __name__ == '__main__':
    unittest.main()
