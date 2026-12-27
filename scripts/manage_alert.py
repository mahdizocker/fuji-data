#!/usr/bin/env python3
"""Manage deduplicated GitHub Issue failure alerts and automatic recovery closure."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys


def run_gh(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(['gh', *args], capture_output=True, text=True, check=check)


def manage_alert(action: str, run_url: str, label: str = 'automation-alert') -> dict[str, object]:
    if action == 'alert':
        run_gh(['label', 'create', label, '--color', 'd93f0b', '--description', 'Automated fuji-data pipeline failure alert', '--force'], check=False)
        listed = run_gh(['issue', 'list', '--label', label, '--state', 'open', '--limit', '1', '--json', 'number'])
        issues = json.loads(listed.stdout or '[]')
        body = (
            'Autonomous update workflow failed (last known-good `routing/iran/v1/` release was preserved fail-closed). '
            f'Inspect logs: {run_url}'
        )
        if issues:
            num = str(issues[0]['number'])
            run_gh(['issue', 'comment', num, '--body', body])
            return {'action': 'commented', 'issueNumber': int(num), 'runUrl': run_url}
        created = run_gh(['issue', 'create', '--title', 'Fuji Data autonomous update failure alert', '--label', label, '--body', body])
        return {'action': 'created', 'issueUrl': created.stdout.strip(), 'runUrl': run_url}

    if action == 'resolve':
        listed = run_gh(['issue', 'list', '--label', label, '--state', 'open', '--limit', '1', '--json', 'number'])
        issues = json.loads(listed.stdout or '[]')
        if not issues:
            return {'action': 'noop', 'runUrl': run_url}
        num = str(issues[0]['number'])
        run_gh(['issue', 'close', num, '--comment', f'Resolved automatically by successful run: {run_url}'])
        return {'action': 'closed', 'issueNumber': int(num), 'runUrl': run_url}

    raise ValueError(f'Unknown action: {action}')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', choices=['alert', 'resolve'], required=True)
    parser.add_argument('--run-url', required=True)
    parser.add_argument('--label', default='automation-alert')
    args = parser.parse_args(argv)
    res = manage_alert(args.action, args.run_url, args.label)
    print(json.dumps(res))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
