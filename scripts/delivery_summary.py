#!/usr/bin/env python3
"""Render existing CI observations for readers; never certify a phase or merge."""
import argparse
import hashlib
import json
import math
import re
from pathlib import Path

MAX_REPORT_BYTES = 2 * 1024**2
MAX_REPORT_DEPTH = 64


def load(directory, name):
    path = directory / name
    try:
        with path.open('rb') as source:
            raw = source.read(MAX_REPORT_BYTES+1)
        if len(raw) > MAX_REPORT_BYTES:
            return None, 'oversized report'
        def pairs(values):
            result = {}
            for key, value in values:
                if key in result:
                    raise ValueError('Duplicate report key')
                result[key] = value
            return result
        def nonfinite(_):
            raise ValueError('Nonfinite report value')
        def finite_float(token):
            number = float(token)
            if not math.isfinite(number):
                raise ValueError('Nonfinite report number')
            return number
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite,
                           parse_float=finite_float)
        if type(value) is not dict:
            return None, 'invalid report object'
        pending = [(value, 1)]
        while pending:
            node, depth = pending.pop()
            if depth > MAX_REPORT_DEPTH:
                return None, 'report nesting limit exceeded'
            children = node.values() if isinstance(node, dict) else node
            pending.extend((child, depth + 1) for child in children
                           if isinstance(child, (dict, list)))
        return value, hashlib.sha256(raw).hexdigest()
    except FileNotFoundError:
        return None, 'not collected'
    except (OSError, ValueError, UnicodeError, RecursionError):
        return None, 'unreadable or invalid report'


def reported(value, names):
    return type(value) is dict and all(value.get(name) is True for name in names)


def website_reported(report):
    """Require the build, test, and browser observations in the stock VM report."""
    if not reported(report, ('changed_page_denied', 'descendants_drained')):
        return False
    website, status, screenshot = (report.get(key) for key in ('website', 'status', 'screenshot'))
    if any(type(value) is not dict for value in (website, status, screenshot)):
        return False
    browser = status.get('browser')
    actions = website.get('actions')
    if not reported(browser, ('local_pipe', 'renderer_filters_verified')):
        return False
    if type(actions) is not dict or set(actions) != {'build', 'test'}:
        return False
    action_ids = [report.get('action_id')]
    for step in ('build', 'test'):
        action = actions[step]
        if type(action) is not dict or type(action.get('output')) is not dict:
            return False
        output = action['output']
        if (type(output.get('return_code')) is not int or output['return_code'] != 0
                or output.get('reason') != 'completed'
                or output.get('action_id') != action.get('action_id')):
            return False
        action_ids.append(action.get('action_id'))
    return (all(type(value) is str and re.fullmatch('[a-f0-9]{32}', value) for value in action_ids)
            and len(set(action_ids)) == 3
            and all(type(value) is str and re.fullmatch('[a-f0-9]{64}', value)
                    for value in (website.get('html_sha256'), screenshot.get('sha256')))
            and report.get('locator_text') == '42')


def website_api_reported(report):
    if not website_reported(report):
        return False
    website, api = report['website'], report.get('api')
    if not reported(api, ('changed_socket_denied',)):
        return False
    action_id, log = api.get('action_id'), api.get('log')
    if type(action_id) is not str or not re.fullmatch('[a-f0-9]{32}', action_id):
        return False
    existing = {step['action_id'] for step in website['actions'].values()}
    if action_id == report['action_id'] or action_id in existing:
        return False
    metadata = log.get('metadata') if type(log) is dict else None
    return (type(metadata) is dict and metadata.get('action_id') == action_id
            and type(metadata.get('return_code')) is int and metadata['return_code'] == 0
            and metadata.get('reason') == 'completed'
            and api.get('socket') == 'private-api.sock' and api.get('route') == '/api/value'
            and log.get('stdout') == 'workspace API served /api/value\n'
            and type(website.get('api_sha256')) is str
            and re.fullmatch('[a-f0-9]{64}', website['api_sha256']) is not None
            and website['actions']['build'].get('stdout') == 'website built\n'
            and website['actions']['test'].get('stdout') == 'website tests passed\n'
            and report.get('browser_trace') == [{'test_id': 'result', 'text': 'waiting'},
                                                {'click': 'Verify'},
                                                {'test_id': 'result', 'text': '42'}]
            and report.get('browser_kernel_limits') == {'memory.max': '536870912',
                                                       'pids.max': '144',
                                                       'cpu.max': '50000 100000'})


def workspace_app_report(browser, patch_digest):
    actions = browser['website']['actions']
    trace = browser['browser_trace']
    return ('Workspace API and website report\n\n'
               'Built private-browser.html and private-api.py.\n'
               f"Build {actions['build']['action_id']} passed.\n"
               f"Unit tests {actions['test']['action_id']} passed.\n"
               f"API {browser['api']['action_id']} served {browser['api']['route']}.\n"
               f"Browser HTML SHA-256 {browser['website']['html_sha256']}\n"
               f"Workspace API SHA-256 {browser['website']['api_sha256']}\n"
               f"Chromium {browser['action_id']} showed {trace[0]['text']}, "
               f"then {trace[2]['text']} after selecting {trace[1]['click']}.\n"
               f"Workspace diff SHA-256 {patch_digest}\n").encode()


def matches_file(directory, name, digest, *, limit, prefix=b''):
    if type(digest) is not str or not re.fullmatch('[a-f0-9]{64}', digest):
        return False
    try:
        with (directory / name).open('rb') as source:
            data = source.read(limit + 1)
    except OSError:
        return False
    return (0 < len(data) <= limit and data.startswith(prefix)
            and hashlib.sha256(data).hexdigest() == digest)


def workspace_result_reported(directory, publication, window):
    if not reported(publication, ('native_human_preview_verified',)) or not reported(
            window, ('human_entry_preserved', 'human_focus_preserved')):
        return False
    journal = publication.get('journal')
    if type(journal) is not dict or not all(
            type(value) is str and re.fullmatch('[a-f0-9]{32}', value)
            for value in (publication.get('artifact_id'), publication.get('action_id'),
                          window.get('prompt_id'), window.get('task_id'))):
        return False
    report_digest = publication.get('sha256')
    return (journal.get('id') == publication['action_id']
            and journal.get('task_id') == window['task_id'] and journal.get('state') == 'done'
            and type(journal.get('exit_code')) is int and journal['exit_code'] == 0
            and type(journal.get('verified')) is int and journal['verified'] == 1
            and publication.get('path') == 'workspace-app-report.txt'
            and window.get('artifact_id') == publication['artifact_id']
            and window.get('preview_sha256') == report_digest
            and window.get('focus_scope') == 'human Sway window'
            and type(window.get('focused_prompt_window_id')) is int
            and window['focused_prompt_window_id'] > 0
            and matches_file(directory, 'workspace-app-report.txt', report_digest, limit=4096)
            and matches_file(directory, 'stock-workspace-app.diff',
                             publication.get('workspace_diff_sha256'), limit=256 * 1024)
            and matches_file(directory, 'stock-workspace-report-window.png',
                             window.get('screenshot_sha256'), limit=4 * 1024**2,
                             prefix=b'\x89PNG\r\n\x1a\n'))


def render(directory, revision):
    if not re.fullmatch('[a-f0-9]{40}', revision):
        raise ValueError('Exact Git revision required')
    names = ('architecture-audit.json', 'broker-service.json', 'runtime-package.json',
             'stock-runtime-reboot.json', 'stock-private-browser.json',
             'stock-workspace-report-window.json')
    reports = {name: load(directory, name) for name in names}
    architecture, broker, package, reboot, website, window = [reports[name][0] for name in names]
    upgrade = package.get('signed_apt_upgrade') if package else None
    signed_upgrade = (
        reported(upgrade, ('unsigned_metadata_rejected', 'payload_verified',
                           'settings_and_workspace_preserved', 'runtime_stopped_with_stop_latched'))
        and type(upgrade.get('previous_version')) is str
        and bool(re.fullmatch(r'[0-9][0-9A-Za-z.+~-]{0,79}', upgrade['previous_version']))
        and upgrade.get('installed_version') == upgrade['previous_version'] + '+ci1'
        and type(upgrade.get('signing_fingerprint')) is str
        and bool(re.fullmatch(r'[0-9A-F]{40}', upgrade['signing_fingerprint']))
        and type(upgrade.get('package_sha256')) is str
        and bool(re.fullmatch(r'[0-9a-f]{64}', upgrade['package_sha256']))
    )
    terminal = broker.get('terminal_execution') if broker else None
    desktop = terminal.get('private_desktop') if type(terminal) is dict else None
    workflow = (terminal.get('recorded_developer_workflow_witness')
                if type(terminal) is dict else None)
    recorded = (reported(terminal, (
        'recorded_developer_create_fail_fix_pass_exact_artifact',
        'recorded_developer_checkpoint_replay_no_model_disclosure',
        'recorded_developer_native_stop_restart_no_follow_on_effect'))
        and type(workflow) is dict and workflow.get('status') == 'verified'
        and workflow.get('provider_disclosure') is False
        and workflow.get('replay_no_effect') is True
        and type(workflow.get('native_pam_approvals')) is int
        and workflow['native_pam_approvals'] == 4)
    workspace_api = website_api_reported(website)
    app_report = None
    if workspace_api and workspace_result_reported(directory, website.get('verified_result'),
                                                   window):
        publication = website['verified_result']
        expected = workspace_app_report(website, publication['workspace_diff_sha256'])
        if hashlib.sha256(expected).hexdigest() == publication['sha256']:
            app_report = expected.decode('utf-8')
    rows = [
        ('Phase 0 architecture', architecture is not None
         and architecture.get('decision') == 'go-for-phase1-development'
         and architecture.get('production_execution_authorized') is False,
         'Lab GO for Phase 1 development; production and physical acceptance separate'),
        ('Workspace create / failing test / fix / passing test', recorded,
         'Recorded plans, four native approvals and exact-file snapshot; no live-model claim'),
        ('Website build, test, and private Chromium verification', website_reported(website),
         'Stock Debian with native approvals and a sandboxed browser'),
        ('Workspace API verified in private Chromium', workspace_api,
         'Task-local socket, exact action IDs, browser observations and kernel resource limits'),
        ('Verified app report in the human prompt', app_report is not None,
         'Stock GTK report preview, source diff, broker verification, and human input canary'),
        ('Private Writer edit and PDF export', reported(desktop, (
            'native_pam_required', 'writer_edit_independently_verified',
            'writer_pdf_independently_verified')),
         'Native approval, saved ODT and independently compared PDF text'),
        ('Task artifact search and cross-task denial', reported(terminal, (
            'actual_task_artifact_search', 'other_task_artifact_search_denied')),
         'Broker search of stored artifact paths within the owning task and current boot'),
        ('Protected policy boundary', reported(terminal, (
            'full_workspace_profile_protected_policy_kernel_denial',)),
         'OS-boundary negative fixture'),
        ('Independent Stop with frozen services', reported(terminal, (
            'native_stop_broker_and_launcher_frozen', 'native_stop_task_cgroup_drained',
            'native_stop_grant_latch_integrated')),
         'Native VM fixture; physical trigger remains unmeasured'),
        ('Runtime install / reinstall / removal', reported(package, (
            'services_inactive_on_install', 'policy_data_preserved_on_reinstall',
            'package_removed_services_stopped_data_preserved')),
         'Unsigned prototype package'),
        ('Signed APT runtime upgrade', signed_upgrade,
         'Disposable Debian VM and signing key, unsigned metadata rejection, Stop preserved'),
        ('Clean Debian reboot and old-grant rejection', reported(reboot, (
            'runtime_started_on_boot_without_setup', 'old_grant_replay_denied',
            'previous_workspace_data_preserved')),
         'Installed mock workflow; no full OS-image acceptance'),
    ]
    lines = ['# mano-OS delivery observations', '', f'Tested revision: `{revision}`.', '',
        'This summarizes existing fixture reports from this run. Reported results are not',
        'an independent evidence audit, phase completion, live-AI success or release approval.', '',
        '| Journey | Report state | Scope |', '| --- | --- | --- |']
    for label, passed, scope in rows:
        state = 'Reported by fixture' if passed else 'Not established in collected reports'
        lines.append(f'| {label} | {state} | {scope} |')
    if app_report is not None:
        lines += ['', '## Verified workspace app report', '']
        lines.extend('    ' + line for line in app_report.splitlines())
    lines += ['', 'The full v2.1 release, integrated live-model MVP, authenticated coding',
        'delegates, physical 8 GB performance and signed OS installation remain separate',
        'acceptance gates. See `docs/DELIVERY.md` for the original requirements',
        'and next milestone.',
        '', '## Source reports', '', '| File | SHA-256 or collection state |', '| --- | --- |']
    for name in names:
        lines.append(f'| `{name}` | `{reports[name][1]}` |')
    lines += ['', 'Missing, partial or malformed evidence is shown as not established.',
        'This renderer changes no probe result, required check or merge decision.', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = render(args.evidence, args.revision)
    if args.output:
        with args.output.open('a') as output:
            output.write(result)
    else:
        print(result)


if __name__ == '__main__':
    main()
