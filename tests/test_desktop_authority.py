import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from mano_broker.limits import (
    BrowserDesktopLimits,
    DesktopLimits,
    Limits,
    approved_limits,
    limit_type,
)
from mano_broker.state import Denied, State
from mano_core.desktop import DesktopSession, proposal
from mano_desktop import protocol
from mano_protocol.actions import ActionRequest, Capability, canonical


def request():
    value = proposal(task_id='a' * 32, resource_id='b' * 32, key='desktop', reason='test')
    return ActionRequest.parse(canonical(value | dict(grant_id='c' * 32)).encode())


def response(expected_id, expected_command, **changes):
    value = dict(schema_version='1.0', id=expected_id, command=expected_command, ok=True,
                 untrusted=True, effect_verified=False, result={}, error=None)
    return (json.dumps(value | changes) + '\n').encode()


class DesktopAuthorityTests(unittest.TestCase):
    def test_native_approval_issues_the_exact_visible_desktop_budget(self):
        from mano_broker.approvals import Approvals

        with tempfile.TemporaryDirectory() as directory:
            state = State(Path(directory).resolve() / 'state')
            try:
                resource = 'a' * 32
                task = state.create_task(human_uid=1002, caller_uid=1004, mode='auto',
                    resource_id=resource, classification='internal', boot_id='boot')
                value = proposal(task_id=task, resource_id=resource, key='gui', reason='test',
                                 memory_bytes=256 * 1024**2, pids=64, cpu_percent=30)
                queue = Approvals(state)
                pending = queue.request(value, caller_uid=1004, now=10, boot_id='boot')
                self.assertEqual(pending['state'], 'pending')
                view = queue.view(pending['approval_id'], human_uid=1002)
                self.assertEqual(view['args'], value['args'])
                grant = queue.approve(pending['approval_id'], authenticated_human_uid=1002,
                    nonce=view['nonce'], operation_digest=view['operation_digest'],
                    now=11, boot_id='boot')
                row = state.db.execute('SELECT budget_json FROM grants WHERE id=?',
                                       (grant,)).fetchone()
                budget = json.loads(row[0])
                parsed = ActionRequest.parse(canonical(value | dict(grant_id=grant)).encode())
                self.assertEqual(approved_limits(parsed, budget).body(),
                    dict(memory_bytes=256 * 1024**2, pids=64, cpu_percent=30))
            finally:
                state.close()

    def test_only_desktop_selects_the_separate_budget_and_must_match_approval(self):
        value = request()
        self.assertEqual(value.capability, Capability.DESKTOP)
        self.assertIs(limit_type(value.capability), DesktopLimits)
        for capability in Capability:
            if capability != Capability.DESKTOP:
                self.assertIs(limit_type(capability), Limits)
        budget = DesktopLimits().body()
        self.assertEqual(approved_limits(value, budget).body(), budget)
        for key in budget:
            with self.subTest(key=key), self.assertRaises(Denied):
                approved_limits(value, budget | {key: budget[key] - 1})
        with self.assertRaises(Denied):
            Limits.parse(budget)
        for change in (dict(pids=97), dict(cpu_percent=True), dict(memory_bytes=0)):
            with self.assertRaises(Denied):
                DesktopLimits.parse(budget | change)

    def test_fixed_worker_translation_does_not_change_approval_identity(self):
        value = request()
        digest = value.digest
        translated = protocol.launch_arguments(json.loads(value.args_json))
        self.assertEqual(translated['argv'][:3], ['/usr/bin/python3', '-I', protocol.WORKER])
        self.assertEqual(value.digest, digest)
        self.assertNotIn('argv', value.body()['args'])

    def test_browser_page_is_part_of_the_exact_approval(self):
        args = dict(task_id='a' * 32, resource_id='b' * 32, key='browser', reason='test')
        regular = request()
        first, second = (
            ActionRequest.parse(canonical(proposal(**args, browser_path=path)
                                          | dict(grant_id='c' * 32)).encode())
            for path in ('site/one.html', 'site/two.html')
        )
        self.assertNotEqual(first.digest, second.digest)
        self.assertIn('browser_path', json.loads(first.args_json))
        self.assertNotIn('browser_path', json.loads(regular.args_json))
        self.assertEqual(first.body()['args']['pids'], protocol.BROWSER_PIDS_MAX)
        self.assertEqual(regular.body()['args']['pids'], protocol.PIDS_MAX)
        browser_budget = BrowserDesktopLimits().body()
        self.assertEqual(approved_limits(first, browser_budget).body(), browser_budget)
        with self.assertRaises(Denied):
            approved_limits(first, DesktopLimits().body())
        with self.assertRaises(ValueError):
            proposal(**args, pids=protocol.BROWSER_PIDS_MAX)
        for path in ('/tmp/page.html', 'site/../page.html', 'site/.hidden.html', 'site/page.txt'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                proposal(**args, browser_path=path)

    def test_controls_reject_wrong_desktop_mode_before_delivery(self):
        for config, command, args in (
            (json.loads(request().args_json), 'browser_text', dict(test_id='result')),
            (json.loads(request().args_json) | dict(browser_path='page.html'),
             'terminal', dict(title='shell')),
        ):
            with self.subTest(command=command):
                transport = Mock()
                desktop = DesktopSession(transport, config)
                with self.assertRaises(ValueError):
                    desktop.command(command, **args)
                transport.write.assert_not_called()
                self.assertFalse(desktop.uncertain)

    def test_partial_or_lost_input_acknowledgement_never_repeats_input(self):
        for reply in (dict(state='acknowledged', written=1, effect_verified=False),
                      ValueError('lost')):
            with self.subTest(reply=reply):
                transport = Mock()
                transport.write.side_effect = [reply] if isinstance(reply, Exception) else None
                transport.write.return_value = reply
                desktop = DesktopSession(transport, json.loads(request().args_json))
                desktop.ready = True
                with self.assertRaises(ValueError):
                    desktop.command('type', text='hello')
                with self.assertRaises(ValueError):
                    desktop.command('type', text='hello')
                self.assertEqual(transport.write.call_count, 1)
                desktop.stop()
                transport.close.assert_called_once()

    def test_output_frames_require_expected_identity_and_untrusted_effect_boundary(self):
        for change in (dict(id='f' * 32), dict(command='close'), dict(effect_verified=True),
                       dict(untrusted=False), dict(ok=False), dict(extra=1)):
            desktop = DesktopSession(Mock(), json.loads(request().args_json))
            desktop.pending.extend(response('d' * 32, 'status', **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                desktop.frame('d' * 32, 'status', float('inf'))

    def test_readiness_geometry_checked_before_any_input(self):
        transport = Mock()
        desktop = DesktopSession(transport, json.loads(request().args_json))
        desktop.pending.extend(response('0' * 32, 'ready', result=dict(width=640, height=480)))
        with self.assertRaises(ValueError):
            desktop.command('type', text='hello')
        self.assertTrue(desktop.uncertain)
        transport.write.assert_not_called()

    def test_unicode_frame_fits_a_single_linux_canonical_input_line(self):
        raw = protocol.request('a' * 32, 'type', dict(text='☃' * 680), width=1024, height=720)
        self.assertLessEqual(len(raw), 4000)
        self.assertEqual(protocol.decode(raw)['args']['text'], '☃' * 680)

    def test_browser_witness_clicks_once_and_records_only_observed_text(self):
        transport = Mock(action_id='a'*32)
        config = json.loads(request().args_json) | dict(browser_path='site.html')
        desktop = DesktopSession(transport, config)
        screenshot = dict(path='site.png', sha256='b'*64)
        with (patch.object(desktop, 'command', side_effect=[
                    dict(result=dict(text='waiting')), dict(result=dict(submitted=True)),
                    dict(result=dict(text='pending')), dict(result=dict(text='42')),
                    dict(result=screenshot)]) as command, patch('mano_core.desktop.time.sleep')):
            witness = desktop.verify_browser_change(button='Verify', test_id='result',
                before='waiting', after='42', screenshot_path='site.png')
        self.assertEqual(command.call_args_list, [call('browser_text', test_id='result'),
            call('browser_click', name='Verify'), call('browser_text', test_id='result'),
            call('browser_text', test_id='result'), call('screenshot', path='site.png')])
        self.assertEqual(witness['browser_trace'], [dict(test_id='result', text='waiting'),
            dict(click='Verify'), dict(test_id='result', text='42')])
        self.assertEqual(witness['screenshot'], screenshot)
        self.assertEqual(witness['action_id'], 'a'*32)
        self.assertTrue(witness['untrusted'])
        self.assertFalse(witness['effect_verified'])

    def test_browser_witness_fails_before_click_or_leaves_uncertain_session(self):
        desktop = DesktopSession(Mock(), json.loads(request().args_json) |
                                 dict(browser_path='site.html'))
        args = dict(button='Verify', test_id='result', before='waiting', after='42',
                    screenshot_path='site.png')
        with patch.object(desktop, 'command', return_value=dict(result=dict(text='wrong'))) as run:
            with self.assertRaisesRegex(ValueError, 'no click'):
                desktop.verify_browser_change(**args)
            run.assert_called_once_with('browser_text', test_id='result')
        with patch.object(desktop, 'command') as run:
            with self.assertRaises(ValueError):
                desktop.verify_browser_change(**(args | dict(screenshot_path='../outside.png')))
            run.assert_not_called()
        responses = [dict(result=dict(text='waiting')), dict(result=dict(submitted=True)),
                     dict(result=dict(text='waiting'))]
        with (patch.object(desktop, 'command', side_effect=responses) as run,
              patch('mano_core.desktop.time.monotonic', side_effect=[0, 1, 6]),
              patch('mano_core.desktop.time.sleep')):
            with self.assertRaisesRegex(TimeoutError, 'one click'):
                desktop.verify_browser_change(**args)
            self.assertEqual(run.call_args_list.count(call('browser_click', name='Verify')), 1)
        self.assertTrue(desktop.uncertain)

    def test_root_probe_refuses_mac_before_any_reads_or_processes(self):
        path = Path(__file__).resolve().parents[1] / 'scripts/probe_private_desktop.py'
        spec = importlib.util.spec_from_file_location('private_desktop_probe', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with (patch.object(module.sys, 'platform', 'darwin'),
              patch.object(module.Path, 'read_text') as read,
              patch.object(module.subprocess, 'check_output') as process):
            for method in (module.run, module.start_for_stop):
                with self.assertRaises(PermissionError):
                    method(rpc=None, human=None, password=None, identity=None,
                           task=None, workspace=None)
            read.assert_not_called()
            process.assert_not_called()

    def test_failed_gui_exercise_cancels_the_owned_action_and_keeps_original_error(self):
        path = Path(__file__).resolve().parents[1] / 'scripts/probe_private_desktop_client.py'
        spec = importlib.util.spec_from_file_location('private_desktop_client', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        desktop = Mock()
        desktop.wait_ready.side_effect = ValueError('original desktop failure')
        desktop.transport.output = b'worker failed\n'
        desktop.stop.side_effect = ConnectionResetError('lost cancellation acknowledgement')
        with (patch.object(module.sys, 'platform', 'linux'),
              patch.object(module.os, 'geteuid', return_value=1004),
              patch.object(module.Path, 'lstat', return_value=SimpleNamespace(
                  st_mode=module.stat.S_IFREG | 0o600, st_uid=0)),
              patch.object(module.Path, 'read_text', side_effect=PermissionError('root only')),
              patch.object(module.sys, 'stdin', io.StringIO('{"proposal":{},"grant_id":"id"}')),
              patch.object(module.sys, 'stderr', io.StringIO()) as diagnostic,
              patch.object(module, 'BrokerClient') as client,
              patch.object(module.DesktopSession, 'open', return_value=desktop)):
            with self.assertRaisesRegex(ValueError, 'original desktop failure'):
                module.main()
        self.assertIn(repr(b'worker failed\n'), diagnostic.getvalue())
        desktop.stop.assert_called_once_with()
        client.return_value.close.assert_called_once_with()
