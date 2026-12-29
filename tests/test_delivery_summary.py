"""Presentation must distinguish recorded observations, missing data and release gates."""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('delivery_summary',
    Path(__file__).resolve().parents[1] / 'scripts/delivery_summary.py')
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


class DeliverySummaryTests(unittest.TestCase):
    def test_missing_reports_do_not_establish_any_journey_or_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            result = summary.render(Path(directory), 'a'*40)
            self.assertEqual(result.count('| Not established in collected reports |'), 12)
        self.assertIn('not an independent', result.replace('\n', ' '))
        self.assertIn('physical 8 GB performance', result)

    def test_duplicate_nonfinite_nonobject_and_oversized_reports_are_not_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'architecture-audit.json'
            for raw in (b'{"decision":"go-for-phase1-development","decision":"bad"}',
                        b'{"value":NaN}', b'[]', b'x'*(summary.MAX_REPORT_BYTES+1)):
                path.write_bytes(raw)
                value, state = summary.load(root, path.name)
                self.assertIsNone(value)
                self.assertNotEqual(len(state), 64)
                self.assertNotIn('| Reported by fixture |', summary.render(root, 'a'*40))

    def test_truthy_numeric_flags_and_incomplete_recorded_workflow_do_not_count(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'runtime-package.json'
            data = dict(services_inactive_on_install=True, policy_data_preserved_on_reinstall=True,
                        package_removed_services_stopped_data_preserved=1)
            path.write_text(json.dumps(data))
            self.assertNotIn('| Reported by fixture |', summary.render(root, 'a'*40))
            data['package_removed_services_stopped_data_preserved'] = True
            path.write_text(json.dumps(data))
            result = summary.render(root, 'a'*40)
            self.assertEqual(result.count('| Reported by fixture |'), 1)
            self.assertIn('Unsigned prototype package', result)

    def test_fixture_success_is_labeled_recorded_and_never_live_or_release_acceptance(self):
        terminal = dict.fromkeys((
            'recorded_developer_create_fail_fix_pass_exact_artifact',
            'recorded_developer_checkpoint_replay_no_model_disclosure',
            'recorded_developer_native_stop_restart_no_follow_on_effect'), True)
        witness = dict(status='verified', provider_disclosure=False, replay_no_effect=True,
                       native_pam_approvals=4)
        terminal['recorded_developer_workflow_witness'] = witness
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'broker-service.json'
            path.write_text(json.dumps(dict(terminal_execution=terminal)))
            result = summary.render(root, 'a'*40)
            self.assertEqual(result.count('| Reported by fixture |'), 1)
            self.assertIn('no live-model claim', result)
            for key, value in (('native_pam_approvals', 4.0), ('provider_disclosure', True),
                               ('status', 'running'), ('replay_no_effect', 1)):
                changed = dict(witness, **{key: value})
                path.write_text(json.dumps(dict(terminal_execution=dict(terminal,
                    recorded_developer_workflow_witness=changed))))
                self.assertNotIn('| Reported by fixture |', summary.render(root, 'a'*40))

    def test_signed_apt_upgrade_requires_new_version_and_preservation_checks(self):
        upgrade = dict(
            previous_version='0.1.0~prototype2',
            installed_version='0.1.0~prototype2+ci1',
            signing_fingerprint='A'*40,
            package_sha256='b'*64,
            unsigned_metadata_rejected=True,
            payload_verified=True,
            settings_and_workspace_preserved=True,
            runtime_stopped_with_stop_latched=True,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'runtime-package.json'
            path.write_text(json.dumps(dict(signed_apt_upgrade=upgrade)))
            result = summary.render(root, 'a'*40)
            self.assertIn('Signed APT runtime upgrade | Reported by fixture', result)
            self.assertIn('Disposable Debian VM and signing key', result)
            for value in (
                dict(installed_version=upgrade['previous_version']),
                dict(package_sha256='short'),
                dict(unsigned_metadata_rejected=1),
                dict(runtime_stopped_with_stop_latched=False),
            ):
                path.write_text(json.dumps(dict(signed_apt_upgrade=upgrade | value)))
                self.assertIn('Signed APT runtime upgrade | Not established',
                              summary.render(root, 'a'*40))

    def test_website_row_requires_successful_separate_actions_and_browser_evidence(self):
        build = dict(action_id='b'*32, output=dict(
            action_id='b'*32, return_code=0, reason='completed'))
        test = dict(action_id='c'*32, output=dict(
            action_id='c'*32, return_code=0, reason='completed'))
        report = dict(
            action_id='d'*32, changed_page_denied=True, descendants_drained=True,
            website=dict(actions=dict(build=build, test=test), html_sha256='e'*64),
            status=dict(browser=dict(local_pipe=True, renderer_filters_verified=True)),
            screenshot=dict(sha256='f'*64), locator_text='42')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'stock-private-browser.json'
            path.write_text(json.dumps(report))
            result = summary.render(root, 'a'*40)
            self.assertIn('private Chromium verification | Reported by fixture', result)
            self.assertIn('Workspace API verified in private Chromium | Not established', result)
            for changed in (
                report | dict(action_id=build['action_id']),
                report | dict(screenshot={}),
                report | dict(locator_text='waiting'),
                report | dict(status=dict(browser=dict(
                    local_pipe=True, renderer_filters_verified=False))),
            ):
                path.write_text(json.dumps(changed))
                self.assertIn('private Chromium verification | Not established',
                              summary.render(root, 'a'*40))
            build['stdout'] = 'website built\n'
            test['stdout'] = 'website tests passed\n'
            report['website']['api_sha256'] = 'a'*64
            api = dict(action_id='a'*32, socket='private-api.sock', route='/api/value',
                       changed_socket_denied=True,
                       log=dict(metadata=dict(action_id='a'*32, return_code=0, reason='completed'),
                                stdout='workspace API served /api/value\n'))
            report.update(api=api, browser_trace=[dict(test_id='result', text='waiting'),
                                                  dict(click='Verify'),
                                                  dict(test_id='result', text='42')],
                          browser_kernel_limits={'memory.max': '536870912', 'pids.max': '144',
                                                 'cpu.max': '50000 100000'})
            path.write_text(json.dumps(report))
            self.assertIn('Workspace API verified in private Chromium | Reported by fixture',
                          summary.render(root, 'a'*40))
            for changed in (dict(api=api | dict(changed_socket_denied=False)),
                            dict(api=api | dict(action_id=build['action_id'])),
                            dict(browser_trace=report['browser_trace'][1:]),
                            dict(browser_kernel_limits={'pids.max': 'max'})):
                path.write_text(json.dumps(report | changed))
                self.assertIn('Workspace API verified in private Chromium | Not established',
                              summary.render(root, 'a'*40))

    def test_revision_is_not_untrusted_markdown_or_an_approximate_branch_name(self):
        for value in ('main', 'a'*39, 'a'*40+'\nInjected', '<script>'):
            with self.assertRaises(ValueError):
                summary.render(Path('/unused'), value)

    def test_human_result_requires_matching_files_journal_and_window(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            patch = b'--- /dev/null\n+++ b/site.html\n'
            png = b'\x89PNG\r\n\x1a\nimage\n'
            actions = {name: dict(action_id=key*32, stdout=output, output=dict(
                action_id=key*32, return_code=0, reason='completed'))
                for name, key, output in (('build', 'a', 'website built\n'),
                                          ('test', 'b', 'website tests passed\n'))}
            browser = dict(action_id='c'*32, changed_page_denied=True, descendants_drained=True,
                website=dict(actions=actions, html_sha256='d'*64, api_sha256='e'*64),
                status=dict(browser=dict(local_pipe=True, renderer_filters_verified=True)),
                screenshot=dict(sha256='f'*64), locator_text='42',
                api=dict(action_id='d'*32, socket='private-api.sock', route='/api/value',
                    changed_socket_denied=True, log=dict(stdout='workspace API served /api/value\n',
                        metadata=dict(action_id='d'*32, reason='completed', return_code=0))),
                browser_trace=[dict(test_id='result', text='waiting'), dict(click='Verify'),
                               dict(test_id='result', text='42')],
                browser_kernel_limits={'memory.max': '536870912', 'pids.max': '144',
                                       'cpu.max': '50000 100000'})
            report = summary.workspace_app_report(browser, hashlib.sha256(patch).hexdigest())
            preview = hashlib.sha256(report).hexdigest()
            publication = dict(action_id='1'*32, artifact_id='2'*32, sha256=preview,
                native_human_preview_verified=True, path='workspace-app-report.txt',
                workspace_diff_sha256=hashlib.sha256(patch).hexdigest(),
                journal=dict(id='1'*32, task_id='3'*32, state='done', exit_code=0, verified=1))
            window = dict(artifact_id='2'*32, task_id='3'*32, prompt_id='4'*32,
                preview_sha256=preview, screenshot_sha256=hashlib.sha256(png).hexdigest(),
                human_entry_preserved=True, human_focus_preserved=True,
                focused_prompt_window_id=1, focus_scope='human Sway window')
            (root/'workspace-app-report.txt').write_bytes(report)
            (root/'stock-workspace-app.diff').write_bytes(patch)
            (root/'stock-workspace-report-window.png').write_bytes(png)
            (root/'stock-workspace-report-window.json').write_text(json.dumps(window))
            browser['verified_result'] = publication
            browser_path = root/'stock-private-browser.json'
            browser_path.write_text(json.dumps(browser))
            rendered = summary.render(root, 'a'*40)
            self.assertIn('Verified app report in the human prompt | Reported by fixture', rendered)
            self.assertIn('    Build ' + 'a'*32 + ' passed.', rendered)
            self.assertIn('    Browser HTML SHA-256 ' + 'd'*64, rendered)
            self.assertIn('    Workspace API SHA-256 ' + 'e'*64, rendered)
            for key in ('html_sha256', 'api_sha256'):
                changed = browser | dict(website=browser['website'] | {key: '9'*64})
                browser_path.write_text(json.dumps(changed))
                rendered = summary.render(root, 'a'*40)
                self.assertIn('Workspace API verified in private Chromium | Reported by fixture',
                              rendered)
                self.assertNotIn('## Verified workspace app report', rendered)
                del changed['website'][key]
                browser_path.write_text(json.dumps(changed))
                self.assertNotIn('## Verified workspace app report', summary.render(root, 'a'*40))
            actions['build']['action_id'] = actions['build']['output']['action_id'] = '9'*32
            browser_path.write_text(json.dumps(browser))
            rendered = summary.render(root, 'a'*40)
            self.assertIn('Workspace API verified in private Chromium | Reported by fixture',
                          rendered)
            self.assertIn('Verified app report in the human prompt | Not established', rendered)
            self.assertNotIn('## Verified workspace app report', rendered)
            self.assertTrue(summary.workspace_result_reported(root, publication, window))
            for changed in (dict(task_id='5'*32), dict(artifact_id='6'*32),
                            dict(preview_sha256='a'*64), dict(human_focus_preserved=False)):
                self.assertFalse(summary.workspace_result_reported(root, publication,
                                                                  window | changed))
            (root/'stock-workspace-app.diff').write_bytes(b'wrong diff')
            self.assertFalse(summary.workspace_result_reported(root, publication, window))

    def test_writer_and_artifact_search_require_both_positive_and_boundary_evidence(self):
        desktop = dict(native_pam_required=True, writer_edit_independently_verified=True,
                       writer_pdf_independently_verified=True)
        terminal = dict(private_desktop=desktop, actual_task_artifact_search=True,
                        other_task_artifact_search_denied=True)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'broker-service.json'
            path.write_text(json.dumps(dict(terminal_execution=terminal)))
            self.assertEqual(summary.render(root, 'a'*40).count('| Reported by fixture |'), 2)
            del desktop['writer_pdf_independently_verified']
            terminal['other_task_artifact_search_denied'] = False
            path.write_text(json.dumps(dict(terminal_execution=terminal)))
            self.assertNotIn('| Reported by fixture |', summary.render(root, 'a'*40))

    def test_overflow_and_deep_nesting_with_true_flags_do_not_establish_a_journey(self):
        prefix = (b'{"services_inactive_on_install":true,'
                  b'"policy_data_preserved_on_reinstall":true,'
                  b'"package_removed_services_stopped_data_preserved":true,"extra":')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root/'runtime-package.json'
            for extra in (b'1e999', b'-1e999', b'['*10000+b'0'+b']'*10000):
                path.write_bytes(prefix+extra+b'}')
                self.assertIsNone(summary.load(root, path.name)[0])
                self.assertNotIn('| Reported by fixture |', summary.render(root, 'a'*40))
            path.write_bytes(prefix+b'0.5}')
            self.assertIsNotNone(summary.load(root, path.name)[0])
            self.assertEqual(summary.render(root, 'a'*40).count('| Reported by fixture |'), 1)

    def test_explicit_nesting_bound_does_not_depend_on_python_decoder_recursion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'runtime-package.json'
            for depth, accepted in ((summary.MAX_REPORT_DEPTH - 1, True),
                                    (summary.MAX_REPORT_DEPTH, False)):
                path.write_text('{"extra":' + '[' * depth + '0' + ']' * depth + '}')
                value, _ = summary.load(root, path.name)
                self.assertEqual(value is not None, accepted)
