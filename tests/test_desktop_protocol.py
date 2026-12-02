import io
import json
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from mano_desktop import accessibility, protocol, session


def configuration():
    return dict(width=1024, height=720, cwd='.', timeout_seconds=90, input_limit_bytes=65536,
                memory_bytes=protocol.MEMORY_MAX, pids=protocol.PIDS_MAX, cpu_percent=50)


class DesktopProtocolTests(unittest.TestCase):
    def test_workspace_api_socket_requires_a_browser_page_and_workspace_basename(self):
        browser = configuration() | {'browser_path': 'index.html'}
        good = browser | {'browser_api_socket': 'demo.sock'}
        self.assertEqual(protocol.opening(good), good)
        for bad in (configuration() | {'browser_api_socket': 'demo.sock'},
                    *(browser | {'browser_api_socket': endpoint} for endpoint in
                      ('/run/demo.sock', 'nested/test.sock', '../demo.sock', '.hidden.sock'))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                protocol.opening(bad)

    def test_workspace_site_only_routes_gets_to_the_approved_page_and_api(self):
        origin = protocol.WORKSPACE_WEB_ORIGIN
        endpoint = Path('/workspace/demo.sock')
        for address, method in ((origin + '/api/value', 'POST'),
                                (origin + '/api/value?q=1', 'GET'),
                                (origin + '/api/%76alue', 'GET'),
                                ('http://elsewhere.invalid/api/value', 'GET')):
            route = Mock(request=SimpleNamespace(url=address, method=method))
            with patch.object(session, 'read_workspace_api') as read:
                session.route_workspace_site(route, protocol=protocol, page=b'page',
                                             endpoint=endpoint)
            route.abort.assert_called_once_with()
            read.assert_not_called()
        route = Mock(request=SimpleNamespace(url=origin + '/api/value', method='GET'))
        with patch.object(session, 'read_workspace_api', return_value=b'{"value":42}\n') as read:
            session.route_workspace_site(route, protocol=protocol, page=b'page', endpoint=endpoint)
        read.assert_called_once_with(protocol, endpoint, '/api/value')
        self.assertEqual(route.fulfill.call_args.kwargs['body'], b'{"value":42}\n')
        self.assertEqual(route.fulfill.call_args.kwargs['status'], 200)

    def test_workspace_api_rejects_wrong_uid_and_truncated_packets(self):
        endpoint = Mock()
        endpoint.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=1001)
        connection = MagicMock()
        api = connection.__enter__.return_value
        api.getsockopt.return_value = struct.pack('3i', 0, 1002, 1002)
        api.recvmsg.return_value = (b'{"value":42}\n', [], session.socket.MSG_TRUNC, None)
        with (patch.object(session.os, 'geteuid', return_value=1001),
              patch.object(session.socket, 'SO_PEERCRED', 17, create=True),
              patch.object(session.socket, 'socket', return_value=connection)):
            with self.assertRaises(PermissionError):
                session.read_workspace_api(protocol, endpoint, '/api/value')
            api.sendall.assert_not_called()
            api.getsockopt.return_value = struct.pack('3i', 0, 1001, 1001)
            with self.assertRaises(ValueError):
                session.read_workspace_api(protocol, endpoint, '/api/value')
            self.assertEqual(json.loads(api.sendall.call_args.args[0]),
                             {'method': 'GET', 'path': '/api/value'})

    def test_opening_cannot_select_host_sockets_commands_or_unbounded_resources(self):
        value = configuration()
        self.assertEqual(protocol.opening(value), value)
        for change in (dict(width=True), dict(height=721), dict(cwd='../human'),
                       dict(memory_bytes=protocol.MEMORY_MAX + 1), dict(pids=97),
                       dict(cpu_percent=51), dict(WAYLAND_DISPLAY='/run/human'),
                       dict(argv=['/bin/sh'])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                protocol.opening(value | change)
        launch = protocol.launch_arguments(value)
        self.assertEqual(launch['argv'][:3], ['/usr/bin/python3', '-I', protocol.WORKER])
        self.assertEqual(json.loads(launch['argv'][3]), value)

    def test_control_coordinates_keys_and_paths_stay_inside_the_declared_session(self):
        for command, args in (
                ('pointer', dict(x=-1, y=0, button='left')),
                ('pointer', dict(x=1024, y=0, button=None)),
                ('key', dict(key='Return', modifiers=['ctrl', 'ctrl'])),
                ('key', dict(key='Return; exec sh', modifiers=[])),
                ('writer', dict(path='/home/human/document.odt')),
                ('writer', dict(path='https://example.org/document.odt')),
                ('writer', dict(path='docs/../document.odt')),
                ('writer', dict(path='docs/document.docm')),
                ('writer', dict(path='document.odt', flags=['--headless'])),
                ('writer_export_pdf', dict(path='../document.pdf')),
                ('writer_export_pdf', dict(path='document.odt')),
                ('writer_export_pdf', dict(path='document.pdf', source='other.odt')),
                ('screenshot', dict(path='/home/human/shot.png')),
                ('screenshot', dict(path='../shot.png')),
                ('screenshot', dict(path='a/../shot.png')),
                ('screenshot', dict(path='.git/shot.png')),
                ('type', dict(text='command\n')),
                ('ipc', dict(command='exec sh'))):
            with self.subTest(command=command, args=args), self.assertRaises(ValueError):
                protocol.control(command, args, width=1024, height=720)
        self.assertEqual(protocol.control('screenshot', dict(path='images/shot.png'),
                                          width=1024, height=720), dict(path='images/shot.png'))
        self.assertEqual(protocol.control('writer', dict(path='docs/report.odt'),
                                          width=1024, height=720), dict(path='docs/report.odt'))

        self.assertEqual(protocol.control('writer_export_pdf', dict(path='docs/report.pdf'),
                                          width=1024, height=720), dict(path='docs/report.pdf'))

    def test_framing_is_complete_bounded_unique_and_round_trips_data(self):
        raw = protocol.request('a'*32, 'type', dict(text='quoted "text" ☃'),
                               width=1024, height=720)
        value = protocol.decode(raw)
        self.assertEqual(value['args']['text'], 'quoted "text" ☃')
        self.assertEqual(raw.count(b'\n'), 1)
        for bad in (raw[:-1], b'{"id":1,"id":2}\n', b'{"value":NaN}\n',
                    b'x'*(protocol.MAX_FRAME+1)):
            with self.assertRaises(ValueError):
                protocol.decode(bad)

    def test_accessibility_snapshot_bounds_untrusted_names_and_tree_size(self):
        child = Mock(name='child')
        child.name = 'entry'
        child.getRoleName.return_value = 'label'
        child.childCount = 0
        root = Mock(name='root')
        root.name = 'desktop'
        root.getRoleName.return_value = 'desktop frame'
        root.childCount = 10000
        root.getChildAtIndex.return_value = child
        registry = Mock()
        registry.getDesktop.return_value = root
        result = accessibility.snapshot(registry)
        self.assertTrue(result['truncated'])
        self.assertEqual(len(result['nodes']), 16)
        self.assertEqual(root.getChildAtIndex.call_count, 15)
        child.name = '😀' * 400
        result = accessibility.snapshot(registry)
        self.assertTrue(result['truncated'])
        self.assertLess(len(result['nodes']), 16)
        self.assertEqual(result['nodes'][-1], dict(name='😀' * 64, role='label'))
        self.assertLess(len(json.dumps(result).encode()), 7000)
        child.queryText.assert_not_called()

    def test_writer_export_kills_converter_process_group_on_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory).resolve()
            document = runtime / 'report.odt'
            document.touch()
            desktop = SimpleNamespace(writer_document=document, runtime=runtime, environment={})
            converter = Mock(pid=1234)
            converter.wait.side_effect = (session.subprocess.TimeoutExpired('libreoffice', 15), -9)
            with (patch.object(session.subprocess, 'Popen', return_value=converter) as launch,
                  patch.object(session.os, 'killpg') as kill,
                  patch.object(session, 'save_artifact') as save):
                with self.assertRaises(session.subprocess.TimeoutExpired):
                    session.Desktop.export_writer_pdf(desktop, 'report.pdf')
                self.assertIs(launch.call_args.kwargs['start_new_session'], True)
                kill.assert_called_once_with(1234, session.signal.SIGKILL)
                self.assertEqual(converter.wait.call_count, 2)
                save.assert_not_called()

    def test_startup_deadline_preserves_phase_in_long_unicode_log(self):
        output = io.BytesIO()
        desktop = SimpleNamespace(startup_step='Chromium page creation',
                                  startup_log=lambda: '😀' * 4096 + 'last line')
        with (patch.object(session.sys, 'stdout', SimpleNamespace(buffer=output)),
              patch.object(session.os, '_exit') as exit_worker):
            session.Desktop.startup_expired(desktop)
        exit_worker.assert_called_once_with(1)
        response = protocol.decode(output.getvalue())
        self.assertEqual(response['error'], 'startup-failed')
        diagnostic = response['result']['diagnostic']
        self.assertTrue(diagnostic.startswith('Startup timed out at Chromium page creation'))
        self.assertTrue(diagnostic.endswith('last line'))

    def test_startup_failure_is_reported_before_browser_cleanup(self):
        output = io.BytesIO()
        worker = Mock()
        worker.start_session.side_effect = RuntimeError('😀' * 4096 + 'renderer failed')

        def verify_report_during_cleanup():
            response = protocol.decode(output.getvalue())
            self.assertEqual(response['id'], '0' * 32)
            self.assertEqual(response['command'], 'ready')
            self.assertEqual(response['error'], 'startup-failed')
            self.assertTrue(response['untrusted'])
            self.assertFalse(response['effect_verified'])
            self.assertTrue(response['result']['diagnostic'].endswith('renderer failed'))

        worker.close.side_effect = verify_report_during_cleanup
        with (patch.object(session, 'require_task_context'),
              patch.object(session, 'wire', return_value=protocol),
              patch.object(session, 'Desktop', return_value=worker),
              patch.object(session.sys, 'argv', ['session.py', json.dumps(configuration())]),
              patch.object(session.sys, 'stdout', SimpleNamespace(buffer=output))):
            self.assertEqual(session.main(), 1)
        worker.close.assert_called_once_with()

    def test_startup_error_keeps_phase_and_cause_with_long_chromium_log(self):
        desktop = SimpleNamespace(start=lambda: None, config={'browser_path': 'index.html'},
                                  startup_step='Chromium page creation',
                                  startup_log=lambda: '😀' * 4096 + 'zygote diagnostic')
        desktop.start_browser = Mock(side_effect=RuntimeError('Target crashed'))
        with self.assertRaises(RuntimeError) as failure:
            session.Desktop.start_session(desktop)
        output = io.BytesIO()
        with patch.object(session.sys, 'stdout', SimpleNamespace(buffer=output)):
            session.report_startup_failure(str(failure.exception))
        diagnostic = protocol.decode(output.getvalue())['result']['diagnostic']
        self.assertTrue(diagnostic.startswith('Chromium page creation: Target crashed'))
        self.assertTrue(diagnostic.endswith('zygote diagnostic'))

    def test_browser_diagnostics_do_not_contaminate_worker_frames(self):
        child = """
import os
import sys
from pathlib import Path
from unittest.mock import Mock, patch
from mano_desktop import protocol, session

worker = Mock(runtime=Path(sys.argv.pop(1)))

def fail_startup():
    os.write(2, b'Chromium stderr diagnostic\\n')
    raise RuntimeError('renderer failed')

worker.start_session.side_effect = fail_startup
with (patch.object(session, 'require_task_context'),
      patch.object(session, 'wire', return_value=protocol),
      patch.object(session, 'Desktop', return_value=worker)):
    raise SystemExit(session.main())
"""
        with tempfile.TemporaryDirectory() as directory:
            config = configuration() | {'browser_path': 'index.html'}
            output = subprocess.run([sys.executable, '-c', child, directory, json.dumps(config)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
            self.assertEqual(output.returncode, 1, output.stdout)
            self.assertEqual((Path(directory) / 'browser-stderr.log').read_bytes(),
                             b'Chromium stderr diagnostic\n')
        response = protocol.decode(output.stdout)
        self.assertEqual(response['command'], 'ready')
        self.assertEqual(response['error'], 'startup-failed')
        self.assertEqual(response['result']['diagnostic'], 'renderer failed')

    def test_worker_requires_bubblewrap_private_devpts_mapping(self):
        status = 'NoNewPrivs: 1\nSeccomp: 2\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\n'
        files = {'status': status, 'uid_map': '1004 0 1\n', 'gid_map': '1005 0 1\n'}

        def read(path):
            return files[path.name]

        with (patch.object(session.sys, 'platform', 'linux'),
              patch.object(session.os, 'geteuid', return_value=1004),
              patch.object(session.os, 'getegid', return_value=1005),
              patch.object(session.Path, 'read_text', autospec=True, side_effect=read),
              patch.object(session.Path, 'lstat', return_value=SimpleNamespace(
                  st_mode=session.stat.S_IFREG | 0o555, st_uid=65534))):
            session.require_task_context()
            for mapping in ('0 0 4294967295\n', '1004 0 2\n', '1004 1004 1\n',
                            '1004 0 1\n1005 1 1\n'):
                files['uid_map'] = mapping
                with self.subTest(mapping=mapping), self.assertRaisesRegex(
                        PermissionError, 'uid_map'):
                    session.require_task_context()

    def test_mac_worker_refuses_before_configuration_reads_or_process_creation(self):
        with (patch.object(session.sys, 'platform', 'darwin'),
              patch.object(session, 'wire') as wire,
              patch.object(session.tempfile, 'TemporaryDirectory') as temporary,
              patch.object(session.subprocess, 'Popen') as process):
            with self.assertRaises(PermissionError):
                session.Desktop(configuration())
            wire.assert_not_called()
            temporary.assert_not_called()
            process.assert_not_called()
