"""Native desktop transport tests, executable on Linux, macOS and Windows."""
import asyncio
import dataclasses
import socket
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_core import Fixture
from core import platform_paths, port_available, socks_connect
from native_transport import NativeTunnelController, prepare_socket_limit


@unittest.skipUnless(sys.platform == 'linux', 'Linux file descriptor limits')
class SocketLimitTests(unittest.TestCase):
    def test_raise_only_soft_limit_and_respect_hard_limit(self):
        import resource
        for hard, expected in ((524288, 4096), (2048, 2048), (resource.RLIM_INFINITY, 4096)):
            with self.subTest(hard=hard), \
                    mock.patch.object(resource, 'getrlimit', return_value=(1024, hard)), \
                    mock.patch.object(resource, 'setrlimit') as change:
                prepare_socket_limit(mock.Mock())
                change.assert_called_once_with(resource.RLIMIT_NOFILE, (expected, hard))

    def test_existing_higher_or_unlimited_soft_limit_is_preserved(self):
        import resource
        for soft in (4096, 65536, resource.RLIM_INFINITY):
            with self.subTest(soft=soft), \
                    mock.patch.object(resource, 'getrlimit', return_value=(soft, resource.RLIM_INFINITY)), \
                    mock.patch.object(resource, 'setrlimit') as change:
                prepare_socket_limit(self.fail)
                change.assert_not_called()

    def test_restricted_desktop_keeps_headroom_for_other_sockets(self):
        import resource
        from vpn_bridge import PacketBridge
        log = mock.Mock()
        with mock.patch.object(resource, 'getrlimit', return_value=(1024, 4096)), \
                mock.patch.object(resource, 'setrlimit', side_effect=PermissionError):
            prepare_socket_limit(log)
            self.assertEqual(PacketBridge().max_clients, 768)
        log.assert_called_once()


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(4)
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.states, self.logs = [], []
        self.controller = None

    def tearDown(self):
        if self.controller:
            self.controller.stop(); self.controller.join(10)
            self.assertFalse(self.controller.is_alive())
        self.fixture.close()
        self.temporary.cleanup()

    def start(self, passwords=None):
        self.settings = self.fixture.settings()
        self.controller = NativeTunnelController(self.settings, passwords or self.fixture.passwords(),
            lambda *value: self.states.append(value), self.logs.append, data_dir=self.directory)
        self.controller.start()

    def wait(self, state, count=1):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if sum(item[0] == state for item in self.states) >= count: return
            if self.states and self.states[-1][0] == 'error' and state != 'error':
                self.fail(str(self.states) + str(self.logs))
            time.sleep(.05)
        self.fail(str(self.states) + str(self.logs))

    def http(self):
        with socks_connect(self.settings.socks_port, '127.0.0.1', self.fixture.http.server_port) as sock:
            sock.sendall(b'GET / HTTP/1.0\r\nHost: local-test\r\n\r\n')
            result = bytearray()
            while part := sock.recv(4096): result.extend(part)
        self.assertIn(b'NESTED_SSH_OK', result)

    def test_four_hops_forward_and_stop_without_processes_or_password_exposure(self):
        self.start(); self.wait('connected'); self.http()
        self.assertEqual(self.fixture.auth_attempts, [1, 1, 1, 1])
        self.assertEqual(len(self.controller.connections), 4)
        for password in self.fixture.raw_passwords:
            self.assertNotIn(password, '\n'.join(self.logs))
            self.assertNotIn(password.encode(), (self.directory/'known_hosts').read_bytes())
        self.controller.stop();self.controller.join(10)
        self.assertTrue(port_available(self.settings.socks_port))
        self.assertFalse(self.controller.connections)

    def test_bad_middle_password_stops_before_later_hops(self):
        key = self.fixture.endpoints()[2].credential_key()
        self.start({**self.fixture.passwords(), key: 'wrong-test-password'})
        self.wait('error')
        self.assertEqual(self.fixture.auth_attempts, [1, 1, 1, 0])

    def test_disconnect_with_active_and_unfinished_proxy_clients(self):
        self.start()
        self.wait('connected')
        port = self.settings.socks_port
        with socks_connect(port, '127.0.0.1', self.fixture.http.server_port) as active, \
                socket.create_connection(('127.0.0.1', port), timeout=3) as idle:
            # Keep one HTTP stream open and another client between SOCKS steps.
            active.sendall(b'GET / HTTP/1.1\r\n')
            idle.sendall(b'\x05\x01\x00')
            self.assertEqual(idle.recv(2), b'\x05\x00')
            self.controller.stop()
            self.controller.join(5)
            self.assertFalse(self.controller.is_alive(), self.states)
            self.assertEqual(self.states[-1][0], 'disconnected')
            self.assertTrue(port_available(port))
            self.assertFalse(self.controller.connections)
            self.assertFalse(self.controller.passwords)

    def test_cleanup_error_finishes_controller_and_releases_ui(self):
        finished = threading.Event()
        self.start()
        self.wait('connected')
        self.controller.on_finished = finished.set
        self.controller.vpn = mock.Mock(
            bridge=mock.Mock(detach=mock.AsyncMock()),
            close=mock.AsyncMock(side_effect=OSError('helper error')))
        self.controller.stop()
        self.controller.join(5)
        self.assertFalse(self.controller.is_alive())
        self.assertTrue(finished.is_set())
        self.assertEqual(self.states[-1][0], 'error')
        self.assertIn('cleanup', self.states[-1][1])
        self.assertFalse(self.controller.passwords)

    def test_initial_timeout_does_not_loop_or_start_device_routing(self):
        settings = dataclasses.replace(self.fixture.settings(), device_vpn=True)
        self.controller = NativeTunnelController(settings, self.fixture.passwords(),
            lambda *value: self.states.append(value), self.logs.append, data_dir=self.directory)
        with mock.patch('asyncssh.connect', new=mock.AsyncMock(side_effect=asyncio.TimeoutError)) as dial, \
                mock.patch('device_vpn.DeviceVPN') as vpn:
            self.controller.start()
            self.controller.join(3)
            self.assertFalse(self.controller.is_alive())
            dial.assert_awaited_once()
            vpn.assert_not_called()
        self.assertEqual([s for s, _ in self.states], ['connecting', 'error'])
        self.assertIn('timed out', self.states[-1][1])
        self.assertFalse(self.controller.passwords)

    def test_intermediate_connection_loss_reconnects_whole_route(self):
        self.start();self.wait('connected')
        connection = self.controller.connections[1]
        self.controller.loop.call_soon_threadsafe(connection.abort)
        self.wait('reconnecting');self.wait('connected', 2);self.http()

    def test_changed_host_key_is_rejected_before_password_authentication(self):
        self.start();self.wait('connected');self.controller.stop();self.controller.join(10)
        async def change_key():
            self.fixture.servers[2].close();await self.fixture.servers[2].wait_closed()
            self.fixture.servers[2] = await self.fixture.make_server(2, self.fixture.ports[2])
        asyncio.run_coroutine_threadsafe(change_key(), self.fixture.loop).result(5)
        before = self.fixture.auth_attempts[2]
        self.states.clear();self.start();self.wait('error')
        self.assertEqual(before, self.fixture.auth_attempts[2])
        self.assertIn('host key', self.states[-1][1])

    def test_platform_locations_are_separate_and_keep_linux_compatibility(self):
        home = Path('/example-home')
        self.assertEqual(platform_paths('linux', home, {})[0],home/'.local/share/company-connect')
        self.assertIn('Application Support', str(platform_paths('darwin',home,{})[0]))
        self.assertIn('CompanyConnect',str(platform_paths('win32',home,{'LOCALAPPDATA':'/example-local'})[0]))

if __name__ == '__main__': unittest.main(verbosity=2)
