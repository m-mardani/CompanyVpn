"""Native desktop transport tests, executable on Linux, macOS and Windows."""
import asyncio
import dataclasses
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_core import Fixture
from core import platform_paths, port_available, socks_connect
from native_transport import NativeTunnelController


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
