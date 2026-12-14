"""Real OpenSSH through disposable local SSH routes. Never production servers."""
import asyncio
import dataclasses
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import asyncssh


def example_settings():
    return core.Settings(servers=(core.Endpoint('192.0.2.10', 22, 'demo', 'Example jump'),
                                  core.Endpoint('198.51.100.20', 2222, 'operator', 'Example gateway')))


class HTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        body = b'<html><body>NESTED_SSH_OK</body></html>'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class TestServer(asyncssh.SSHServer):
    def __init__(self, owner, index):
        self.owner, self.index = owner, index

    def connection_made(self, connection):
        self.owner.connections.append(connection)

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self.owner.auth_attempts[self.index] += 1
        return username == f'user{self.index}' and password == self.owner.raw_passwords[self.index]

    def connection_requested(self, dest_host, dest_port, *_):
        self.owner.forwards[self.index].append((dest_host, dest_port))
        target = self.owner.ports[self.index + 1] if self.index + 1 < self.owner.count else self.owner.http.server_port
        return dest_host == '127.0.0.1' and dest_port == target

    def session_requested(self):
        self.owner.sessions += 1
        return False


class Fixture:
    def __init__(self, count=2):
        self.count = count
        self.raw_passwords = [f'local-test-password-{i}-only' for i in range(count)]
        self.auth_attempts = [0] * count
        self.forwards = [[] for _ in range(count)]
        self.connections = []
        self.sessions = 0
        self.http = ThreadingHTTPServer(('127.0.0.1', 0), HTTPHandler)
        self.http.requests = 0
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.servers = [None] * count
        self.ports = [0] * count
        asyncio.run_coroutine_threadsafe(self.start(), self.loop).result(10)

    async def make_server(self, index, port=0):
        return await asyncssh.create_server(lambda: TestServer(self, index), '127.0.0.1', port,
            server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')], password_auth=True, kbdint_auth=False)

    async def start(self):
        for index in reversed(range(self.count)):
            self.servers[index] = await self.make_server(index)
            self.ports[index] = self.servers[index].get_port()

    def endpoints(self):
        return tuple(core.Endpoint('127.0.0.1', self.ports[i], f'user{i}', f'Test server {i + 1}') for i in range(self.count))

    def passwords(self):
        return {server.credential_key(): self.raw_passwords[i] for i, server in enumerate(self.endpoints())}

    def settings(self):
        url = f'http://127.0.0.1:{self.http.server_port}/'
        return core.Settings(servers=self.endpoints(), socks_port=core.free_port(), keycloak_url=url, swagger_url=url,
                             reconnect=True, auto_browser=False, remember_passwords=False, device_vpn=False)

    def close(self):
        async def shutdown():
            for connection in self.connections:
                connection.close()
            for server in self.servers:
                server.close()
                await server.wait_closed()
            await asyncio.gather(*(connection.wait_closed() for connection in self.connections), return_exceptions=True)
        asyncio.run_coroutine_threadsafe(shutdown(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(3)
        self.loop.close()
        self.http.shutdown()
        self.http.server_close()


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.temporary = tempfile.TemporaryDirectory(prefix='company-connect-test-')
        self.directory = Path(self.temporary.name)
        self.states, self.logs = [], []
        self.controller = None

    def tearDown(self):
        if self.controller:
            self.controller.stop()
            self.controller.join(10)
            self.assertFalse(self.controller.is_alive())
        self.fixture.close()
        self.temporary.cleanup()

    def route_length(self, count):
        self.fixture.close()
        self.fixture = Fixture(count)

    def start_controller(self, settings=None, passwords=None):
        self.settings = settings or self.fixture.settings()
        self.controller = core.TunnelController(self.settings, passwords or self.fixture.passwords(),
            lambda *value: self.states.append(value), self.logs.append, data_dir=self.directory)
        self.controller.start()

    def wait_state(self, state, count=1, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if sum(value[0] == state for value in self.states) >= count:
                return
            if self.states and self.states[-1][0] == 'error' and state != 'error':
                self.fail(str(self.states) + str(self.logs))
            time.sleep(.05)
        self.fail(f'Missing state {state}: {self.states} {self.logs}')

    def request_target(self):
        with core.socks_connect(self.settings.socks_port, '127.0.0.1', self.fixture.http.server_port) as connection:
            connection.sendall(b'GET / HTTP/1.0\r\nHost: company-test\r\n\r\n')
            response = bytearray()
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
        self.assertIn(b'NESTED_SSH_OK', response)

    def assert_clean_stop(self):
        processes = list(self.controller.processes)
        local_ports = []
        for process in processes:
            args = process.args
            if '-L' in args:
                local_ports.append(int(args[args.index('-L') + 1].split(':')[1]))
        socket_path = self.controller.broker.path
        self.controller.stop()
        self.controller.join(10)
        self.assertFalse(self.controller.is_alive())
        self.assertTrue(all(p.poll() is not None for p in processes))
        self.assertFalse(socket_path.exists())
        for port in local_ports + [self.settings.socks_port]:
            self.assertTrue(core.port_available(port))
        self.assertEqual(self.states[-1][0], 'disconnected')

    def test_real_two_hop_password_auth_socks_and_clean_disconnect(self):
        self.start_controller()
        self.wait_state('connected')
        self.request_target()
        self.assertIn(('127.0.0.1', self.fixture.ports[1]), self.fixture.forwards[0])
        self.assertNotIn(('127.0.0.1', self.fixture.http.server_port), self.fixture.forwards[0])
        self.assertIn(('127.0.0.1', self.fixture.http.server_port), self.fixture.forwards[1])
        self.assertEqual(self.fixture.sessions, 0)
        for password in self.fixture.raw_passwords:
            self.assertNotIn(password, '\n'.join(self.logs))
            for process in self.controller.processes:
                self.assertNotIn(password, repr(process.args))
            for path in self.directory.rglob('*'):
                if path.is_file():
                    self.assertNotIn(password.encode(), path.read_bytes())
        self.assert_clean_stop()

    def test_single_server_route_uses_direct_ssh_and_socks(self):
        self.route_length(1)
        self.start_controller()
        self.wait_state('connected')
        self.assertEqual(len(self.controller.processes), 1)
        self.request_target()
        self.assert_clean_stop()

    def test_four_server_route_reaches_http_in_exact_order_and_cleans_every_listener(self):
        self.route_length(4)
        self.start_controller()
        self.wait_state('connected')
        self.request_target()
        self.assertEqual(len(self.controller.processes), 4)
        self.assertEqual(self.fixture.auth_attempts, [1, 1, 1, 1])
        for index in range(3):
            self.assertIn(('127.0.0.1', self.fixture.ports[index + 1]), self.fixture.forwards[index])
            self.assertNotIn(('127.0.0.1', self.fixture.http.server_port), self.fixture.forwards[index])
        self.assertIn(('127.0.0.1', self.fixture.http.server_port), self.fixture.forwards[3])
        self.assertEqual(self.fixture.sessions, 0)
        self.assert_clean_stop()

    def test_wrong_first_password_stops_without_retries_or_gateway_login(self):
        key = self.fixture.endpoints()[0].credential_key()
        self.start_controller(passwords={**self.fixture.passwords(), key: 'wrong-test-password'})
        self.wait_state('error')
        self.controller.join(5)
        self.assertEqual(self.fixture.auth_attempts, [1, 0])
        self.assertFalse(self.controller.processes)

    def test_wrong_second_password_closes_first_tunnel_without_retrying_credentials(self):
        key = self.fixture.endpoints()[1].credential_key()
        self.start_controller(passwords={**self.fixture.passwords(), key: 'wrong-test-password'})
        self.wait_state('error')
        self.controller.join(5)
        self.assertEqual(self.fixture.auth_attempts, [1, 1])
        self.assertFalse(self.controller.processes)
        self.assertTrue(core.port_available(self.settings.socks_port))

    def test_wrong_third_password_stops_four_server_route_before_last_login(self):
        self.route_length(4)
        key = self.fixture.endpoints()[2].credential_key()
        self.start_controller(passwords={**self.fixture.passwords(), key: 'wrong-third-password'})
        self.wait_state('error')
        self.controller.join(5)
        self.assertEqual(self.fixture.auth_attempts, [1, 1, 1, 0])
        self.assertIn('server 3', self.states[-1][1])
        self.assertFalse(self.controller.processes)

    def test_intermediate_failure_reconnects_entire_four_server_route(self):
        self.route_length(4)
        self.start_controller()
        self.wait_state('connected')
        self.controller.processes[1].terminate()
        self.wait_state('reconnecting')
        self.wait_state('connected', count=2)
        self.request_target()
        self.assertTrue(all(attempts == 2 for attempts in self.fixture.auth_attempts))
        self.assert_clean_stop()

    def test_tunnel_reconnects_after_jump_process_dies(self):
        self.start_controller()
        self.wait_state('connected')
        self.controller.processes[0].terminate()
        self.wait_state('reconnecting')
        self.wait_state('connected', count=2)
        self.request_target()

    def test_occupied_local_port_does_not_attempt_either_server(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            settings = dataclasses.replace(self.fixture.settings(), socks_port=occupied.getsockname()[1])
            self.start_controller(settings=settings)
            self.wait_state('error')
            self.assertEqual(self.fixture.auth_attempts, [0, 0])

    def test_initial_ssh_refusal_returns_control_without_retrying(self):
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            server = dataclasses.replace(self.fixture.endpoints()[0], port=unused.getsockname()[1])
            settings = dataclasses.replace(self.fixture.settings(), servers=(server,))
            self.start_controller(settings=settings, passwords={server.credential_key(): 'fixture-only'})
            self.controller.join(5)
            self.assertFalse(self.controller.is_alive())
            self.assertEqual([state for state, _ in self.states], ['connecting', 'error'])
            self.assertIn('refused', self.states[-1][1].lower())

    def test_real_chrome_uses_tunnel_and_never_falls_back_to_direct_when_off(self):
        self.start_controller()
        self.wait_state('connected')
        command = core.browser_command(self.settings, self.settings.keycloak_url, self.directory / 'chrome-on')
        command[-2:-2] = ['--headless=new', '--disable-gpu', '--disable-dev-shm-usage', '--dump-dom']
        result = subprocess.run(command, capture_output=True, timeout=35)
        self.assertEqual(result.returncode, 0, result.stderr[-1000:])
        self.assertIn(b'NESTED_SSH_OK', result.stdout)
        self.controller.stop()
        self.controller.join(8)
        requests_before = self.fixture.http.requests
        command = core.browser_command(self.settings, self.settings.keycloak_url, self.directory / 'chrome-off')
        command[-2:-2] = ['--headless=new', '--disable-gpu', '--disable-dev-shm-usage', '--dump-dom']
        result = subprocess.run(command, capture_output=True, timeout=35)
        self.assertNotIn(b'NESTED_SSH_OK', result.stdout)
        self.assertIn(b'ERR_PROXY_CONNECTION_FAILED', result.stdout + result.stderr)
        self.assertEqual(self.fixture.http.requests, requests_before)

    def test_changed_legacy_gateway_key_rejected_before_password_auth(self):
        self.start_controller()
        self.wait_state('connected')
        self.controller.stop()
        self.controller.join(8)
        server = self.fixture.endpoints()[1]
        known = self.directory / 'known_hosts'
        canonical = f'company-server-{server.host}-{server.port}'
        legacy = f'company-gateway-{server.host}-{server.port}'
        known.write_text(known.read_text().replace(canonical, legacy))
        async def change_key():
            self.fixture.servers[1].close()
            await self.fixture.servers[1].wait_closed()
            self.fixture.servers[1] = await self.fixture.make_server(1, self.fixture.ports[1])
        asyncio.run_coroutine_threadsafe(change_key(), self.fixture.loop).result(5)
        attempts_before = self.fixture.auth_attempts[1]
        self.states.clear()
        self.start_controller(settings=self.settings)
        self.wait_state('error')
        self.assertEqual(self.fixture.auth_attempts[1], attempts_before)
        self.assertIn('host key', self.states[-1][1])


class StorageAndSecurityTests(unittest.TestCase):
    def test_settings_are_private_atomic_and_do_not_contain_passwords(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'config/settings.json'
            settings = example_settings()
            core.save_settings(settings, path)
            self.assertEqual(core.load_settings(path), settings)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('password', path.read_text().replace('remember_passwords', ''))
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_old_settings_load_and_save_as_server_list_with_original_backup(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'settings.json'
            old = {'jump': {'host': '127.0.0.1', 'port': 2201, 'user': 'first'},
                   'gateway': {'host': '127.0.0.2', 'port': 2202, 'user': 'second'}, 'socks_port': 1089,
                   'keycloak_url': 'https://internal.example/admin/', 'swagger_url': 'http://internal.example/api/'}
            original = json.dumps(old)
            path.write_text(original)
            loaded = core.load_settings(path)
            self.assertEqual([server.port for server in loaded.servers], [2201, 2202])
            self.assertEqual(loaded.socks_port, 1089)
            core.save_settings(loaded, path)
            self.assertEqual(core.load_settings(path), loaded)
            self.assertEqual(path.with_name('settings.v1.backup.json').read_text(), original)
            core.save_settings(dataclasses.replace(loaded, socks_port=1090), path)
            self.assertEqual(path.with_name('settings.v1.backup.json').read_text(), original)

    def test_invalid_hosts_usernames_urls_and_ports_are_rejected(self):
        values = [dataclasses.replace(example_settings(), servers=()),
                  dataclasses.replace(example_settings(), servers=(core.Endpoint('-oProxyCommand=bad', 22, 'demo'),)),
                  dataclasses.replace(example_settings(), servers=(core.Endpoint('127.0.0.1', 22, 'demo;id'),)),
                  dataclasses.replace(example_settings(), socks_port=80),
                  dataclasses.replace(example_settings(), keycloak_url='file:///etc/passwd'),
                  dataclasses.replace(example_settings(), keycloak_url='https://user:pass@example.com/')]
        for value in values:
            with self.assertRaises(ValueError):
                value.validate()

    def test_real_keyring_migrates_legacy_passwords_and_binds_them_after_add_reorder_rename(self):
        import gi
        gi.require_version('Secret', '1')
        from gi.repository import Secret
        vault = core.SecretVault()
        vault.schema = Secret.Schema.new('ir.companyconnect.Tests' + uuid.uuid4().hex, Secret.SchemaFlags.NONE,
                                        {'profile': Secret.SchemaAttributeType.STRING})
        settings = example_settings()
        # A v1-format fixture using documentation-only addresses, never user data.
        import hashlib
        legacy = [{'host': '192.0.2.10', 'port': 22, 'user': 'demo'},
                  {'host': '198.51.100.20', 'port': 2222, 'user': 'operator'}]
        legacy_hash = hashlib.sha256(json.dumps(legacy, sort_keys=True).encode()).hexdigest()
        old = json.dumps({'endpoint_hash': legacy_hash, 'jump': 'dummy-first', 'gateway': 'dummy-second'})
        try:
            Secret.password_store_sync(vault.schema, {'profile': 'default'}, Secret.COLLECTION_DEFAULT,
                                       'Company Connect disposable migration test', old, None)
            loaded = vault.load(settings)
            self.assertEqual(list(loaded.values()), ['dummy-first', 'dummy-second'])
            third = core.Endpoint('127.0.0.3', 22, 'third', 'Third')
            extended = dataclasses.replace(settings, servers=(*settings.servers, third))
            vault.save(extended, {**loaded, third.credential_key(): 'dummy-third'})
            reordered = dataclasses.replace(settings, servers=(third, *reversed(settings.servers)))
            self.assertEqual(vault.load(reordered), {third.credential_key(): 'dummy-third', **loaded})
            renamed = dataclasses.replace(third, name='Renamed gateway')
            self.assertEqual(vault.load(dataclasses.replace(settings, servers=(renamed,))), {third.credential_key(): 'dummy-third'})
            changed_user = dataclasses.replace(third, user='different-user')
            self.assertEqual(vault.load(dataclasses.replace(settings, servers=(changed_user,))), {})
            # Saving a shorter route keeps other remembered hosts available in the keyring.
            vault.save(dataclasses.replace(settings, servers=(third,)), {third.credential_key(): 'dummy-third-new'})
            self.assertEqual(vault.load(settings), loaded)
        finally:
            vault.clear()
        self.assertEqual(vault.load(settings), {})

    def test_askpass_rejects_bad_token_and_separates_hop_passwords(self):
        broker = core.AskpassBroker({'0': 'dummy-first', '3': 'dummy-fourth'})
        try:
            for stage, expected in [('0', 'dummy-first'), ('3', 'dummy-fourth')]:
                result = subprocess.run([str(core.APP_DIR / 'askpass.py'), 'Password:'], env=broker.environment(stage), capture_output=True, text=True, timeout=5)
                self.assertEqual(result.stdout.strip(), expected)
            env = broker.environment('0')
            env['COMPANY_CONNECT_TOKEN'] = 'wrong-token'
            result = subprocess.run([str(core.APP_DIR / 'askpass.py'), 'Password:'], env=env, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, '')
            result = subprocess.run([str(core.APP_DIR / 'askpass.py'), 'Verification code:'], env=broker.environment('0'), capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
        finally:
            broker.close()

    def test_guard_closes_child_when_owner_process_exits(self):
        script = """import subprocess,sys,time,os
p=subprocess.Popen([sys.executable,sys.argv[1],str(os.getpid()),'/usr/bin/sleep','60'])
print(p.pid,flush=True)
time.sleep(.4)
"""
        result = subprocess.run([sys.executable, '-c', script, str(core.APP_DIR / 'ssh_guard.py')], capture_output=True, text=True, timeout=4)
        pid = int(result.stdout.strip())
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            try:
                state = Path(f'/proc/{pid}/stat').read_text().split()[2]
            except OSError:
                return
            if state == 'Z':
                return
            time.sleep(.05)
        self.fail('Orphan guard child is still running')


if __name__ == '__main__':
    unittest.main(verbosity=2)
