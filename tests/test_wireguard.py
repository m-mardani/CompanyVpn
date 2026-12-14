"""WireGuard UI, import, transaction and transport tests. No real credentials or endpoints."""
import asyncio
import base64
from contextlib import ExitStack
import dataclasses
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
import asyncssh
from PySide6 import QtWidgets
import app
import core
import wireguard as wg
from test_ui import wait

PRIVATE = base64.b64encode(b'x' * 32).decode()
PUBLIC = wg.public_key(base64.b64encode(b'y' * 32).decode())
HOST = '192.0.2.11'
DNS = '198.51.100.53'
PROBE = 'egress.example.test'
CONFIG = f'''[Interface]
PrivateKey = {PRIVATE}
Address = 10.78.0.2/32
DNS = {DNS}
[Peer]
PublicKey = {PUBLIC}
Endpoint = {HOST}:51820
AllowedIPs = 0.0.0.0/0
'''
PROFILE = wg.parse_config(CONFIG, PROBE)
SETUP = wg.Setup(core.Endpoint(HOST, 22, 'tester'), 'fixture-only', dns=DNS, probe=PROBE)
PLAN = dict(action='install', public='', missing=['wireguard-tools=1.0'], device='uplink0',
            interfaces=[], client='10.78.0.2', forward='0', snapshot='a'*64)


class ImportTest(unittest.TestCase):
    def test_migration_and_secret_free_save(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / 'settings.json'
            original = json.dumps(dict(jump=dict(host=HOST, port=2222, user='test'),
                                       gateway=dict(host='192.0.2.12', port=22, user='test')))
            path.write_text(original)
            old = core.load_settings(path)
            self.assertEqual(old.transport, 'ssh')
            self.assertFalse(old.wg_kill)
            new = dataclasses.replace(old, transport='wireguard', wg_kill=True)
            core.save_settings(new, path)
            self.assertEqual(core.load_settings(path), new)
            self.assertEqual(new.servers, old.servers)
            self.assertEqual(new.profile_key(), old.profile_key())
            self.assertEqual((path.parent / 'settings.v1.backup.json').read_text(), original)
            self.assertNotIn(PRIVATE, path.read_text())
            self.assertNotIn(PRIVATE, repr(PROFILE))
            self.assertNotIn(SETUP.password, repr(SETUP))

    def test_reject_hooks_split_routes_duplicates_invalid_values(self):
        for bad in (CONFIG + 'PostUp=echo bad', CONFIG + 'Include=x', CONFIG + '[Peer]',
                    CONFIG + 'Endpoint=192.0.2.1:22', CONFIG.replace('0.0.0.0/0', '10.0.0.0/8'),
                    CONFIG.replace('51820', '65536'), CONFIG.replace(HOST, DNS),
                    CONFIG.replace(PRIVATE, 'bad'), CONFIG.replace(HOST, '127.0.0.1'),
                    CONFIG.replace(HOST, 'x;false'), CONFIG + '\0'):
            with self.assertRaises(wg.Invalid) as error:
                wg.parse_config(bad, PROBE)
            self.assertNotIn(PRIVATE, str(error.exception))

    def test_setup_rejects_invalid_user_values(self):
        for bad in (dict(password='x\nx'), dict(port=True), dict(subnet='192.0.2.0/24'),
                    dict(dns='10.78.0.1'), dict(dns='::1'), dict(probe='x.test/path'),
                    dict(expected='x'), dict(subnet='10.0.0.1/24')):
            with self.assertRaises(ValueError):
                dataclasses.replace(SETUP, **bad).validate()

    def test_native_browser_has_no_socks_dependency(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.object(core, 'find_browser', return_value='fixture'):
            args = core.browser_command(core.Settings(transport='wireguard'), 'https://example.test', home)
            self.assertIn('--no-proxy-server', args)
            self.assertNotIn('socks', ' '.join(args))


class ButtonTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        patch = self.stack.enter_context
        self.support = patch(mock.patch.object(wg, 'ubuntu', return_value=True))
        self.trust = patch(mock.patch.object(app, 'SecretVault'))
        self.trust.return_value.load.return_value = {}
        self.settings = patch(mock.patch.object(app, 'load_settings', return_value=core.Settings()))
        self.saved = patch(mock.patch.object(app, 'save_settings'))
        self.errors = mock.Mock()
        patch(mock.patch.object(app.MainWindow, 'show_error', lambda _, msg: self.errors(msg)))
        self.ssh = patch(mock.patch.object(app, 'TunnelController'))
        self.management = patch(mock.patch.object(wg, 'Management'))
        self.keyring = patch(mock.patch.object(wg, 'keyring_access', return_value=None))
        self.launch = patch(mock.patch.object(wg, 'launch', side_effect=wg.Failure('fixture stop')))

    def window(self, resume=False):
        win = app.MainWindow(resume=resume)
        self.addCleanup(win.close)
        win.show()
        wait(lambda: not win.loading)
        return win

    def test_visible_only_on_supported_desktop_and_reject_multihop(self):
        self.support.return_value = False
        self.assertFalse(hasattr(self.window(), 'install_wg'))
        self.support.return_value = True
        win = self.window()
        self.assertTrue(win.install_wg.isVisible())
        self.assertEqual(win.install_wg.text(), 'Install WireGuard on server')
        self.assertIsNot(win.install_wg, win.toggle)
        win.add_button.click()
        win.install_wg.click()
        self.assertIn('Multi-hop', self.errors.call_args.args[0])
        self.management.assert_not_called()

    def test_import_blank_ssh_and_connect_never_provision(self):
        win = self.window()
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / 'client.conf'
            path.write_text(CONFIG)
            with mock.patch.object(QtWidgets.QFileDialog, 'getOpenFileName', return_value=(str(path), '')), \
                    mock.patch.object(win, 'wireguard_options', return_value=dict(probe=PROBE, expected='')):
                win.import_wg.click()
                wait(lambda: not win.saving)
        self.assertTrue(win.using_wireguard())
        self.assertEqual(self.keyring.call_args.args[0], PROFILE)
        win.save_button.click()
        wait(lambda: not win.saving)
        self.trust.return_value.save.assert_not_called()
        self.trust.return_value.clear.assert_not_called()
        self.assertEqual(self.saved.call_args.args[0].transport, 'wireguard')
        self.keyring.return_value = PROFILE
        win.toggle.click()
        wait(lambda: win.controller is None)
        self.launch.assert_awaited_once()
        self.management.assert_not_called()
        self.ssh.assert_not_called()
        self.assertNotIn(PRIVATE, win.log_view.toPlainText())

    def test_resume_without_profile_offers_setup_never_installs(self):
        self.settings.return_value = core.Settings(transport='wireguard')
        win = self.window(resume=True)
        wait(lambda: win.current_state == 'error' and win.controller is None)
        self.assertIn('Import', win.status_message)
        self.trust.assert_not_called()
        self.management.assert_not_called()
        self.launch.assert_not_called()

    def test_switch_back_to_ssh_loads_saved_password_without_changing_it(self):
        self.settings.return_value = core.Settings(servers=(SETUP.endpoint,), transport='wireguard')
        self.trust.return_value.load.return_value = {SETUP.endpoint.credential_key(): SETUP.password}
        win = self.window()
        self.trust.assert_not_called()
        win.transport.setCurrentIndex(0)
        wait(lambda: not win.loading)
        self.assertEqual(win.server_cards[0].password.text(), SETUP.password)
        self.assertEqual(win.collect().transport, 'ssh')
        self.trust.return_value.save.assert_not_called()
        self.trust.return_value.clear.assert_not_called()
        self.management.assert_not_called()
        self.launch.assert_not_called()

    def test_install_button_preflight_and_default_cancel(self):
        self.settings.return_value = core.Settings(servers=(SETUP.endpoint,))
        win = self.window()
        win.server_cards[0].password.setText(SETUP.password)
        manager = self.management.return_value
        manager.ip = HOST
        manager.call = mock.AsyncMock(return_value=PLAN)
        seen = []
        def cancel(dialog):
            seen.append((dialog.text(), dialog.defaultButton().text()))
            dialog.defaultButton().click()
        with mock.patch.object(win, 'wireguard_options', return_value=dict(dns=DNS, probe=PROBE)), \
                mock.patch.object(QtWidgets.QMessageBox, 'exec', cancel):
            win.install_wg.click()
            wait(lambda: win.controller is None)
        self.assertEqual(len(seen), 1)
        details, default = seen[0]
        self.assertIn('Cancel', default)
        for item in (HOST, '51820', 'wireguard-tools', 'forward', 'masquerade', PROBE):
            self.assertIn(item, details)
        self.assertNotIn(SETUP.password, details)
        self.assertEqual([c.args[0] for c in manager.call.await_args_list], ['inspect'])
        self.launch.assert_not_called()


class ManagementSSHTest(unittest.IsolatedAsyncioTestCase):
    """The SSH server collects the request as inert text and never runs it."""
    async def asyncSetUp(self):
        self.attempts = 0
        self.commands = []
        self.fail_at = False
        owner = self
        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                owner.attempts += 1
                return username == 'tester' and password == SETUP.password

        async def process(channel):
            self.commands.append((channel.command, await channel.stdin.read()))
            if self.fail_at:
                channel.stderr.write('ignored sensitive diagnostic')
                channel.exit(1)
            else:
                channel.stdout.write(json.dumps({'result': PLAN}))
                channel.exit(0)

        self.key = asyncssh.generate_private_key('ssh-ed25519')
        server = await asyncssh.create_server(Server, '127.0.0.1', 0, server_host_keys=[self.key],
                                              process_factory=process, kbdint_auth=False)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        patch = ExitStack()
        self.addCleanup(patch.close)
        patch.enter_context(mock.patch.object(core, 'DATA_DIR', Path(home.name)))
        self.path = Path(home.name) / 'known_hosts'
        self.endpoint = core.Endpoint('127.0.0.1', server.get_port(), 'tester')
        self.setup = dataclasses.replace(SETUP, endpoint=self.endpoint)
        self.alias = core.host_key_alias(self.endpoint, self.path)
        # Allow only the loopback fixture as management peer in this test.
        real = wg.address
        patch.enter_context(mock.patch.object(wg, 'address', lambda v, f: v if v == '127.0.0.1' else real(v, f)))

    def pin(self, key):
        self.path.write_text(self.alias + ' ' + key.export_public_key().decode())

    async def test_unknown_changed_and_revoked_host_before_auth(self):
        for pin in (None, asyncssh.generate_private_key('ssh-ed25519'), self.key):
            if pin:
                self.pin(pin)
            if pin is self.key:
                self.path.write_text(self.path.read_text() + '@revoked ' + self.path.read_text())
            with self.assertRaisesRegex(wg.Failure, 'host key'):
                await wg.Management(self.setup).call('inspect')
        self.assertEqual(self.attempts, 0)
        self.assertFalse(self.commands)

    async def test_bad_password_and_denied_privilege(self):
        self.pin(self.key)
        with self.assertRaisesRegex(wg.Failure, 'password'):
            await wg.Management(dataclasses.replace(self.setup, password='wrong-fixture')).call('inspect')
        self.assertFalse(self.commands)
        self.fail_at = True
        with self.assertRaisesRegex(wg.Failure, 'sudo') as error:
            await wg.Management(self.setup).call('inspect')
        self.assertNotIn('sensitive', str(error.exception))
        self.assertEqual(len(self.commands), 1)

    async def test_each_request_reauthenticates_and_uses_fixed_command(self):
        self.pin(self.key)
        manager = wg.Management(self.setup)
        for action in ('inspect', 'commit'):
            self.assertEqual(await manager.call(action), PLAN)
        self.assertEqual(self.attempts, 2)
        self.assertEqual(self.commands[0][0], self.commands[1][0])
        self.assertIn('sudo -n', self.commands[0][0])
        self.assertNotIn(SETUP.password, repr(self.commands))
        self.assertNotIn(PRIVATE, repr(self.commands))
        self.assertIn("'action': 'commit'", self.commands[1][1])


class ProvisionTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.actions, self.store = [], {}
        self.action, self.fail_at = 'install', ''
        self.rollback = {'rolled_back': True}
        self.review = mock.AsyncMock(return_value=True)
        self.worker = wg.Controller(core.Settings(), mock.Mock(), mock.Mock(), mock.Mock(),
                                    setup=SETUP, review=self.review)
        stack = ExitStack()
        self.addCleanup(stack.close)
        manager = stack.enter_context(mock.patch.object(wg, 'Management')).return_value
        manager.ip = HOST
        manager.call = mock.AsyncMock(side_effect=self.call)
        self.worker.tunnel = mock.AsyncMock(side_effect=self.tunnel)
        stack.enter_context(mock.patch.object(wg, 'vault', side_effect=self.vault))

    def vault(self, profile=None, slot='active'):
        if profile is None:
            return self.store.get(slot)
        if profile is wg.DELETE:
            self.assertNotEqual(slot, 'active')
            self.store.pop(slot, None)
            return
        if self.fail_at == 'vault':
            raise wg.Failure('vault')
        self.store[slot] = profile

    def tunnel(self, profile, once):
        self.actions.append('verify')
        self.assertTrue(once)
        if self.fail_at == 'verify':
            raise wg.Failure('failed')

    def call(self, action, **data):
        self.actions.append(action)
        if action == self.fail_at:
            raise wg.Failure('failed')
        if action == 'inspect':
            if self.action == 'reuse':
                self.assertEqual(data['peer'], wg.public_key(self.store['active'].config['private']))
            return dict(PLAN, action=self.action, public='' if self.action == 'install' else PUBLIC)
        if action == 'apply':
            self.assertTrue(self.review.await_count)
            return {'public': PUBLIC}
        if action == 'commit':
            return {'committed': True}
        if action == 'rollback':
            return self.rollback

    async def test_idempotence_and_enrollment_review(self):
        await self.worker.provision()
        self.assertEqual(self.actions, ['inspect', 'apply', 'verify', 'commit'])
        first = self.store['active']
        self.action = 'reuse'
        self.actions.clear()
        await self.worker.provision()
        self.assertEqual(self.store['active'], first)
        self.assertEqual(self.actions, ['inspect', 'verify'])
        self.actions.clear()
        self.store.clear()
        self.action = 'enroll'
        self.review.return_value = False
        await self.worker.provision()
        self.assertEqual(self.actions, ['inspect'])
        self.assertIn('Enroll', self.review.await_args.args[0])
        self.assertFalse(self.store)

    async def test_rollback_at_each_failure_and_no_active_profile(self):
        for stage in ('inspect', 'apply', 'verify', 'vault', 'commit'):
            with self.subTest(stage=stage):
                self.actions.clear()
                self.store.clear()
                self.fail_at = stage
                with self.assertRaises(wg.Failure):
                    await self.worker.provision()
                self.assertEqual(self.actions[-1], 'inspect' if stage == 'inspect' else 'rollback')
                self.assertNotIn('active', self.store)

    async def test_confirmed_rollback_drops_uncommitted_identity(self):
        self.fail_at = 'commit'
        with self.assertRaises(wg.Failure):
            await self.worker.provision()
        self.assertEqual(self.actions[-1], 'rollback')
        self.assertFalse(self.store, 'An uncommitted device profile remains in the keyring')

    async def test_confirmed_rollback_restores_previous_identity(self):
        self.fail_at = 'commit'
        owner = SETUP.endpoint.credential_key()
        before = {owner: dataclasses.replace(PROFILE, owner=owner, probe='old.example.test'),
                  'active': PROFILE}
        self.store.update(before)
        with self.assertRaises(wg.Failure):
            await self.worker.provision()
        self.assertEqual(self.actions, ['inspect', 'apply', 'verify', 'commit', 'rollback'])
        self.assertEqual(self.store, before)

    async def test_lost_commit_acknowledgment_retains_recovery_key(self):
        owner = SETUP.endpoint.credential_key()
        self.fail_at = 'commit'
        for result in ({'rolled_back': False}, None):
            with self.subTest(reply=result):
                self.store.clear()
                self.store['active'] = PROFILE
                self.rollback = result
                with self.assertRaises(wg.Failure):
                    await self.worker.provision()
                self.assertEqual(self.store[owner].owner, owner)
                self.assertEqual(self.store['active'], PROFILE)
                self.assertNotIn(self.store[owner].config['private'], str(self.worker.log.call_args_list))

    async def test_dns_endpoint_collision_refused_before_any_server_mutation(self):
        self.worker.setup = dataclasses.replace(SETUP, dns=HOST,
                                                 endpoint=core.Endpoint('node.example.test', 22, 'tester'))
        with self.assertRaises((wg.Invalid, wg.Failure)):
            await self.worker.provision()
        self.assertNotIn('apply', self.actions)
        self.worker.tunnel.assert_not_awaited()

    async def test_cancel_during_verification(self):
        self.worker.tunnel.side_effect = asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            await self.worker.provision()
        self.assertEqual(self.actions, ['inspect', 'apply', 'rollback'])
        self.assertFalse(self.store)


class ConnectionTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.state = mock.Mock()
        self.worker = wg.Controller(core.Settings(transport='wireguard', wg_kill=True),
                                    self.state, mock.Mock(), mock.Mock())
        self.counter = dict(handshake=int(time.time()), rx=100, tx=80, network='uplink')
        self.proc = mock.Mock(returncode=None)
        self.proc.wait = mock.AsyncMock(return_value=0)
        self.proc.stdout.readline = mock.AsyncMock(side_effect=[b'"ready"\n', b'"stopped"\n'])
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.launch = stack.enter_context(mock.patch.object(wg, 'launch', return_value=self.proc))
        self.manager = stack.enter_context(mock.patch.object(wg, 'Management'))

    async def test_bidirectional_fresh_handshake_stable_route_required(self):
        before = dict(self.counter, rx=50, tx=40)
        with mock.patch.object(wg, 'verify') as verify, mock.patch.object(wg, 'stats') as stats:
            for change in ({'handshake': 0}, {'handshake': int(time.time())-200},
                           {'tx': 40}, {'rx': 50}, {'network': 'new'}):
                stats.side_effect = [before, dict(self.counter, **change)]
                with self.assertRaises(wg.Failure):
                    await wg.verified_stats(self.proc, PROFILE)
            stats.side_effect = [before, self.counter]
            self.assertEqual(await wg.verified_stats(self.proc, PROFILE), self.counter)
            verify.side_effect = wg.Failure('DNS failed')
            for stamp, reason in ((0, 'UDP'), (self.counter['handshake'], 'DNS')):
                stats.side_effect = [before, dict(self.counter, handshake=stamp)]
                with self.assertRaisesRegex(wg.Failure, reason):
                    await wg.verified_stats(self.proc, PROFILE)

    async def test_dns_uses_link_and_https_uses_tunnel_and_expected_exit(self):
        profile = dataclasses.replace(PROFILE, expected='192.0.2.80')
        proc = mock.Mock(returncode=0)
        proc.communicate = mock.AsyncMock(return_value=(b'example.test IN A 198.51.100.80\n', None))
        reader = mock.AsyncMock()
        reader.readuntil.return_value = b'HTTP/1.0 200 OK\r\n\r\n'
        reader.readline.side_effect = [b'192.0.2.80\n', b'192.0.2.81\n']
        with mock.patch.object(asyncio, 'create_subprocess_exec', return_value=proc) as dns, \
                mock.patch.object(asyncio, 'open_connection', return_value=(reader, mock.Mock())) as connect, \
                mock.patch.object(wg.ssl, 'create_default_context', return_value=object()):
            await wg.verify(profile)
            self.assertIn('--interface=ccwg0', dns.await_args.args)
            self.assertIn('--cache=no', dns.await_args.args)
            self.assertEqual(connect.await_args.kwargs['local_addr'], (PROFILE.config['v4'], 0))
            self.assertEqual(connect.await_args.kwargs['server_hostname'], PROBE)
            self.assertTrue(connect.await_args.kwargs['ssl'])
            with self.assertRaisesRegex(wg.Failure, 'egress'):
                await wg.verify(profile)
            proc.returncode = 1
            with self.assertRaisesRegex(wg.Failure, 'DNS'):
                await wg.verify(profile)

    async def test_reconnect_network_change_and_intentional_teardown(self):
        with mock.patch.object(wg, 'verified_stats', side_effect=[wg.Failure('UDP'), self.counter,
                                                                self.counter]) as verify, \
                mock.patch.object(wg, 'stats', side_effect=[dict(self.counter, network='wifi'),
                                                           asyncio.CancelledError()]), \
                mock.patch.object(asyncio, 'sleep') as sleep:
            with self.assertRaises(asyncio.CancelledError):
                await self.worker.tunnel(PROFILE)
        self.assertEqual(verify.await_count, 3)
        self.assertEqual(sleep.await_args_list[0].args, (2,))
        states = [c.args[0] for c in self.state.call_args_list]
        self.assertEqual(states.count('connected'), 2)
        self.assertEqual(states.count('reconnecting'), 2)
        self.assertIn('100 B', str(self.state.call_args_list))
        self.proc.stdin.write.assert_called_with(b'STOP\n')
        self.manager.assert_not_called()

    async def test_verified_session_exhausts_retries_keep_guard(self):
        self.proc.stdout.readline.side_effect = [b'"ready"\n', b'"held"\n']
        with mock.patch.object(wg, 'verified_stats', side_effect=[self.counter]+[wg.Failure('UDP')]*6), \
                mock.patch.object(wg, 'stats', side_effect=wg.Failure('lost link')), \
                mock.patch.object(asyncio, 'sleep') as sleep:
            with self.assertRaises(wg.Failure):
                await self.worker.tunnel(PROFILE)
        self.assertTrue(self.launch.await_args.args[0]['kill'])
        self.assertEqual([c.args[0] for c in sleep.await_args_list], [5, 2, 4, 8, 16, 30])
        self.manager.assert_not_called()
        self.assertNotIn(mock.call(b'STOP\n'), self.proc.stdin.write.call_args_list,
                         'An unexpected disconnect must not release the requested kill switch')
        self.proc.stdin.close.assert_called()
        self.assertIn('Restore networking', str(self.worker.log.call_args_list))

    async def test_initial_verification_failure_does_not_strand_kill_switch(self):
        self.worker.settings = dataclasses.replace(self.worker.settings, reconnect=False)
        with mock.patch.object(wg, 'verified_stats', side_effect=wg.Failure('UDP')):
            with self.assertRaisesRegex(wg.Failure, 'UDP'):
                await self.worker.tunnel(PROFILE)
        self.proc.stdin.write.assert_called_once_with(b'STOP\n')
        self.assertNotIn('connected', [c.args[0] for c in self.state.call_args_list])

    async def test_setup_cleanup_failure_blocks_success(self):
        self.proc.stdout.readline.side_effect = [b'"ready"\n', b'"cleanup-error"\n']
        with mock.patch.object(wg, 'verified_stats', return_value=self.counter):
            with self.assertRaisesRegex(wg.Failure, 'Cleanup'):
                await self.worker.tunnel(PROFILE, once=True)
        self.assertFalse(self.launch.await_args.args[0]['kill'])
