"""Profile persistence and UI checks use only disposable routes and vaults."""
import dataclasses
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import core
import wireguard
from test_ui import wait


class Profiles(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        patch = mock.patch.object(core, 'CONFIG_DIR', self.directory)
        patch.start()
        self.addCleanup(patch.stop)
        self.route = core.Settings(servers=(core.Endpoint('192.0.2.1', 22, 'demo'),))

    def test_existing_route_survives_add_select_and_rename(self):
        core.save_settings(self.route)
        old = core.settings_path('default').read_bytes()
        first = core.ProfileCatalog.load().rename('Office')
        second = first.create('Personal')
        second.save()
        self.assertEqual(core.load_settings().servers[0].host, '')
        other = dataclasses.replace(self.route, profile_id=second.active, socks_port=2345)
        core.save_settings(other)
        self.assertEqual(core.load_settings(), other)
        second.rename('Another / name').save()
        self.assertEqual(core.load_settings(), other)
        again = core.ProfileCatalog.load().select('default')
        again.save()
        self.assertEqual(core.load_settings(), self.route)
        self.assertEqual(core.settings_path('default').read_bytes(), old)
        self.assertEqual(core.settings_path(other.profile_id).parent, self.directory / 'profiles')
        if os.name == 'posix':
            for path in self.directory.rglob('*.json'):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_browser_data_is_separate_even_on_same_port(self):
        def browser(settings):
            with mock.patch.object(core, 'find_browser', return_value='chrome'):
                command = core.browser_command(settings, 'https://example.test', self.directory)
                return Path(command[1].split('=', 1)[1])
        original = browser(self.route)
        self.assertEqual(original, self.directory / 'browser-profile' / '1080')
        other = browser(dataclasses.replace(self.route, profile_id='a' * 32))
        self.assertTrue(other.is_dir())
        self.assertNotEqual(original, other)

    def test_invalid_ids_and_duplicate_names_are_rejected(self):
        catalog = core.ProfileCatalog()
        for invalid in ('  ', 'a\nb', 'a' * 61, 'deFAULT '):
            with self.assertRaises(ValueError):
                catalog.create(invalid)
        with self.assertRaises(ValueError):
            core.ProfileCatalog('../outside', {'../outside': 'Office'})
        with self.assertRaises(ValueError):
            core.settings_path('../outside')
        with self.assertRaises(ValueError):
            catalog.create('Home').rename('DEFAULT')
        self.assertNotEqual(catalog.remove_current().active, 'default')

    def test_keyring_accounts_are_separate_for_identical_endpoints(self):
        values = {}
        def vault(profile_id):
            obj = object.__new__(core.LibSecretVault)
            obj.api = mock.Mock()
            obj.api.password_store_sync.side_effect = lambda _, attrs, __, ___, data, ____: (
                values.update({attrs['profile']: data}) or True)
            obj.api.password_lookup_sync.side_effect = lambda _, attrs, __: values.get(attrs['profile'])
            obj.api.password_clear_sync.side_effect = lambda _, attrs, __: values.pop(attrs['profile'], None)
            obj.schema = object()
            with mock.patch.object(core.sys, 'platform', 'linux'), mock.patch.object(core, 'LibSecretVault', return_value=obj):
                return core.SecretVault(profile_id)
        first = vault('default')
        second = vault('a' * 32)
        key = self.route.servers[0].credential_key()
        first.save(self.route, {key:'fixture-one'})
        second.save(self.route, {key:'fixture-two'})
        self.assertEqual(first.load(self.route)[key], 'fixture-one')
        self.assertEqual(second.load(self.route)[key], 'fixture-two')
        second.clear()
        self.assertEqual(second.load(self.route), {})
        self.assertEqual(first.load(self.route)[key], 'fixture-one')
        with mock.patch.object(core.sys, 'platform', 'win32'), \
             mock.patch.object(core.SystemKeyringVault, '__init__', return_value=None):
            self.assertNotEqual(core.SecretVault().ACCOUNT, core.SecretVault('a' * 32).ACCOUNT)
        self.assertEqual(wireguard.profile_slot('default'), 'active')
        self.assertNotEqual(wireguard.profile_slot('a' * 32), wireguard.profile_slot('b' * 32))

    def test_unreadable_catalog_blocks_accidental_overwrite(self):
        path = self.directory / 'profiles' / 'index.json'
        path.parent.mkdir()
        path.write_text('{')
        with mock.patch.object(app, 'SecretVault') as vault:
            w = app.MainWindow()
            self.addCleanup(w.close)
            self.assertFalse(w.toggle.isEnabled())
            self.assertFalse(w.save_button.isEnabled())
            self.assertFalse(w.new_profile.isEnabled())
            self.assertEqual(path.read_text(), '{')
            vault.assert_not_called()

    def test_linux_separate_volume_credentials_are_scoped_and_fail_closed(self):
        area = self.directory / 'profiles'
        area.mkdir()
        (area / 'systemd-user').touch()
        with mock.patch.object(core.sys, 'platform', 'linux'):
            vault = core.SecretVault('a' * 32)
            self.assertIsInstance(vault, core.SystemdUserVault)
        key = self.route.servers[0].credential_key()
        secrets = {key: 'test-secret'}
        with mock.patch.object(core.subprocess, 'run') as command:
            command.return_value.stdout = b'sealed'
            vault.save(self.route, secrets)
            encrypt = command.call_args
            self.assertIn('--user', encrypt.args[0])
            self.assertIn('--with-key=host', encrypt.args[0])
            self.assertIn('--name=company-connect-' + vault.slot, encrypt.args[0])
            self.assertNotIn('test-secret', str(encrypt.args))
            self.assertEqual(vault.path.read_bytes(), b'sealed')
            command.return_value.stdout = encrypt.kwargs['input']
            self.assertEqual(vault.load(self.route), secrets)
            self.assertIn('--refuse-null', command.call_args.args[0])
            command.side_effect = subprocess.CalledProcessError(1, 'systemd-creds')
            with self.assertRaises(RuntimeError):
                vault.save(self.route, secrets)
            self.assertEqual(vault.path.read_bytes(), b'sealed')
            vault.clear()
            self.assertFalse(vault.path.exists())

    def test_switch_save_reopen_and_delete_in_desktop_ui(self):
        core.save_settings(self.route)
        vaults = {}
        def vault(profile_id='default'):
            if profile_id not in vaults:
                v = mock.Mock()
                v.load.return_value = {}
                v.save.side_effect = lambda _, values: setattr(v.load, 'return_value', values.copy())
                vaults[profile_id] = v
            return vaults[profile_id]
        key = self.route.servers[0].credential_key()
        vault().load.return_value = {key: 'fixture-first'}
        with mock.patch.object(app, 'SecretVault', side_effect=vault), \
                mock.patch.object(wireguard, 'ubuntu', return_value=True), \
                mock.patch.object(wireguard, 'forget_profile') as forget:
            w = app.MainWindow()
            self.addCleanup(w.close)
            w.show()
            wait(lambda: not w.loading)
            self.assertEqual(w.server_cards[0].password.text(), 'fixture-first')
            with mock.patch.object(app.W.QInputDialog, 'getText', return_value=('Second', True)):
                w.new_profile.click()
            wait(lambda: not w.loading)
            second = w.catalog.active
            self.assertNotEqual(second, 'default')
            self.assertEqual(w.server_cards[0].host.text(), '')
            self.assertEqual(w.server_cards[0].password.text(), '')
            card = w.server_cards[0]
            card.host.setText('192.0.2.1')
            card.user.setText('demo')
            card.password.setText('fixture-second')
            w.port.setValue(3456)
            w.save_button.click()
            wait(lambda: not w.saving)
            self.assertEqual(core.load_settings().socks_port, 3456)
            self.assertNotIn('fixture-second', core.settings_path(second).read_text())
            w.select_profile(0)
            wait(lambda: not w.loading)
            self.assertEqual(w.server_cards[0].password.text(), 'fixture-first')
            self.assertEqual(w.port.value(), 1080)
            w.select_profile(1)
            wait(lambda: not w.loading)
            self.assertEqual(w.server_cards[0].password.text(), 'fixture-second')
            self.assertEqual(w.port.value(), 3456)
            w.on_state('connecting', 'Busy')
            self.assertFalse(w.profile_controls.isEnabled())
            w.on_state('disconnected', 'Idle')
            w.mark_dirty()
            with mock.patch.object(app.W.QMessageBox, 'question', return_value=app.W.QMessageBox.StandardButton.Cancel):
                w.select_profile(0)
            self.assertEqual(w.catalog.active, second)
            with mock.patch.object(app.W.QMessageBox, 'question', return_value=app.W.QMessageBox.StandardButton.Yes):
                w.delete_profile()
            wait(lambda: not w.loading)
            self.assertEqual(w.catalog.active, 'default')
            self.assertEqual(w.server_cards[0].password.text(), 'fixture-first')
            self.assertFalse(core.settings_path(second).exists())
            vault(second).clear.assert_called_once()
            vault().clear.assert_not_called()
            forget.assert_called_once_with(second)
            self.assertEqual(core.ProfileCatalog.load().names, {'default': 'Default'})


if __name__ == '__main__':
    unittest.main()
