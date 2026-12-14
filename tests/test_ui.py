"""English GUI route editing; fake vault/network, no real passwords or servers."""
import dataclasses
import os
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6 import QtCore, QtGui, QtWidgets as W
import app as desktop
import core


def example_settings():
    return core.Settings(servers=(core.Endpoint('192.0.2.10', 22, 'demo', 'Example jump'),
                                  core.Endpoint('198.51.100.20', 2222, 'operator', 'Example gateway')),
                         keycloak_url='https://keycloak.example.test/admin/',
                         swagger_url='https://service.example.test/swagger-ui/', auto_browser=False)

application = W.QApplication.instance() or W.QApplication([])
desktop.configure_theme(application)


class FakeVault:
    def load(self, settings):
        return {server.credential_key(): f'dummy-password-{index}' for index, server in enumerate(settings.servers)}

    def save(self, *args):
        pass

    def clear(self):
        pass


class FakeTunnel:
    created = []

    def __init__(self, settings, passwords, on_state, on_log, on_finished):
        self.settings, self.passwords = settings, dict(passwords)
        self.on_state, self.on_finished = on_state, on_finished
        self.running = False
        self.created.append(self)

    def start(self):
        self.running = True
        self.on_state('connected', 'Connected to your workspace')

    def stop(self):
        self.running = False
        self.on_state('disconnected', 'Connection is off')
        QtCore.QTimer.singleShot(0, self.on_finished)

    def is_alive(self):
        return self.running


def wait(predicate, timeout=3):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        application.processEvents()
        if predicate():
            return
        time.sleep(.01)
    raise AssertionError('GUI action did not finish')


class UITests(unittest.TestCase):
    def setUp(self):
        FakeTunnel.created.clear()
        self.patches = [mock.patch.object(desktop, 'SecretVault', FakeVault),
                        mock.patch.object(desktop, 'TunnelController', FakeTunnel),
                        mock.patch.object(desktop, 'save_settings'),
                        mock.patch.object(desktop, 'load_settings', return_value=example_settings())]
        for patch in self.patches:
            patch.start()
        self.window = desktop.MainWindow()
        self.window.show()
        wait(lambda: not self.window.loading)

    def tearDown(self):
        self.window.close()
        wait(lambda: self.window.controller is None)
        application.processEvents()
        for patch in reversed(self.patches):
            patch.stop()

    def add_configured_server(self, number):
        self.window.add_button.click()
        card = self.window.server_cards[-1]
        card.host.setText(f'127.0.0.{number}')
        card.user.setText(f'user{number}')
        card.password.setText(f'dummy-password-{number}')
        return card

    def test_form_text_is_readable_in_editable_and_locked_states(self):
        def luminance(color):
            def linear(v):
                return v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4
            return sum(weight * linear(v) for weight, v in
                       zip((.2126, .7152, .0722), color.getRgbF()[:3]))

        def check_contrast(foreground, background):
            self.assertEqual(foreground.alpha(), 255)
            dark, light = sorted(map(luminance, (foreground, background)))
            self.assertGreaterEqual((light + .05) / (dark + .05), 4.5)

        card = self.window.server_cards[0]
        fields = [card.name, card.host, card.user, card.password, card.port,
                  self.window.keycloak, self.window.swagger, self.window.port]
        if self.window.supports_wg:
            fields.append(self.window.transport)
        for editable in (True, False):
            self.window.set_editable(editable)
            application.processEvents()
            for field in fields:
                with self.subTest(field=field.accessibleName(), editable=editable):
                    palette = field.palette()
                    check_contrast(palette.text().color(), palette.base().color())
                    check_contrast(palette.highlightedText().color(), palette.highlight().color())
                    if isinstance(field, W.QLineEdit):
                        check_contrast(palette.placeholderText().color(), palette.base().color())

    def test_small_window_shows_both_protocols_without_scrolling(self):
        self.window.close()
        with mock.patch.object(desktop.wireguard, 'ubuntu', return_value=True):
            self.window = desktop.MainWindow()
        self.window.resize(self.window.minimumSize())
        self.window.show()
        wait(lambda: not self.window.loading)
        combo = self.window.transport
        for index, protocol in enumerate(('SSH', 'WireGuard')):
            combo.setCurrentIndex(index)
            combo.setFocus()
            application.processEvents()
            self.assertEqual(combo.currentText(), protocol)
            option = W.QStyleOptionComboBox()
            combo.initStyleOption(option)
            text_rect = combo.style().subControlRect(
                W.QStyle.CC_ComboBox, option, W.QStyle.SC_ComboBoxEditField, combo)
            self.assertGreaterEqual(text_rect.width(), combo.fontMetrics().horizontalAdvance(protocol) + 8)
            self.assertGreaterEqual(text_rect.height(), combo.fontMetrics().height())
            combo.showPopup()
            try:
                application.processEvents()
                view = combo.view()
                for row in range(combo.count()):
                    item = view.visualRect(combo.model().index(row, 0))
                    self.assertTrue(view.viewport().rect().contains(item))
            finally:
                combo.hidePopup()
        self.window.set_editable(False)
        self.assertFalse(combo.isEnabled())

    def test_small_window_keeps_settings_and_five_digit_port_readable(self):
        self.window.resize(self.window.minimumSize())
        port = self.window.server_cards[0].port
        port.setValue(65535)
        application.processEvents()
        self.assertGreaterEqual(port.lineEdit().width(), port.fontMetrics().horizontalAdvance('65535') + 4)
        self.window.navigation[1].click()
        application.processEvents()
        for field in (self.window.keycloak, self.window.swagger, self.window.keycloak_button,
                      self.window.swagger_button, self.window.remember, self.window.reconnect,
                      self.window.auto_browser, self.window.port):
            self.assertGreaterEqual(field.height(), field.minimumSizeHint().height())
        page = self.window.pages.currentWidget()
        page.ensureWidgetVisible(self.window.port)
        application.processEvents()
        self.assertTrue(page.viewport().rect().contains(
            self.window.port.mapTo(page.viewport(), self.window.port.rect().bottomRight())))

    def test_existing_credentials_load_masked_and_english_layout_is_left_to_right(self):
        card = self.window.server_cards[0]
        self.assertEqual(card.password.text(), 'dummy-password-0')
        self.assertEqual(card.password.echoMode(), W.QLineEdit.EchoMode.Password)
        self.assertGreaterEqual(card.host.height(), 36)
        self.assertEqual(self.window.layoutDirection(), QtCore.Qt.LayoutDirection.LeftToRight)
        self.assertFalse(hasattr(self.window, 'language_select'))
        for text in [widget.text() for widget in self.window.findChildren(W.QLabel)]:
            self.assertNotRegex(text, '[\u0600-\u06ff]')
        card.show_password.click()
        self.assertEqual(card.password.echoMode(), W.QLineEdit.EchoMode.Normal)
        self.assertNotIn('dummy-password-0', self.window.log_view.toPlainText())

    def test_fresh_install_shows_only_blank_server_and_optional_site_fields(self):
        self.window.close()
        with mock.patch.object(desktop, 'load_settings', return_value=core.Settings()), \
             mock.patch.object(FakeVault, 'load', return_value={}):
            self.window = desktop.MainWindow()
            self.window.show()
            wait(lambda: not self.window.loading)
        self.assertEqual(len(self.window.server_cards), 1)
        card = self.window.server_cards[0]
        self.assertEqual((card.host.text(), card.user.text(), card.password.text()), ('', '', ''))
        self.assertEqual(card.name.text(), 'Server 1')
        self.assertEqual(self.window.keycloak.text(), '')
        self.assertEqual(self.window.swagger.text(), '')
        self.assertFalse(self.window.auto_browser.isChecked())
        self.assertEqual(FakeTunnel.created, [])

    def test_device_routing_choices_are_locked_until_disconnected(self):
        self.assertTrue(self.window.device_vpn.isChecked())
        self.assertTrue(self.window.relay_udp.isChecked())
        self.window.device_vpn.click()
        self.assertFalse(self.window.collect().device_vpn)
        self.assertFalse(self.window.relay_udp.isEnabled())
        self.assertEqual(self.window.mode_badge.text(), "PROXY ONLY")
        self.window.device_vpn.click()
        self.window.relay_udp.click()
        self.window.toggle.click()
        wait(lambda: self.window.current_state == 'connected')
        self.assertTrue(FakeTunnel.created[-1].settings.device_vpn)
        self.assertFalse(FakeTunnel.created[-1].settings.relay_udp)
        self.assertFalse(self.window.relay_udp.isEnabled())
        self.assertFalse(self.window.device_vpn.isEnabled())

    def test_route_connects_without_site_urls_and_does_not_open_a_browser(self):
        self.window.keycloak.clear()
        self.window.swagger.clear()
        self.window.auto_browser.setChecked(True)
        with mock.patch.object(desktop.subprocess, 'Popen') as browser:
            self.window.toggle.click()
            wait(lambda: self.window.current_state == 'connected')
            browser.assert_not_called()
        self.assertFalse(self.window.keycloak_button.isEnabled())
        self.assertFalse(self.window.swagger_button.isEnabled())

    def test_scrolling_over_ports_never_changes_route_or_clears_passwords(self):
        fields = [card.port for card in self.window.server_cards] + [self.window.port]
        before = self.window.collect()
        passwords = self.window.passwords()
        for field in fields:
            field.setFocus()
            position = QtCore.QPointF(field.rect().center())
            for delta in (-120, 120, -240):
                event = QtGui.QWheelEvent(position, position, QtCore.QPoint(), QtCore.QPoint(0, delta),
                    QtCore.Qt.MouseButton.NoButton, QtCore.Qt.KeyboardModifier.NoModifier,
                    QtCore.Qt.ScrollPhase.NoScrollPhase, False)
                application.sendEvent(field, event)
        self.assertEqual(self.window.collect(), before)
        self.assertEqual(self.window.passwords(), passwords)
        # Deliberate edits still work.
        self.window.server_cards[1].port.setValue(2333)
        self.assertEqual(self.window.server_cards[1].port.value(), 2333)
        self.assertEqual(self.window.server_cards[1].password.text(), '')

    def test_add_move_remove_third_and_fourth_servers_preserves_password_identity(self):
        original = self.window.server_cards[:]
        third = self.add_configured_server(3)
        fourth = self.add_configured_server(4)
        fourth.up.click()
        self.assertEqual(self.window.server_cards, [*original, fourth, third])
        settings = self.window.collect()
        self.assertEqual(len(settings.servers), 4)
        self.assertEqual(settings.servers[2].host, '127.0.0.4')
        for card in self.window.server_cards:
            self.assertEqual(self.window.passwords()[card.endpoint().credential_key()], card.password.text())
        fourth.remove.click()
        self.assertEqual(self.window.server_cards, [*original, third])
        self.assertEqual(third.number.text(), '03')
        self.assertFalse(third.down.isEnabled())
        self.assertIn('3 servers', self.window.sidebar_summary.text())

    def test_last_server_cannot_be_removed_and_single_server_route_can_connect(self):
        self.window.server_cards[1].remove.click()
        self.assertEqual(len(self.window.server_cards), 1)
        last = self.window.server_cards[0]
        self.assertFalse(last.remove.isEnabled())
        self.assertFalse(last.up.isEnabled())
        self.assertFalse(last.down.isEnabled())
        self.window.toggle.click()
        wait(lambda: self.window.current_state == 'connected')
        self.assertEqual(len(FakeTunnel.created[0].settings.servers), 1)

    def test_long_route_remains_scrollable_and_has_a_compact_preview(self):
        for number in range(3, 9):
            self.add_configured_server(number)
        wait(lambda: self.window.route_scroll.verticalScrollBar().maximum() > 0)
        self.assertEqual(len(self.window.collect().servers), 8)
        self.assertIn('+5 more', self.window.route_preview.text())
        self.assertGreater(self.window.route_scroll.verticalScrollBar().maximum(), 0)
        self.assertFalse(self.window.server_cards[-1].down.isEnabled())
        self.assertEqual(self.window.server_cards[-1].number.text(), '08')

    def test_four_server_connect_and_disconnect_locks_route_controls(self):
        self.add_configured_server(3)
        self.add_configured_server(4)
        self.window.toggle.click()
        wait(lambda: self.window.current_state == 'connected')
        self.assertEqual(len(FakeTunnel.created[0].settings.servers), 4)
        self.assertEqual(len(FakeTunnel.created[0].passwords), 4)
        self.assertTrue(self.window.toggle.isChecked())
        self.assertFalse(self.window.add_button.isEnabled())
        self.assertFalse(self.window.server_cards[0].up.isEnabled())
        self.assertFalse(self.window.server_cards[2].remove.isEnabled())
        self.window.navigation[1].click()
        self.assertTrue(self.window.keycloak_button.isEnabled())
        self.window.toggle.click()
        wait(lambda: self.window.current_state == 'disconnected' and self.window.controller is None)
        self.assertFalse(self.window.keycloak_button.isEnabled())
        self.assertTrue(self.window.add_button.isEnabled())
        self.assertTrue(self.window.server_cards[2].remove.isEnabled())

    def test_renaming_keeps_password_but_editing_destination_clears_only_its_password(self):
        first, second = self.window.server_cards
        first.name.setText('Renamed public gateway')
        first.name.textEdited.emit(first.name.text())
        self.assertEqual(first.password.text(), 'dummy-password-0')
        first.host.setText('127.0.0.1')
        first.host.textEdited.emit(first.host.text())
        self.assertEqual(first.password.text(), '')
        self.assertEqual(second.password.text(), 'dummy-password-1')

    def test_new_server_missing_password_does_not_start_or_mutate_saved_settings(self):
        card = self.add_configured_server(3)
        card.password.clear()
        with mock.patch.object(self.window, 'show_error') as error:
            self.window.toggle.click()
        self.assertEqual(FakeTunnel.created, [])
        self.assertIn('server 3', error.call_args.args[0])
        desktop.save_settings.assert_not_called()

    def test_cancelled_save_cannot_start_a_stale_connection(self):
        pending = []
        self.window.run_job = lambda function, success, failure=None: pending.append((function, success, failure))
        self.window.toggle.click()
        self.window.toggle.click()
        self.window.toggle.click()
        pending[0][1](None)
        self.assertEqual(len(FakeTunnel.created), 0)
        pending[1][1](None)
        wait(lambda: self.window.current_state == 'connected')
        self.assertEqual(len(FakeTunnel.created), 1)

    def test_save_uses_server_list_and_never_places_passwords_in_settings(self):
        self.add_configured_server(3)
        self.window.save_button.click()
        wait(lambda: self.window.saved_status.text() == 'All changes saved')
        settings = desktop.save_settings.call_args.args[0]
        self.assertEqual(len(settings.servers), 3)
        serialized = str(dataclasses.asdict(settings))
        for card in self.window.server_cards:
            self.assertNotIn(card.password.text(), serialized)

    def test_saving_blocks_concurrent_connect_or_route_edits_until_complete(self):
        pending = []
        self.window.run_job = lambda function, success, failure=None: pending.append((function, success, failure))
        self.window.save_button.click()
        self.assertFalse(self.window.toggle.isEnabled())
        self.assertFalse(self.window.add_button.isEnabled())
        self.assertFalse(self.window.server_cards[0].host.isEnabled())
        pending[0][1](None)
        self.assertTrue(self.window.toggle.isEnabled())
        self.assertTrue(self.window.add_button.isEnabled())

    def test_session_only_mode_works_when_keyring_is_unavailable(self):
        with mock.patch.object(desktop, 'SecretVault', side_effect=RuntimeError('test keyring offline')):
            settings = dataclasses.replace(example_settings(), remember_passwords=False)
            self.window.persist(settings, {}, False)
            desktop.save_settings.assert_called_with(settings)

    def test_optional_update_resume_uses_only_saved_credentials(self):
        self.window.close()
        self.window = desktop.MainWindow(resume=True)
        self.window.show()
        wait(lambda: self.window.current_state == 'connected')
        self.assertEqual(len(FakeTunnel.created), 1)
        self.assertTrue(self.window.toggle.isChecked())

    def test_activity_redacts_passwords_and_shows_network_errors_in_english(self):
        self.window.log('Test error containing dummy-password-0')
        self.assertNotIn('dummy-password-0', self.window.log_view.toPlainText())
        self.assertIn('[hidden]', self.window.log_view.toPlainText())
        self.window.on_state('reconnecting', 'Connection lost. Retrying in 12 seconds…')
        self.assertEqual(self.window.detail.text(), 'Connection lost. Retrying in 12 seconds…')
        self.assertEqual(self.window.toggle.text(), 'Cancel')


if __name__ == '__main__':
    unittest.main(verbosity=2)
