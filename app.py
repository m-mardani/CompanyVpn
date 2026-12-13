#!/usr/bin/python3
"""Company Connect: local SSH routes and an English desktop workspace."""
import datetime
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading

if __name__ == "__main__" and sys.argv[1:2] == ["--vpn-helper"]:
    from vpn_helper import helper
    raise SystemExit(helper(*sys.argv[2:]))

from PySide6 import QtCore, QtGui, QtWidgets as W
from single_instance import SingleInstance, InstanceUnavailable, show_existing_window
from core import APP_DIR, Endpoint, Settings, SecretVault, TunnelController, browser_command, load_settings, save_settings

STYLE = """
QWidget { font-family: 'Inter', 'Noto Sans', 'DejaVu Sans'; font-size: 13px; color: #302d3f; }
QMainWindow, QWidget#workspace { background: #f5f2ee; }
QFrame#sidebar { background: #272435; border: none; }
QFrame#sidebar QLabel { color: #d7d0e4; background: transparent; }
QLabel#brand { font-size: 25px; font-weight: 700; color: #ffffff; }
QLabel#sidebarKicker { color: #bcaee3; font-size: 10px; font-weight: 600; letter-spacing: 2px; }
QLabel#sidebarNote { color: #a9a0bb; font-size: 12px; line-height: 1.6; }
QLabel#sidebarSummary { color: #f7f3ff; font-size: 13px; }
QLabel#eyebrow { color: #867c91; font-size: 10px; font-weight: 700; letter-spacing: 2px; }
QLabel#pageTitle { font-size: 27px; font-weight: 700; color: #302b3e; }
QLabel#muted { color: #827a88; }
QLabel#sectionTitle { font-size: 19px; font-weight: 600; }
QLabel#fieldLabel { color: #80768a; font-size: 10px; font-weight: 600; letter-spacing: 1px; }
QLabel#serverRole { color: #94879f; font-size: 11px; }
QLabel#stepNumber { background: #f0ebfb; color: #795bb5; border-radius: 10px; font-weight: 700; font-size: 13px; }
QFrame#hero { background: #3a304a; border: none; border-radius: 18px; }
QFrame#hero QLabel { color: #e4ddee; background: transparent; }
QLabel#heroTitle { color: #ffffff; font-size: 26px; font-weight: 600; }
QLabel#heroBadge { color: #cbbbf1; font-size: 11px; font-weight: 600; }
QLabel#heroDetail { color: #c4b8d3; }
QLabel#routePreview { color: #a696b9; font-size: 11px; }
QFrame#serverCard, QFrame#surface { background: #ffffff; border: 1px solid #e6e0e8; border-radius: 14px; }
QLineEdit, QSpinBox { background: #fbfafc; border: 1px solid #e5dfeb; border-radius: 7px; padding: 8px 10px; selection-background-color: #bda9ec; }
QLineEdit:focus, QSpinBox:focus { border-color: #a188ce; background: #ffffff; }
QLineEdit:disabled, QSpinBox:disabled { color: #9c93a4; background: #f5f3f7; }
QLineEdit#serverName { border: 1px solid transparent; background: transparent; font-size: 15px; font-weight: 600; padding: 3px 0px; }
QLineEdit#serverName:focus { border-color: #c9b9e5; padding: 3px 5px; }
QPushButton { background: #ffffff; border: 1px solid #dfd6e8; border-radius: 8px; padding: 10px 17px; font-weight: 600; }
QPushButton:hover { background: #f4effb; border-color: #bfaadf; }
QPushButton:disabled { color: #b6adbf; background: #f3f0f6; border-color: #e8e2ed; }
QPushButton#primary { background: #7958b7; color: #ffffff; border: none; }
QPushButton#primary:hover { background: #68479f; }
QPushButton#primary:disabled { background: #c5b7d9; color: #ffffff; }
QPushButton#toggle { background: #d6c4f5; color: #332342; border: none; padding: 15px 29px; font-size: 14px; min-width: 130px; }
QPushButton#toggle:hover { background: #e3d6fc; }
QPushButton#toggle:checked { background: #e9b5a4; color: #51332e; }
QPushButton#toggle:disabled { color: #8d7e9b; background: #beb1ce; }
QPushButton#navigation { text-align: left; color: #bdb3ce; background: transparent; border: none; border-radius: 9px; padding: 13px 15px; font-weight: 500; }
QPushButton#navigation:hover { background: #342f44; color: #ffffff; }
QPushButton#navigation:checked { background: #494057; color: #f2eafb; }
QToolButton { border: 1px solid #e5dfea; border-radius: 6px; background: #fcfbfd; padding: 5px 9px; color: #8c799e; }
QToolButton:hover { background: #f0e9fa; color: #72539b; }
QToolButton:disabled { color: #d5cedb; border-color: #eeeaf2; }
QToolButton#remove:hover { color: #b86654; background: #fff1ec; border-color: #edccbf; }
QCheckBox { spacing: 9px; padding: 5px 0px; color: #62576f; }
QCheckBox::indicator { width: 17px; height: 17px; }
QScrollArea, QWidget#routeContainer { border: none; background: transparent; }
QScrollBar:vertical { width: 8px; background: transparent; margin: 0px; }
QScrollBar::handle:vertical { background: #d9cfdf; border-radius: 4px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
QPlainTextEdit { background: #fffefd; border: 1px solid #e3dce8; border-radius: 12px; color: #706078; padding: 14px; font-family: 'DejaVu Sans Mono'; font-size: 11px; }
QMessageBox { background: #f5f2ee; }
"""


def label(text, name=None, wrap=False):
    widget = W.QLabel(text)
    widget.setTextFormat(QtCore.Qt.TextFormat.PlainText)
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    return widget


def tool(text, tip):
    widget = W.QToolButton()
    widget.setText(text)
    widget.setToolTip(tip)
    widget.setAccessibleName(tip)
    widget.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
    return widget


class Signals(QtCore.QObject):
    state = QtCore.Signal(str, str)
    log = QtCore.Signal(str)
    finished = QtCore.Signal()
    result = QtCore.Signal(int, object, object)


class PortInput(W.QSpinBox):
    """Keep page scrolling from silently changing a server's SSH port."""
    def wheelEvent(self, event):
        event.ignore()


class ServerCard(W.QFrame):
    changed = QtCore.Signal()
    move_requested = QtCore.Signal(object, int)
    remove_requested = QtCore.Signal(object)

    def __init__(self, server, password=""):
        super().__init__()
        self.setObjectName("serverCard")
        self.setMinimumHeight(216)
        box = W.QVBoxLayout(self)
        box.setContentsMargins(18, 15, 18, 16)
        box.setSpacing(10)
        header = W.QHBoxLayout()
        self.number = label("01", "stepNumber")
        self.number.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.number.setFixedSize(38, 38)
        header.addWidget(self.number)
        heading = W.QVBoxLayout()
        heading.setSpacing(0)
        self.name = W.QLineEdit(server.name)
        self.name.setObjectName("serverName")
        self.name.setPlaceholderText("Server name")
        self.name.setAccessibleName("Server name")
        self.name.setMaxLength(80)
        self.role = label("", "serverRole")
        heading.addWidget(self.name)
        heading.addWidget(self.role)
        header.addLayout(heading, 1)
        self.up = tool("↑", "Move server up")
        self.down = tool("↓", "Move server down")
        self.remove = tool("×", "Remove server")
        self.remove.setObjectName("remove")
        self.up.clicked.connect(lambda: self.move_requested.emit(self, -1))
        self.down.clicked.connect(lambda: self.move_requested.emit(self, 1))
        self.remove.clicked.connect(lambda: self.remove_requested.emit(self))
        for button in (self.up, self.down, self.remove):
            header.addWidget(button)
        box.addLayout(header)
        fields = W.QGridLayout()
        fields.setHorizontalSpacing(12)
        fields.setVerticalSpacing(5)
        self.host = W.QLineEdit(server.host)
        self.host.setPlaceholderText("IP address or hostname")
        self.host.setMaxLength(253)
        self.host.setAccessibleName("IP address or hostname")
        self.port = PortInput()
        self.port.setRange(1, 65535)
        self.port.setValue(server.port)
        self.port.setButtonSymbols(W.QAbstractSpinBox.ButtonSymbols.NoButtons)
        self.port.setMaximumWidth(110)
        self.port.setAccessibleName("SSH port")
        self.user = W.QLineEdit(server.user)
        self.user.setPlaceholderText("SSH username")
        self.user.setMaxLength(80)
        self.user.setAccessibleName("SSH username")
        for column, (text, widget) in enumerate((("HOST", self.host), ("PORT", self.port), ("USERNAME", self.user))):
            fields.addWidget(label(text, "fieldLabel"), 0, column)
            fields.addWidget(widget, 1, column)
            widget.setMinimumHeight(36)
        fields.setColumnStretch(0, 5)
        fields.setColumnStretch(1, 1)
        fields.setColumnStretch(2, 3)
        box.addLayout(fields)
        password_row = W.QHBoxLayout()
        password_col = W.QVBoxLayout()
        password_col.setSpacing(5)
        password_col.addWidget(label("PASSWORD", "fieldLabel"))
        self.password = W.QLineEdit(password)
        self.password.setEchoMode(W.QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Stored securely on this computer")
        self.password.setAccessibleName("Server password")
        self.password.setMaxLength(1024)
        self.password.setMinimumHeight(36)
        password_col.addWidget(self.password)
        password_row.addLayout(password_col, 1)
        self.show_password = tool("Show", "Show password")
        self.show_password.setCheckable(True)
        self.show_password.toggled.connect(self.show_secret)
        password_row.addWidget(self.show_password, 0, QtCore.Qt.AlignmentFlag.AlignBottom)
        box.addLayout(password_row)
        for widget in (self.host, self.user):
            widget.textEdited.connect(self.endpoint_changed)
        self.port.valueChanged.connect(self.endpoint_changed)
        self.name.textEdited.connect(self.changed)
        self.password.textEdited.connect(self.changed)

    def endpoint_changed(self, *_):
        self.password.clear()
        self.changed.emit()

    def endpoint(self):
        return Endpoint(self.host.text().strip(), self.port.value(), self.user.text().strip(), self.name.text().strip())

    def show_secret(self, shown):
        self.password.setEchoMode(W.QLineEdit.EchoMode.Normal if shown else W.QLineEdit.EchoMode.Password)
        self.show_password.setText("Hide" if shown else "Show")
        self.show_password.setAccessibleName("Hide password" if shown else "Show password")

    def set_position(self, index, count):
        self.number.setText(f"{index + 1:02d}")
        self.role.setText("Direct connection · final gateway" if count == 1 else
                          "Entry point · reached from this computer" if index == 0 else
                          "Final gateway · reaches your company sites" if index == count - 1 else
                          f"Jump server · reached through server {index}")
        self.up.setEnabled(index > 0)
        self.down.setEnabled(index < count - 1)
        self.remove.setEnabled(count > 1)


class MainWindow(W.QMainWindow):
    def __init__(self, resume=False):
        super().__init__()
        self.setWindowTitle("Company Connect")
        self.setWindowIcon(QtGui.QIcon(str(APP_DIR / "icon.svg")))
        self.setLayoutDirection(QtCore.Qt.LayoutDirection.LeftToRight)
        self.setMinimumSize(980, 740)
        self.resize(1160, 940)
        self.signals = Signals()
        self.signals.state.connect(self.on_state)
        self.signals.log.connect(self.log)
        self.signals.finished.connect(self.on_finished)
        self.signals.result.connect(self.job_result)
        self.jobs, self.job_number = {}, 0
        self.controller = None
        self.pending_connect = False
        self.attempt_number = 0
        self.auto_opened = False
        self.current_state = "disconnected"
        self.status_message = "Choose your route. Device VPN requires administrator approval."
        self.active_settings = None
        self.loading = True
        self.saving = False
        self.closing = False
        self.exit_after_disconnect = False
        self.session_passwords = {}
        self.server_cards = []
        self.resume = resume
        try:
            settings = load_settings()
            config_error = None
        except Exception:
            settings, config_error = Settings(), "Saved settings could not be read. Defaults are shown."
        self.initial_settings = settings
        self.build_ui(settings)
        self.render_status()
        if config_error:
            self.log(config_error)
        self.log("Settings and passwords stay on this computer. No remote installation is needed.")
        self.run_job(lambda: SecretVault().load(settings) if settings.remember_passwords else {},
                     self.credentials_loaded, self.credentials_failed)

    def build_ui(self, settings):
        shell = W.QWidget()
        self.setCentralWidget(shell)
        layout = W.QHBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        sidebar = W.QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(228)
        side = W.QVBoxLayout(sidebar)
        side.setContentsMargins(23, 30, 23, 25)
        side.setSpacing(15)
        logo = label("")
        logo.setPixmap(QtGui.QPixmap(str(APP_DIR / "icon.svg")).scaled(48, 48, QtCore.Qt.AspectRatioMode.KeepAspectRatio, QtCore.Qt.TransformationMode.SmoothTransformation))
        side.addWidget(logo)
        side.addWidget(label("Company\nConnect", "brand"))
        side.addWidget(label("PRIVATE WORKSPACE", "sidebarKicker"))
        side.addSpacing(24)
        self.navigation = []
        group = W.QButtonGroup(self)
        group.setExclusive(True)
        for index, text in enumerate(("Connection route", "Sites & settings", "Activity")):
            button = W.QPushButton(text)
            button.setObjectName("navigation")
            button.setCheckable(True)
            button.clicked.connect(lambda checked=False, position=index: self.pages.setCurrentIndex(position))
            group.addButton(button)
            self.navigation.append(button)
            side.addWidget(button)
        self.navigation[0].setChecked(True)
        side.addStretch()
        self.sidebar_summary = label("", "sidebarSummary", True)
        side.addWidget(self.sidebar_summary)
        side.addWidget(label("Your passwords stay in this computer's keyring.", "sidebarNote", True))
        layout.addWidget(sidebar)
        workspace = W.QWidget()
        workspace.setObjectName("workspace")
        main = W.QVBoxLayout(workspace)
        main.setContentsMargins(28, 27, 28, 22)
        main.setSpacing(20)
        header = W.QHBoxLayout()
        heading = W.QVBoxLayout()
        heading.setSpacing(6)
        heading.addWidget(label("YOUR WORKSPACE", "eyebrow"))
        heading.addWidget(label("Connect to your company", "pageTitle"))
        header.addLayout(heading)
        header.addStretch()
        self.mode_badge = label("", "eyebrow")
        header.addWidget(self.mode_badge)
        main.addLayout(header)
        hero = W.QFrame()
        hero.setObjectName("hero")
        hero_box = W.QVBoxLayout(hero)
        hero_box.setContentsMargins(24, 21, 24, 19)
        hero_box.setSpacing(11)
        row = W.QHBoxLayout()
        status_box = W.QVBoxLayout()
        status_box.setSpacing(7)
        self.badge = label("●  DISCONNECTED", "heroBadge")
        self.status = label("Disconnected", "heroTitle")
        self.detail = label(self.status_message, "heroDetail", True)
        status_box.addWidget(self.badge)
        status_box.addWidget(self.status)
        status_box.addWidget(self.detail)
        row.addLayout(status_box, 1)
        row.addSpacing(12)
        self.toggle = W.QPushButton("Connect")
        self.toggle.setObjectName("toggle")
        self.toggle.setCheckable(True)
        self.toggle.clicked.connect(self.toggle_clicked)
        row.addWidget(self.toggle)
        hero_box.addLayout(row)
        self.route_preview = label("", "routePreview", True)
        hero_box.addWidget(self.route_preview)
        main.addWidget(hero)
        self.pages = W.QStackedWidget()
        self.pages.addWidget(self.build_route_page(settings))
        self.pages.addWidget(self.build_settings_page(settings))
        self.pages.addWidget(self.build_activity_page())
        main.addWidget(self.pages, 1)
        footer = W.QHBoxLayout()
        self.saved_status = label("Saved on this computer", "muted")
        footer.addWidget(self.saved_status)
        footer.addStretch()
        self.save_button = W.QPushButton("Save changes")
        self.save_button.setObjectName("primary")
        self.save_button.clicked.connect(self.save_clicked)
        footer.addWidget(self.save_button)
        main.addLayout(footer)
        layout.addWidget(workspace, 1)
        self.update_route()

    def build_route_page(self, settings):
        page = W.QWidget()
        box = W.QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        heading = W.QHBoxLayout()
        titles = W.QVBoxLayout()
        titles.addWidget(label("Connection route", "sectionTitle"))
        titles.addWidget(label("Servers are reached in order, from top to bottom.", "muted"))
        heading.addLayout(titles, 1)
        self.add_button = W.QPushButton("+  Add server")
        self.add_button.clicked.connect(self.add_server)
        heading.addWidget(self.add_button)
        box.addLayout(heading)
        modes = W.QHBoxLayout()
        self.device_vpn = W.QCheckBox("Device VPN")
        self.device_vpn.setChecked(settings.device_vpn)
        self.relay_udp = W.QCheckBox("Relay UDP")
        self.relay_udp.setChecked(settings.relay_udp)
        self.mode_description = label("", "muted", True)
        for option in (self.device_vpn, self.relay_udp):
            modes.addWidget(option)
            option.toggled.connect(self.preferences_changed)
        modes.addWidget(self.mode_description, 1)
        box.addLayout(modes)
        self.route_scroll = W.QScrollArea()
        self.route_scroll.setWidgetResizable(True)
        self.route_scroll.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.route_container = W.QWidget()
        self.route_container.setObjectName("routeContainer")
        self.route_layout = W.QVBoxLayout(self.route_container)
        self.route_layout.setContentsMargins(0, 2, 9, 2)
        self.route_layout.setSpacing(12)
        self.route_layout.setAlignment(QtCore.Qt.AlignmentFlag.AlignTop)
        self.route_scroll.setWidget(self.route_container)
        box.addWidget(self.route_scroll, 1)
        for server in settings.servers:
            self.insert_server(server)
        return page

    def surface(self, title, description):
        frame = W.QFrame()
        frame.setObjectName("surface")
        box = W.QVBoxLayout(frame)
        box.setContentsMargins(23, 20, 23, 22)
        box.setSpacing(12)
        box.addWidget(label(title, "sectionTitle"))
        box.addWidget(label(description, "muted", True))
        return frame, box

    def build_settings_page(self, settings):
        page = W.QWidget()
        box = W.QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(15)
        self.settings_surface, sites = self.surface("Company sites", "Open internal tools in your dedicated company browser.")
        self.keycloak = W.QLineEdit(settings.keycloak_url)
        self.swagger = W.QLineEdit(settings.swagger_url)
        self.keycloak.setPlaceholderText("https://keycloak.example.com/admin/")
        self.swagger.setPlaceholderText("https://service.example.com/swagger-ui/")
        self.keycloak_button = W.QPushButton("Open Keycloak")
        self.swagger_button = W.QPushButton("Open Swagger")
        for name, field, button in (("KEYCLOAK", self.keycloak, self.keycloak_button), ("SWAGGER", self.swagger, self.swagger_button)):
            sites.addWidget(label(name, "fieldLabel"))
            row = W.QHBoxLayout()
            field.setMinimumHeight(36)
            field.textEdited.connect(self.mark_dirty)
            row.addWidget(field, 1)
            row.addWidget(button)
            sites.addLayout(row)
        self.keycloak_button.clicked.connect(lambda: self.open_browser(self.active_settings.keycloak_url))
        self.swagger_button.clicked.connect(lambda: self.open_browser(self.active_settings.swagger_url))
        box.addWidget(self.settings_surface)
        self.preferences_surface, preferences = self.surface("Connection preferences", "Your route and credentials are managed locally.")
        self.remember = W.QCheckBox("Remember server passwords in the system keyring")
        self.remember.setChecked(settings.remember_passwords)
        self.reconnect = W.QCheckBox("Reconnect automatically if the connection drops")
        self.reconnect.setChecked(settings.reconnect)
        self.auto_browser = W.QCheckBox("Open Keycloak after connecting")
        self.auto_browser.setChecked(settings.auto_browser)
        for option in (self.remember, self.reconnect, self.auto_browser):
            option.toggled.connect(self.mark_dirty)
            preferences.addWidget(option)
        port_row = W.QHBoxLayout()
        port_row.addWidget(label("Local proxy port", "muted"))
        self.port = PortInput()
        self.port.setRange(1024, 65535)
        self.port.setValue(settings.socks_port)
        self.port.setMaximumWidth(110)
        self.port.setButtonSymbols(W.QAbstractSpinBox.ButtonSymbols.NoButtons)
        self.port.setMinimumHeight(36)
        self.port.valueChanged.connect(self.preferences_changed)
        port_row.addWidget(self.port)
        port_row.addStretch()
        preferences.addLayout(port_row)
        box.addWidget(self.preferences_surface)
        box.addStretch()
        return page

    def build_activity_page(self):
        page = W.QWidget()
        box = W.QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        header = W.QHBoxLayout()
        header.addWidget(label("Connection activity", "sectionTitle"), 1)
        clear = W.QPushButton("Clear activity")
        clear.clicked.connect(lambda: self.log_view.clear())
        header.addWidget(clear)
        box.addLayout(header)
        box.addWidget(label("Live status for this session. Passwords are never shown here.", "muted"))
        self.log_view = W.QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(160)
        box.addWidget(self.log_view, 1)
        return page

    def insert_server(self, endpoint, password=""):
        card = ServerCard(endpoint, password)
        card.changed.connect(self.route_changed)
        card.move_requested.connect(self.move_server)
        card.remove_requested.connect(self.remove_server)
        self.server_cards.append(card)
        self.route_layout.addWidget(card)
        return card

    def add_server(self):
        card = self.insert_server(Endpoint("", 22, "", f"Server {len(self.server_cards) + 1}"))
        self.update_route()
        self.mark_dirty()
        QtCore.QTimer.singleShot(0, lambda: self.route_scroll.ensureWidgetVisible(card))
        card.host.setFocus()

    def remove_server(self, card):
        if len(self.server_cards) <= 1:
            return
        self.server_cards.remove(card)
        self.route_layout.removeWidget(card)
        card.deleteLater()
        self.update_route()
        self.mark_dirty()

    def move_server(self, card, offset):
        index = self.server_cards.index(card)
        target = index + offset
        if 0 <= target < len(self.server_cards):
            self.server_cards.pop(index)
            self.server_cards.insert(target, card)
            self.route_layout.removeWidget(card)
            self.route_layout.insertWidget(target, card)
            self.update_route()
            self.mark_dirty()

    def route_changed(self):
        self.update_route()
        self.mark_dirty()

    def preferences_changed(self):
        self.update_route()
        self.mark_dirty()

    def update_route(self):
        count = len(self.server_cards)
        names = []
        for index, card in enumerate(self.server_cards):
            card.set_position(index, count)
            names.append(f"{index + 1:02d} {card.endpoint().display_name(index)}")
        if count > 4:
            names = [*names[:2], f"+{count - 3} more", names[-1]]
        vpn = self.device_vpn.isChecked()
        self.mode_badge.setText("DEVICE VPN" if vpn else "PROXY ONLY")
        self.relay_udp.setEnabled(vpn and self.device_vpn.isEnabled())
        self.mode_description.setText(
            "Only the company browser and configured proxy clients use SSH." if not vpn else
            "UDP runs a temporary Python 3 command on the final server. No installation." if self.relay_udp.isChecked()
            else "All apps use the VPN for TCP and DNS. Other UDP is blocked.")
        self.route_preview.setText("This computer   →   " + "   →   ".join(names) + ("   →   Internet" if vpn else "   →   Company sites"))
        mode = "Device VPN" if vpn else "Local proxy"
        self.sidebar_summary.setText(f"{count} server{'s' if count != 1 else ''} in your route\n{mode} · {self.port.value()}")

    def mark_dirty(self, *_):
        self.saved_status.setText("Unsaved changes")

    def collect(self):
        return Settings(tuple(card.endpoint() for card in self.server_cards), self.port.value(),
                        self.keycloak.text().strip(), self.swagger.text().strip(), self.reconnect.isChecked(),
                        self.auto_browser.isChecked(), self.remember.isChecked(),
                        self.device_vpn.isChecked(), self.relay_udp.isChecked())

    def passwords(self):
        return {card.endpoint().credential_key(): card.password.text() for card in self.server_cards if card.password.text()}

    def run_job(self, function, success, failure=None):
        self.job_number += 1
        number = self.job_number
        self.jobs[number] = (success, failure or self.show_error)
        def execute():
            try:
                value, error = function(), None
            except Exception as exception:
                value, error = None, str(exception)
            try:
                self.signals.result.emit(number, value, error)
            except RuntimeError:
                pass
        threading.Thread(target=execute, daemon=True).start()

    def job_result(self, number, value, error):
        callbacks = self.jobs.pop(number, None)
        if callbacks and not self.closing:
            callbacks[1](error) if error else callbacks[0](value)

    def credentials_loaded(self, passwords):
        for card in self.server_cards:
            key = card.endpoint().credential_key()
            if key in passwords and not card.password.text():
                card.password.setText(passwords[key])
        self.loading = False
        self.render_status()
        if passwords:
            self.log("Saved server passwords loaded from the system keyring.")
        if self.resume and all(card.password.text() for card in self.server_cards):
            QtCore.QTimer.singleShot(0, self.toggle.click)

    def credentials_failed(self, error):
        self.loading = False
        self.remember.setChecked(False)
        self.render_status()
        self.log("The keyring is unavailable. Enter passwords for this session only.")

    def set_editable(self, enabled):
        self.relay_udp.setEnabled(enabled and self.device_vpn.isChecked())
        for widget in (self.device_vpn, self.route_container, self.add_button, self.preferences_surface, self.port, self.keycloak, self.swagger, self.save_button):
            widget.setEnabled(enabled)

    def persist(self, settings, passwords, remember):
        if remember:
            SecretVault().save(settings, passwords)
        else:
            try:
                SecretVault().clear()
            except Exception:
                pass
        save_settings(settings)

    def save_clicked(self):
        try:
            settings = self.collect()
            settings.validate()
        except ValueError as error:
            self.show_error(str(error))
            return
        passwords, remember = self.passwords(), self.remember.isChecked()
        self.saving = True
        self.saved_status.setText("Saving changes…")
        self.render_status()
        def done(_):
            self.saving = False
            self.render_status()
            self.saved_status.setText("All changes saved")
            self.log("Route and preferences saved on this computer.")
        def failed(error):
            self.saving = False
            self.render_status()
            self.show_error("Could not save your changes. Check keyring access.\n" + error)
        self.run_job(lambda: self.persist(settings, passwords, remember), done, failed)

    def toggle_clicked(self, checked):
        self.attempt_number += 1
        attempt = self.attempt_number
        if not checked:
            self.pending_connect = False
            self.on_state("stopping", "Closing every server connection…")
            if self.controller:
                self.controller.stop()
            else:
                self.on_state("disconnected", "Connection is off")
                self.on_finished()
            return
        try:
            settings = self.collect()
            settings.validate()
            passwords = self.passwords()
            for index, card in enumerate(self.server_cards):
                value = card.password.text()
                if not value:
                    raise ValueError(f"Enter the password for server {index + 1} ({card.endpoint().display_name(index)}).")
                if '\n' in value or '\r' in value:
                    raise ValueError("Passwords cannot contain a newline.")
        except ValueError as error:
            self.toggle.setChecked(False)
            self.show_error(str(error))
            return
        self.pending_connect = True
        self.auto_opened = False
        self.active_settings = settings
        self.session_passwords = dict(passwords)
        self.on_state("preparing", "Saving your route and preparing the connection…")
        remember = self.remember.isChecked()
        def ready(_):
            if not self.pending_connect or attempt != self.attempt_number:
                return
            self.pending_connect = False
            self.saved_status.setText("All changes saved")
            self.controller = TunnelController(settings, passwords, self.signals.state.emit,
                                               self.signals.log.emit, self.signals.finished.emit)
            self.controller.start()
        def failed(error):
            if not self.pending_connect or attempt != self.attempt_number:
                return
            self.pending_connect = False
            self.on_state("error", "Could not save passwords. Check the system keyring.")
            self.on_finished()
            self.show_error(error)
        self.run_job(lambda: self.persist(settings, passwords, remember), ready, failed)

    def on_state(self, state, message):
        self.current_state, self.status_message = state, message
        self.render_status()
        if (state == "connected" and self.active_settings.auto_browser
                and self.active_settings.keycloak_url.strip() and not self.auto_opened):
            self.auto_opened = True
            self.open_browser(self.active_settings.keycloak_url)
        if state in ("connected", "error", "reconnecting"):
            self.log(message)

    def render_status(self):
        state = self.current_state
        active = state in ("connected", "connecting", "reconnecting", "preparing", "stopping")
        connected = state == "connected"
        titles = {"connected": "You're connected", "connecting": "Making the connection", "preparing": "Getting ready",
                  "reconnecting": "Reconnecting", "stopping": "Disconnecting", "error": "Let's check your connection"}
        self.status.setText(titles.get(state, "Disconnected"))
        self.detail.setText(self.status_message)
        self.badge.setText("●  " + {"connected": "CONNECTED", "error": "NEEDS ATTENTION", "preparing": "PREPARING",
                            "connecting": "CONNECTING", "reconnecting": "RECONNECTING", "stopping": "DISCONNECTING"}.get(state, "DISCONNECTED"))
        self.badge.setStyleSheet("color: #c2e4cf;" if connected else "color: #f0b7a4;" if state == "error" else "")
        self.toggle.setChecked(active)
        self.toggle.setEnabled(not self.loading and not self.saving and state != "stopping")
        self.toggle.setText("Disconnect" if connected else "Disconnecting…" if state == "stopping" else "Cancel" if active else "Connect")
        self.keycloak_button.setEnabled(connected and bool(self.active_settings.keycloak_url.strip()))
        self.swagger_button.setEnabled(connected and bool(self.active_settings.swagger_url.strip()))
        self.set_editable(not active and not self.loading and not self.saving)

    def on_finished(self):
        self.controller = None
        self.pending_connect = False
        self.session_passwords.clear()
        self.render_status()
        if self.exit_after_disconnect:
            self.close()

    def open_browser(self, url):
        if self.current_state != "connected" or not self.active_settings:
            return
        try:
            subprocess.Popen(browser_command(self.active_settings, url), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=os.name == "posix")
            self.log("Opened the site in the dedicated company browser.")
        except Exception as error:
            self.show_error(str(error))

    def redact(self, text):
        for value in set(self.session_passwords.values()) | set(self.passwords().values()):
            if value:
                text = text.replace(value, "[hidden]")
        return text

    def log(self, text):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_view.appendPlainText(f"{timestamp}  {self.redact(str(text))}")

    def show_error(self, message):
        show_dialog(self, self.redact(message), W.QMessageBox.Icon.Warning)

    def closeEvent(self, event):
        self.pending_connect = False
        controller = self.controller
        if controller and controller.is_alive():
            self.exit_after_disconnect = True
            self.on_state("stopping", "Closing every server connection before exit…")
            controller.stop()
            event.ignore()
            return
        self.closing = True
        event.accept()


def show_dialog(parent, message, icon=W.QMessageBox.Icon.Information):
    dialog = W.QMessageBox(parent)
    dialog.setIcon(icon)
    dialog.setWindowTitle("Company Connect")
    dialog.setText(message)
    dialog.addButton("OK", W.QMessageBox.ButtonRole.AcceptRole)
    dialog.exec()


def main():
    os.umask(0o077)
    app = W.QApplication(sys.argv)
    app.setApplicationName("Company Connect")
    app.setDesktopFileName("company-connect")
    app.setOrganizationName("Local Tools")
    app.setLayoutDirection(QtCore.Qt.LayoutDirection.LeftToRight)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    from version import VERSION
    app.setApplicationVersion(VERSION)
    if "--smoke-test" in sys.argv:
        from release_smoke import run
        return run(app, MainWindow, STYLE)
    window = None
    instance = SingleInstance(lambda: show_existing_window(window) if window is not None else None)
    try:
        if not instance.start():
            return 0
    except InstanceUnavailable as error:
        show_dialog(None, str(error))
        return 1
    window = MainWindow(resume="--resume" in sys.argv)
    app.aboutToQuit.connect(instance.close)
    signal.signal(signal.SIGTERM, lambda *_: window.close())
    signal.signal(signal.SIGINT, lambda *_: window.close())
    timer = QtCore.QTimer()
    timer.timeout.connect(lambda: None)
    timer.start(250)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
