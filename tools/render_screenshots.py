#!/usr/bin/env python3
"""Render previews without loading user settings, keyring or network data."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from pathlib import Path
import sys
import time
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PySide6 import QtWidgets as W
import app as desktop
from core import Endpoint, Settings


class EmptyVault:
    def load(self, settings):
        return {}


def process_events(application, seconds=0.15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        application.processEvents()
        time.sleep(0.01)


def render(application, settings, directory, name, page=0):
    def immediate_job(self, function, success, failure=None):
        # Keep every fixture call inside the patches; no background job can
        # outlive them and accidentally access the user's actual keyring.
        success(function())
    with mock.patch.object(desktop, "load_settings", return_value=settings), \
         mock.patch.object(desktop, "SecretVault", EmptyVault), \
         mock.patch.object(desktop, "save_settings"), \
         mock.patch.object(desktop.MainWindow, "run_job", immediate_job):
        window = desktop.MainWindow()
        window.resize(1160, 940)
        window.show()
        process_events(application)
        window.navigation[page].click()
        process_events(application)
        window.log_view.clear()
        if not window.grab().save(str(directory / name)):
            raise RuntimeError(f"Could not save {name}")
        window.close()
        application.processEvents()


def main():
    application = W.QApplication.instance() or W.QApplication([])
    application.setStyle("Fusion")
    application.setStyleSheet(desktop.STYLE)
    directory = ROOT / "docs/images"
    directory.mkdir(parents=True, exist_ok=True)
    examples = Settings(
        servers=(Endpoint("192.0.2.10", 22, "demo", "Example bastion"),
                 Endpoint("198.51.100.20", 2222, "operator", "Internal gateway")),
        keycloak_url="https://keycloak.example.test/admin/",
        swagger_url="https://service.example.test/swagger-ui/",
        auto_browser=False,
    )
    render(application, examples, directory, "connection-route.png")
    render(application, examples, directory, "sites-settings.png", page=1)
    render(application, Settings(), directory, "first-launch.png")
    print("Rendered three previews with blank settings and documentation examples only.")


if __name__ == "__main__":
    main()
