"""Offline bundle check: no real settings, credentials or network connections."""
import importlib
import json
from pathlib import Path
import sys
from unittest import mock


def run(application, window_class, style):
    from core import Settings
    from version import VERSION
    import asyncssh
    import keyring
    from native_transport import NativeTunnelController
    module = sys.modules[window_class.__module__]
    class EmptyVault:
        def load(self, settings): return {}
    def immediate(self, function, success, failure=None): success(function())
    with mock.patch.object(module, 'load_settings', return_value=Settings()), \
         mock.patch.object(module, 'SecretVault', EmptyVault), \
         mock.patch.object(window_class, 'run_job', immediate):
        window = window_class()
        window.show()
        application.processEvents()
        assert len(window.server_cards) == 1
        assert not window.server_cards[0].host.text()
        assert not window.server_cards[0].user.text()
        assert not window.keycloak.text()
        assert window.toggle.isEnabled()
        window.close()
    result = {'status': 'ok', 'platform': sys.platform, 'version': VERSION,
              'transport': 'asyncssh', 'blank_defaults': True}
    if '--smoke-report' in sys.argv:
        path = Path(sys.argv[sys.argv.index('--smoke-report') + 1])
        path.write_text(json.dumps(result, indent=2))
    if sys.stdout: print(json.dumps(result))
    return 0
