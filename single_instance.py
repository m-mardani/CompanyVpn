"""Per-user instance lock with an authenticated, loopback-only activation channel."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time

from PySide6 import QtCore


class InstanceUnavailable(RuntimeError):
    pass


def user_identity():
    if hasattr(os, 'getuid'):
        return str(os.getuid())
    return hashlib.sha256(str(Path.home()).encode()).hexdigest()[:12]


def show_existing_window(window):
    """Restore the same window without changing its route or connection state."""
    state = window.windowState()
    if state & QtCore.Qt.WindowState.WindowMinimized:
        window.setWindowState(state & ~QtCore.Qt.WindowState.WindowMinimized)
    window.show()
    window.raise_()
    window.activateWindow()
    if window.windowHandle():
        window.windowHandle().requestActivate()


class SingleInstance(QtCore.QObject):
    requested = QtCore.Signal(object)

    def __init__(self, on_activate, *, runtime_dir=None, server_name=None, parent=None):
        super().__init__(parent)
        identity = user_identity()
        runtime = Path(runtime_dir or os.environ.get('XDG_RUNTIME_DIR', tempfile.gettempdir()))
        stem = server_name or f'company-connect-{identity}'
        self.lock = QtCore.QLockFile(str(runtime / f'company-connect-{identity}.lock'))
        self.address_file = runtime / f'{stem}.activation.json'
        self.on_activate = on_activate
        self.primary = False
        self.listener = None
        self.thread = None
        self.stopping = threading.Event()
        self.requested.connect(self._activate_on_gui)

    def start(self, timeout_ms=2000):
        if self.lock.tryLock(0):
            return self._listen()
        deadline = time.monotonic() + timeout_ms / 1000
        while time.monotonic() < deadline:
            if self._activate(0.25):
                return False
            if self.lock.tryLock(0):
                return self._listen()
            QtCore.QThread.msleep(40)
        raise InstanceUnavailable(
            'The existing Company Connect window is not responding or is from an older version. '
            'Close that instance normally, then open the app again. Your saved route is retained.'
        )

    def _listen(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temporary = None
        try:
            listener.bind(('127.0.0.1', 0))
            listener.listen(4)
            listener.settimeout(.25)
            self.token = secrets.token_hex(32)
            metadata = {'port': listener.getsockname()[1], 'token': self.token}
            fd, temporary = tempfile.mkstemp(prefix='.company-connect-', dir=self.address_file.parent)
            with os.fdopen(fd, 'w') as stream:
                json.dump(metadata, stream)
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.address_file)
        except Exception:
            listener.close()
            self.lock.unlock()
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)
            raise InstanceUnavailable('The local app activation channel could not be started.') from None
        self.listener = listener
        self.primary = True
        self.stopping.clear()
        self.thread = threading.Thread(target=self._serve, name='company-activation', daemon=True)
        self.thread.start()
        return True

    def _activate(self, timeout):
        try:
            if hasattr(os, 'getuid') and self.address_file.stat().st_uid != os.getuid():
                return False
            with self.address_file.open() as stream:
                metadata = json.loads(stream.read(1024))
            port, token = metadata['port'], metadata['token']
            if not isinstance(port, int) or not 1 <= port <= 65535:
                return False
            if not isinstance(token, str) or len(token) != 64:
                return False
            with socket.create_connection(('127.0.0.1', port), timeout=timeout) as client:
                request = {'command': 'activate', 'secret': token,
                           'activation_token': os.environ.get('XDG_ACTIVATION_TOKEN', '')[:1024]}
                client.sendall(json.dumps(request).encode() + b'\n')
                client.settimeout(1)
                reply = bytearray()
                while len(reply) < 16:
                    part = client.recv(16 - len(reply))
                    if not part:
                        break
                    reply.extend(part)
                    if b'\n' in reply:
                        return reply == b'activated\n'
        except (OSError, ValueError, KeyError, TypeError, UnicodeError):
            pass
        return False

    def _serve(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with client:
                try:
                    client.settimeout(.5)
                    data = bytearray()
                    while len(data) < 2048:
                        part = client.recv(2048 - len(data))
                        if not part:
                            break
                        data.extend(part)
                        if b'\n' in data:
                            break
                    request = json.loads(bytes(data))
                    if not isinstance(request, dict) or request.get('command') != 'activate':
                        continue
                    secret = request.get('secret', '')
                    if not isinstance(secret, str) or not hmac.compare_digest(secret.encode(), self.token.encode()):
                        continue
                    token = request.get('activation_token', '')
                    if not isinstance(token, str) or len(token) > 1024 or '\0' in token:
                        continue
                    complete = threading.Event()
                    complete.activation_token = token
                    complete.activated = False
                    self.requested.emit(complete)
                    if complete.wait(1) and complete.activated:
                        client.sendall(b'activated\n')
                except (OSError, ValueError, UnicodeError):
                    pass

    @QtCore.Slot(object)
    def _activate_on_gui(self, complete):
        previous = os.environ.get('XDG_ACTIVATION_TOKEN')
        try:
            if self.primary:
                if complete.activation_token:
                    os.environ['XDG_ACTIVATION_TOKEN'] = complete.activation_token
                self.on_activate()
                complete.activated = True
        finally:
            if previous is None:
                os.environ.pop('XDG_ACTIVATION_TOKEN', None)
            else:
                os.environ['XDG_ACTIVATION_TOKEN'] = previous
            complete.set()

    def close(self):
        if self.primary:
            self.primary = False
            self.stopping.set()
            self.listener.close()
            if self.thread:
                self.thread.join(timeout=.3)
            self.address_file.unlink(missing_ok=True)
            self.lock.unlock()
