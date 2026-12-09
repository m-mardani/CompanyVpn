"""Real local IPC between disposable processes. Never touch the live app lock."""
import os
import json
import socket
os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PySide6 import QtCore, QtWidgets
from single_instance import SingleInstance, InstanceUnavailable, show_existing_window

application = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


class SingleInstanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.name = 'company-connect-test-' + uuid.uuid4().hex
        self.guards, self.children = [], []

    def tearDown(self):
        for guard in self.guards:
            guard.close()
        for child in self.children:
            if child.poll() is None:
                child.communicate('\n', timeout=5)
            for pipe in (child.stdin, child.stdout, child.stderr):
                if pipe is not None and not pipe.closed:
                    pipe.close()
        application.processEvents()
        self.temporary.cleanup()

    def guard(self, callback=lambda: None):
        guard = SingleInstance(callback, runtime_dir=self.directory, server_name=self.name)
        self.guards.append(guard)
        return guard

    def child(self, body):
        prelude = '''import os,sys
from PySide6 import QtCore
from single_instance import SingleInstance
app=QtCore.QCoreApplication([])
guard=SingleInstance(lambda: None,runtime_dir=sys.argv[1],server_name=sys.argv[2])
'''
        child = subprocess.Popen([sys.executable, '-u', '-c', prelude + body,
                                  str(self.directory), self.name], cwd=ROOT,
                                 env={**os.environ, 'QT_QPA_PLATFORM': 'offscreen'},
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        self.children.append(child)
        return child

    def finish(self, child):
        deadline = time.monotonic() + 5
        while child.poll() is None and time.monotonic() < deadline:
            application.processEvents()
            time.sleep(.01)
        self.assertIsNotNone(child.poll(), 'IPC client did not finish')
        stdout, stderr = child.communicate(timeout=1)
        self.assertEqual(child.returncode, 0, stderr)
        return stdout

    def test_second_launch_restores_same_window_without_replacing_connection(self):
        window = QtWidgets.QWidget()
        window.controller = object()
        connection = window.controller
        calls = []
        def activate():
            calls.append(os.environ.get('XDG_ACTIVATION_TOKEN'))
            show_existing_window(window)
        first = self.guard(activate)
        self.assertTrue(first.start())
        window.showMinimized()
        application.processEvents()
        window.hide()
        second = self.child('os.environ["XDG_ACTIVATION_TOKEN"]="fixture-activation-token"\nassert guard.start() is False\nprint("activated")\n')
        self.assertIn('activated', self.finish(second))
        self.assertEqual(calls, ['fixture-activation-token'])
        self.assertNotEqual(os.environ.get('XDG_ACTIVATION_TOKEN'), 'fixture-activation-token')
        self.assertTrue(window.isVisible())
        self.assertFalse(window.isMinimized())
        self.assertIs(window.controller, connection)
        self.assertTrue(first.primary)
        window.close()

    def test_invalid_activation_token_cannot_raise_the_window(self):
        calls = []
        guard = self.guard(lambda: calls.append(True))
        self.assertTrue(guard.start())
        metadata = json.loads(guard.address_file.read_text())
        with socket.create_connection(('127.0.0.1', metadata['port']), timeout=1) as client:
            client.sendall(json.dumps({'command':'activate','secret':'0'*64}).encode()+b'\n')
            self.assertEqual(client.recv(16), b'')
        application.processEvents()
        self.assertEqual(calls, [])

    def test_crashed_process_lock_and_socket_are_recovered(self):
        crashed = self.child('assert guard.start()\nprint("ready",flush=True)\nos._exit(0)\n')
        crashed.wait(timeout=5)
        self.assertEqual(crashed.returncode, 0)
        recovered = self.guard()
        self.assertTrue(recovered.start())
        recovered.close()
        self.assertTrue(self.guard().start())

    def test_activation_waits_for_first_process_to_finish_starting(self):
        first = self.child('''assert guard.lock.tryLock(0)
def activate():
    print("raised",flush=True)
    QtCore.QTimer.singleShot(100,app.quit)
guard.on_activate=activate
print("locked",flush=True)
QtCore.QTimer.singleShot(300,guard._listen)
app.exec()
guard.close()
''')
        self.assertEqual(first.stdout.readline().strip(), 'locked')
        self.assertFalse(self.guard().start())
        self.assertIn('raised', self.finish(first))

    def test_live_legacy_instance_is_not_killed_or_unlocked(self):
        legacy = self.child('assert guard.lock.tryLock(0)\nprint("locked",flush=True)\nsys.stdin.readline()\nguard.lock.unlock()\n')
        self.assertEqual(legacy.stdout.readline().strip(), 'locked')
        with self.assertRaises(InstanceUnavailable):
            self.guard().start(timeout_ms=150)
        self.assertIsNone(legacy.poll())
        self.assertFalse(self.guard().lock.tryLock(0))
        legacy.communicate('\n',timeout=5)


if __name__ == '__main__':
    unittest.main(verbosity=2)
