"""Unprivileged controller for a single lifetime-bound OS routing helper."""
import asyncio
import hmac
import json
import os
import secrets
import shlex
import subprocess
import sys
from pathlib import Path

from core import TunnelFailure
from vpn_bridge import PacketBridge
from vpn_helper import ENGINE

ERRORS = {
    "engine": "Could not create the virtual network adapter. Check administrator access and the VPN driver.",
    "routes": "Could not install the VPN routes. Disconnect other VPNs and check network policy.",
    "firewall": "Could not enable outbound protection. Check the system firewall.",
    "dns": "Could not configure the VPN resolver. Check the system DNS service.",
    "probe": "The virtual network failed its DNS check.",
    "running": "The VPN packet engine stopped unexpectedly.",
}


def launch(port, nonce):
    args = [str(port), nonce]
    if getattr(sys, "frozen", False):
        command = [sys.executable, "--vpn-helper", *args]
    else:
        command = [sys.executable, "-I", str(Path(__file__).with_name("vpn_helper.py")), *args]
    env = os.environ.copy()
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if sys.platform == "win32":
        import ctypes
        execute = ctypes.windll.shell32.ShellExecuteW
        execute.restype = ctypes.c_void_p
        result = execute(None, "runas", command[0], subprocess.list2cmdline(command[1:]), None, 0)
        if not result or result <= 32:
            raise OSError("Administrator approval declined")
        return None
    if sys.platform == "darwin":
        command = ["/usr/bin/osascript", "-e", "on run argv", "-e",
                   "do shell script (item 1 of argv) with administrator privileges",
                   "-e", "end run", shlex.join(command)]
    elif os.geteuid() != 0:
        command = ["/usr/bin/pkexec", *command]
    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env)


class DeviceVPN:
    def __init__(self, log):
        self.bridge = PacketBridge()
        self.log = log
        self.reader = self.writer = self.monitor = self.process = None
        self.nonce = secrets.token_hex(32)
        self.arrived = asyncio.Event()

    async def accept(self, reader, writer):
        try:
            greeting = await asyncio.wait_for(reader.readline(), 3)
            if self.writer is None and hmac.compare_digest(greeting, self.nonce.encode() + b"\n"):
                self.reader, self.writer = reader, writer
                self.arrived.set()
                return
        except (OSError, ValueError, asyncio.TimeoutError):
            pass
        writer.close()

    async def start(self, peer, ssh_port):
        if not ENGINE.is_file():
            raise TunnelFailure("VPN engine missing. Install a release package or run python tools/build_vpn.py.", False)
        private_port = await self.bridge.listen()
        server = await asyncio.start_server(self.accept, "127.0.0.1", 0, limit=512)
        try:
            try:
                port = server.sockets[0].getsockname()[1]
                self.process = await asyncio.to_thread(launch, port, self.nonce)
                for _ in range(600):
                    if self.arrived.is_set():
                        break
                    if self.process and self.process.poll() is not None:
                        raise OSError
                    await asyncio.sleep(.2)
                else:
                    raise asyncio.TimeoutError
            finally:
                # asyncio.Server.wait_closed() also waits for established clients
                # on Python 3.12+. Keep the authenticated control connection alive.
                server.close()
            self.writer.write(json.dumps([peer, ssh_port, private_port, self.bridge.secret]).encode() + b"\n")
            response = await asyncio.wait_for(self.reader.readline(), 100)
            if response != b"READY\n":
                stage = response.decode(errors="replace").strip().removeprefix("ERROR ")
                raise TunnelFailure(ERRORS.get(stage, "The VPN helper stopped during setup."), False)
            self.monitor = asyncio.create_task(self.reader.readline())
        except (OSError, asyncio.TimeoutError) as exc:
            raise TunnelFailure("Device VPN needs administrator permission and a working routing helper.", False) from exc

    async def close(self):
        async def wait_for_cleanup():
            self.writer.write(b"STOP\n")
            await self.writer.drain()
            # A cancelled startup may still have a READY or ERROR line queued.
            while True:
                status = await self.reader.readline()
                if status == b"STOPPED\n":
                    return
                if not status or status == b"CLEANUP_ERROR\n":
                    raise OSError

        try:
            if self.monitor:
                self.monitor.cancel()
                await asyncio.gather(self.monitor, return_exceptions=True)
            if self.writer:
                await asyncio.wait_for(wait_for_cleanup(), timeout=45)
        except (OSError, asyncio.TimeoutError) as exc:
            raise TunnelFailure("VPN cleanup could not be confirmed. Check network settings before reconnecting.", False) from exc
        finally:
            if self.writer:
                self.writer.close()
            await self.bridge.close()
            if self.process:
                try:
                    await asyncio.to_thread(self.process.wait, 2)
                except subprocess.TimeoutExpired:
                    pass
