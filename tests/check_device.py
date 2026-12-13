"""Short-lived system routing check. Only for disposable GitHub-hosted VMs."""
import dataclasses
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import device_vpn
import vpn_helper
from test_core import Fixture, TestServer

HOST = "vpn-check.example.com"
DESTINATIONS = ("192.0.2.123", "2001:db8::123", HOST)


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("This check is only for disposable GitHub-hosted VMs.")
    bundled = len(sys.argv) == 2 and sys.argv[1] == "--bundled"
    fixture = Fixture(2)
    states = []
    original = TestServer.connection_requested
    launch = device_vpn.launch
    install = device_vpn.DeviceVPN.start

    async def test_adapter(vpn, peer, port):
        # Exercise non-loopback route pinning without contacting any external server.
        await install(vpn, "192.0.2.77" if bundled else peer, port)

    def request(self, host, port, *args):
        if self.index == 1 and host in DESTINATIONS and port == 27603:
            fixture.forwards[self.index].append((host,port))
            return self.conn.forward_connection("127.0.0.1", fixture.http.server_port)
        return original(self, host, port, *args)

    def record(self, conn):
        self.conn = conn
        fixture.connections.append(conn)

    def elevate(port, nonce):
        if bundled:
            binary = {"win32": "dist/CompanyConnect/CompanyConnect.exe",
                      "darwin": "dist/CompanyConnect.app/Contents/MacOS/CompanyConnect",
                      "linux": "dist/CompanyConnect/CompanyConnect"}[sys.platform]
            command = [str(Path(binary).resolve()), "--vpn-helper", str(port), nonce]
            if sys.platform == "win32":
                import ctypes
                if not ctypes.windll.shell32.IsUserAnAdmin():
                    raise RuntimeError("Disposable Windows VM needs administrator privileges")
                return subprocess.Popen(command)
        elif sys.platform == "win32":
            return launch(port, nonce)
        else:
            command = [sys.executable, "-I", str(Path(vpn_helper.__file__)), str(port), nonce]
        return subprocess.Popen(["sudo", "-n", *command])

    def check(host):
        with socket.create_connection((host, 27603), timeout=5) as conn:
            conn.sendall(b"GET / HTTP/1.0\r\nHost: vpn-check.example.com\r\n\r\n")
            data = bytearray()
            while packet := conn.recv(4096):
                data.extend(packet)
            assert b"NESTED_SSH_OK" in data, "Device request did not reach the fixture"

    with tempfile.TemporaryDirectory() as folder, patch.object(device_vpn, "launch", elevate), \
            patch.object(device_vpn.DeviceVPN,"start",test_adapter), \
            patch.object(TestServer,"connection_made",record), patch.object(TestServer,"connection_requested",request):
        params = dataclasses.replace(fixture.settings(), device_vpn=True, relay_udp=False, reconnect=bundled)
        def state(*pair):
            states.append(pair)
            print(pair, flush=True)
        controller = core.TunnelController(params,fixture.passwords(),state,print,data_dir=folder)
        try:
            controller.start()
            until = time.monotonic()+100
            while not states or states[-1][0] not in ("connected","error"):
                if time.monotonic() > until:
                    raise AssertionError("Device VPN startup deadline")
                time.sleep(.1)
            assert states[-1][0] == "connected", states
            for host in DESTINATIONS:
                check(host)
                print("Tunneled", host, flush=True)
            if bundled:
                original_vpn = controller.vpn
                controller.loop.call_soon_threadsafe(controller.connections[0].abort)
                deadline = time.monotonic() + 20
                while sum(item[0]=="connected" for item in states) < 2 and time.monotonic() < deadline:
                    time.sleep(.1)
                assert sum(item[0]=="connected" for item in states) == 2, states
                assert controller.vpn is original_vpn and not original_vpn.monitor.done()
                check(DESTINATIONS[0])
                print("Bundled helper retained the adapter across SSH interruption.", flush=True)
            assert set(fixture.forwards[-1]) >= {(host,27603) for host in DESTINATIONS}
        finally:
            controller.stop()
            controller.join(90)
            fixture.close()
        assert not controller.is_alive()
        assert states[-1][0] == "disconnected"
        assert core.port_available(params.socks_port)
        assert not any(name == vpn_helper.NAME for _, name in socket.if_nameindex())
        print("Device routing, mapped DNS, IPv4, IPv6 and disconnect passed.")


if __name__ == "__main__":
    main()
