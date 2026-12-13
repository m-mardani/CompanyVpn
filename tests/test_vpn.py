"""Device routing checks with disposable SSH accounts and no local route changes."""
import asyncio
from contextlib import ExitStack
import dataclasses
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import asyncssh
import core
import device_vpn
import vpn_helper
from android_fixture import relay_process, SSH
from test_core import Fixture
from vpn_bridge import DatagramRelay, PacketBridge, SUCCESS


async def connect(bridge, request):
    port = bridge.server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x02")
    assert await reader.readexactly(2) == b"\x05\x02"
    writer.write(b"\x01\x03vpn\x30" + bridge.secret.encode() + request)
    assert await reader.readexactly(2) == b"\x01\x00"
    return reader, writer


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


class PacketTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.bridge = PacketBridge()
        self.port = await self.bridge.listen()
        self.addAsyncCleanup(self.bridge.close)

    async def test_reconnect_gap_and_wrong_password_fail_closed(self):
        for state in (None, object()):
            self.bridge.connection = state
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                if state:
                    writer.write(b"\x05\x01\x02\x01\x03vpn\x03bad")
                    self.assertEqual(await reader.readexactly(2), b"\x05\x02")
                self.assertEqual(await asyncio.wait_for(reader.read(), 3), b"")
            finally:
                writer.close()
                await writer.wait_closed()

    async def test_control_connection_remains_open_when_listener_closes(self):
        import threading
        errors = []
        def fake_helper(port, nonce):
            def worker():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                        sock.sendall(nonce.encode() + b"\n")
                        with sock.makefile("rb") as reader:
                            peer, ssh, proxy, _ = vpn_helper.settings(reader.readline(512))
                            self.assertEqual((str(peer), ssh), ("192.0.2.1", 22))
                            sock.sendall(b"READY\n")
                            self.assertEqual(reader.readline(), b"STOP\n")
                            sock.sendall(b"STOPPED\n")
                except Exception as error:
                    errors.append(str(error))
            threading.Thread(target=worker,daemon=True).start()
        with mock.patch.object(device_vpn,"ENGINE",Path(__file__)), mock.patch.object(device_vpn,"launch",fake_helper):
            vpn = device_vpn.DeviceVPN(errors.append)
            try:
                await asyncio.wait_for(vpn.start("192.0.2.1",22),5)
                self.assertFalse(vpn.monitor.done())
            finally:
                await vpn.close()
            self.assertEqual(errors, [])

    async def test_udp_disabled_rejects_forwarding(self):
        self.bridge.connection = object()
        r, w = await connect(self.bridge, b"\x05\x05\x00\x01" + bytes(6))
        self.assertEqual((await r.readexactly(10))[1], 7)
        w.close()
        await w.wait_closed()

    @unittest.skipIf(sys.platform == "win32", "The remote relay targets POSIX SSH servers")
    async def test_two_udp_associations_share_one_real_ssh_channel(self):
        echo, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=("127.0.0.1",0))
        self.addCleanup(echo.close)
        index = 3
        server = await asyncssh.create_server(lambda: SSH(index), "127.0.0.1", 0,
            server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
            kbdint_auth=False, encoding=None, process_factory=relay_process)
        async with server, asyncssh.connect("127.0.0.1", port=server.get_port(), username=f"user{index}",
                 password=f"fixture-password-{index}", known_hosts=None, config=None, client_keys=[]) as conn:
            self.bridge.connection = conn
            udp = self.bridge.udp = DatagramRelay()
            await asyncio.wait_for(udp.start(conn), 5)

            async def exchange(payload):
                r, w = await connect(self.bridge, b"\x05\x05\x00\x01" + bytes(6))
                try:
                    self.assertEqual(await r.readexactly(10), SUCCESS)
                    frame = struct.pack("!HB", len(payload), 10) + b"\x01\x7f\0\0\x01"
                    frame += struct.pack("!H", echo.get_extra_info("sockname")[1]) + payload
                    w.write(frame + frame)
                    self.assertEqual(await asyncio.wait_for(r.readexactly(len(frame)*2), 5), frame*2)
                finally:
                    w.close()
                    await w.wait_closed()
            try:
                await asyncio.gather(exchange(b"one"), exchange(b"two"*400))
            finally:
                await self.bridge.detach()
                await udp.close()
                await udp.process.wait_closed()


class RouteTests(unittest.TestCase):
    def test_migrate_without_remote_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "route.json"
            path.write_text('{"servers":[{"host":"example.test","port":22,"user":"example"}]}')
            old = core.load_settings(path)
            self.assertTrue(old.device_vpn)
            self.assertFalse(old.relay_udp)
            new = dataclasses.replace(old, relay_udp=True)
            core.save_settings(new, path)
            self.assertEqual(core.load_settings(path), new)
            self.assertNotIn("password\"", path.read_text())

    def test_helper_strict_input(self):
        valid = ["192.0.2.1", 22, 12123, "0"*48]
        vpn_helper.settings(json.dumps(valid))
        for index, value in [(0,"example.test"), (0,"::1%eth0"), (1,False), (2,0), (3,"'\npost-up-script: x")]:
            args = valid.copy()
            args[index] = value
            with self.assertRaises(ValueError):
                vpn_helper.settings(json.dumps(args))

    def test_failure_after_install_restores_both_route_families_and_firewall(self):
        commands = []
        def record(*args, **kwargs):
            commands.append(args)
            if args[0] == "resolvectl":
                raise RuntimeError("resolver unavailable")
            return "[]"
        with mock.patch.object(vpn_helper, "run", side_effect=record):
            with self.assertRaisesRegex(RuntimeError, "resolver unavailable"), ExitStack() as stack:
                vpn_helper.Network(stack, ipaddress.ip_address("192.0.2.1"), 22).linux()
        for cmd in commands:
            if "add" in cmd:
                self.assertIn(tuple("del" if x == "add" else x for x in cmd), commands)
        self.assertEqual(commands[-1][:4], ("nft","delete","table","inet"))

    def test_real_ssh_device_bridge_survives_route_loss(self):
        fixture = Fixture(2)
        self.addCleanup(fixture.close)
        states = []
        managers = []
        class FakeAdapter:
            def __init__(self, log):
                self.bridge = PacketBridge()
                managers.append(self)
            async def start(self, peer, port):
                self.peer = (peer, port)
                self.port = await self.bridge.listen()
                self.monitor = asyncio.get_running_loop().create_future()
            async def close(self):
                self.monitor.cancel()
                await self.bridge.close()
        def wait(state, count=1):
            until = time.monotonic() + 20
            while time.monotonic() < until:
                if sum(v[0] == state for v in states) >= count:
                    return
                if states and states[-1][0] == "error": break
                time.sleep(.05)
            self.fail(str(states))
        async def http():
            req = b"\x05\x01\0\x01\x7f\0\0\x01" + struct.pack("!H", fixture.http.server_port)
            reader, writer = await connect(managers[0].bridge, req)
            try:
                self.assertEqual(await reader.readexactly(10), SUCCESS)
                writer.write(b"GET / HTTP/1.0\r\nHost: local-test\r\n\r\n")
                writer.write_eof()
                self.assertIn(b"NESTED_SSH_OK", await asyncio.wait_for(reader.read(), 5))
            finally:
                writer.close()
                await writer.wait_closed()
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(device_vpn, "DeviceVPN", FakeAdapter):
            controller = core.TunnelController(dataclasses.replace(fixture.settings(), device_vpn=True),
                fixture.passwords(), lambda *a: states.append(a), lambda text: None, data_dir=directory)
            controller.start()
            try:
                wait("connected")
                self.assertIn("blocked", states[-1][1])
                self.assertEqual(managers[0].peer, ("127.0.0.1", fixture.ports[0]))
                asyncio.run(http())
                controller.loop.call_soon_threadsafe(controller.connections[0].abort)
                wait("reconnecting")
                self.assertFalse(core.port_available(managers[0].port))
                wait("connected", 2)
                self.assertEqual(len(managers), 1)
                asyncio.run(http())
                controller.loop.call_soon_threadsafe(managers[0].monitor.set_result, b"")
                wait("error")
            finally:
                controller.stop()
                controller.join(10)
            self.assertTrue(core.port_available(managers[0].port))
