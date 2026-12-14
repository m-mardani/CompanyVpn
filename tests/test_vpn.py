"""Device routing checks with disposable SSH accounts and no local route changes."""
import asyncio
from contextlib import ExitStack
import dataclasses
import importlib.util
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
from vpn_bridge import DatagramRelay, PacketBridge, RELAY, SUCCESS


class RemoteAddressTests(unittest.IsolatedAsyncioTestCase):
    async def test_remote_ipv4_preference_preserves_single_stack_and_private_names(self):
        source = importlib.util.spec_from_file_location("test_remote_relay", RELAY)
        relay = importlib.util.module_from_spec(source)
        source.loader.exec_module(relay)
        v4 = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", 0))
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0))
        loop = asyncio.get_running_loop()
        for answers, expected in (([v6, v4], "192.0.2.11"), ([v4, v6], None),
                                  ([v4], None), ([v6], None), ([], None)):
            with mock.patch.object(loop, "getaddrinfo", new=mock.AsyncMock(return_value=answers)):
                self.assertEqual(await relay.preferred_ipv4("fixture.company.test"), expected)
        with mock.patch.object(loop, "getaddrinfo", new=mock.AsyncMock(side_effect=socket.gaierror())):
            self.assertIsNone(await relay.preferred_ipv4("fixture.company.test"))

    async def test_ip_literals_do_not_use_the_lookup_channel(self):
        udp = DatagramRelay()
        udp.pump = asyncio.get_running_loop().create_future()
        for literal in ("192.0.2.11", "2001:db8::1"):
            self.assertEqual(await udp.tcp_target(literal), literal)
        self.assertFalse(udp.lookups)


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

    async def test_bridge_shutdown_closes_an_unfinished_handshake(self):
        self.bridge.connection = object()
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(b"\x05\x01\x02")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 2), b"\x05\x02")
            await asyncio.wait_for(self.bridge.close(), 2)
            self.assertFalse(self.bridge.clients)
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_device_close_requires_helper_confirmation(self):
        for reply in (b"STOPPED\n", b"READY\nSTOPPED\n", b"CLEANUP_ERROR\n", b""):
            with self.subTest(reply=reply):
                vpn = device_vpn.DeviceVPN(self.fail)
                vpn.reader = asyncio.StreamReader()
                vpn.reader.feed_data(reply)
                vpn.reader.feed_eof()
                vpn.writer = mock.Mock(drain=mock.AsyncMock())
                if reply.endswith(b"STOPPED\n"):
                    await vpn.close()
                else:
                    with self.assertRaises(core.TunnelFailure):
                        await vpn.close()
                vpn.writer.write.assert_called_once_with(b"STOP\n")
                vpn.writer.close.assert_called_once()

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

    async def test_hostname_forwarding_still_works_when_numeric_destination_is_rejected(self):
        name = "dualstack.company.test"
        calls = []

        async def echo(reader, writer):
            writer.write(await reader.readexactly(4))
            await writer.drain()
            writer.close()

        async with await asyncio.start_server(echo, "127.0.0.1", 0) as local:
            async def open_channel(host, port, encoding=None):
                calls.append((host, port))
                if host != name:
                    raise asyncssh.ChannelOpenError(1, "Name required")
                return await asyncio.open_connection("127.0.0.1", local.sockets[0].getsockname()[1])

            self.bridge.connection = mock.Mock(open_connection=open_channel)
            self.bridge.udp = mock.Mock(tcp_target=mock.AsyncMock(return_value="192.0.2.123"))
            request = b"\x05\x01\0\x03" + bytes([len(name)]) + name.encode() + struct.pack("!H", 443)
            reader, writer = await connect(self.bridge, request)
            try:
                self.assertEqual(await asyncio.wait_for(reader.readexactly(10), 3), SUCCESS)
                writer.write(b"echo")
                self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 3), b"echo")
                self.assertEqual(calls, [("192.0.2.123", 443), (name, 443)])
            finally:
                writer.close()
                await writer.wait_closed()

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
                results = await asyncio.gather(exchange(b"one"), exchange(b"two"*400),
                                               udp.tcp_target("dualstack.company.test"),
                                               udp.tcp_target("dualstack.company.test"))
                self.assertEqual(results[2], "192.0.2.123")
                self.assertEqual(results[2], results[3])
                self.assertIn("dualstack.company.test", udp.cache)
                self.assertFalse(udp.lookups)
                sequence = udp.sequence
                self.assertEqual(await udp.tcp_target("dualstack.company.test"), results[2])
                self.assertEqual(udp.sequence, sequence)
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

    def test_linux_preserves_ssh_policy_without_excluding_other_ports(self):
        for address in ('192.0.2.42', '2001:db8::42'):
            peer = ipaddress.ip_address(address)
            with self.subTest(address=address), mock.patch.object(vpn_helper, 'run', return_value='[]') as run:
                with ExitStack() as stack:
                    vpn_helper.Network(stack, peer, 2222).linux()
                    rules = [call.args for call in run.call_args_list if call.args[2:6] == ('rule','add','pref','3')]
                    self.assertEqual(len(rules), 2)
                    for rule in rules:
                        selector = rule[6:-2]
                        if rule[1] == f'-{peer.version}':
                            self.assertEqual(selector, ('not','to',address,'ipproto','tcp','dport','2222'))
                        else:
                            self.assertEqual(selector, ())
                for rule in rules:
                    run.assert_any_call(*rule[:3], 'del', *rule[4:])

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
