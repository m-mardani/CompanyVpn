import asyncio
import base64
import hashlib
import unittest
from unittest.mock import patch

from tools import phone_wifi


class PairingTest(unittest.TestCase):
    def test_rejects_non_lan_addresses(self):
        for value in ["0.0.0.0", "127.0.0.1", "172.32.0.1", "203.0.113.1", "localhost"]:
            with self.assertRaises(ValueError):
                phone_wifi.private(value)

    @patch("tools.phone_wifi.subprocess.run")
    def test_only_use_previously_trusted_key(self, run):
        run.return_value.stdout = ""
        with self.assertRaises(ValueError):
            phone_wifi.pairing_code("10.0.0.2", 45187, "host.test", 22)
        blob = b"test key"
        run.return_value.stdout = "host.test ssh-rsa " + base64.b64encode(blob).decode()
        pin = base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        code = phone_wifi.pairing_code("10.0.0.2", 45187, "host.test", 2222)
        self.assertEqual(code, "10.0.0.2,45187,host.test,2222,ssh-rsa," + pin)
        self.assertEqual(run.call_args.args[0], ["ssh-keygen", "-F", "[host.test]:2222"])


class ForwardTest(unittest.IsolatedAsyncioTestCase):
    async def test_only_one_permitted_source_can_forward(self):
        async def echo(reader, writer):
            try:
                writer.write(await reader.read(16))
                await writer.drain()
                await reader.read()
            finally:
                writer.close()

        ready = asyncio.Event()
        start = asyncio.start_server
        async with await start(echo, "127.0.0.1", 0) as target:
            async def listen(handler, local, port, **opts):
                self.listener = await start(handler, local, port, **opts)
                ready.set()
                return self.listener

            with patch.object(phone_wifi, "private", lambda ip: ip), patch.object(
                    asyncio, "start_server", listen):
                relay = asyncio.create_task(phone_wifi.serve(
                    "127.0.0.1", "127.0.0.2", 0, "127.0.0.1", target.sockets[0].getsockname()[1]))
                try:
                    await asyncio.wait_for(ready.wait(), 3)
                    async def client(ip):
                        return await asyncio.open_connection("127.0.0.1",
                            self.listener.sockets[0].getsockname()[1], local_addr=(ip, 0))

                    async def denied(ip):
                        reader, writer = await client(ip)
                        self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
                        writer.close()
                        await writer.wait_closed()

                    await denied("127.0.0.1")
                    reader, writer = await client("127.0.0.2")
                    writer.write(b"fixture")
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(7), 2), b"fixture")
                    await denied("127.0.0.2")
                    writer.close()
                    await writer.wait_closed()
                finally:
                    relay.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await relay
