"""Private, authenticated loopback endpoint for the device packet engine."""
import asyncio
import hmac
import ipaddress
from pathlib import Path
import secrets
import shlex
import struct
import sys

import asyncssh

RELAY = Path(__file__).resolve().parent / "android/app/src/main/assets/udp_relay.py"
SUCCESS = b"\x05\x00\x00\x01" + bytes(6)


def relay_command():
    # Only the fixed bundled program goes into the command. No profile data.
    return "python3 -I -B -u -c " + shlex.quote(RELAY.read_text(encoding="utf-8"))


class DatagramRelay:
    def __init__(self):
        self.process = self.pump = None
        self.clients = {}
        self.sequence = 0

    async def start(self, connection):
        self.process = await connection.create_process(relay_command(), encoding=None, stderr=asyncssh.DEVNULL)
        if await self.process.stdout.readexactly(7) != b"CCUDP1\n":
            raise ValueError("Invalid UDP greeting")
        self.pump = asyncio.create_task(self.receive())

    async def receive(self):
        reader = self.process.stdout
        while True:
            prefix = await reader.readexactly(7)
            number, size, header = struct.unpack("!IHB", prefix)
            if header < 8 or size > 65507:
                raise ValueError("Invalid UDP response")
            frame = prefix[4:] + await reader.readexactly(header - 3 + size)
            client = self.clients.get(number)
            if client and client.transport.get_write_buffer_size() < 262144:
                client.write(frame)

    async def associate(self, reader, writer):
        if len(self.clients) >= 256:
            return
        self.sequence = (self.sequence + 1) % (1 << 32)
        number = self.sequence
        self.clients[number] = writer
        try:
            writer.write(SUCCESS)
            while True:
                prefix = await reader.readexactly(3)
                size, header = struct.unpack("!HB", prefix)
                if header < 8 or size > 65507:
                    return
                frame = prefix + await reader.readexactly(header - 3 + size)
                self.process.stdin.write(struct.pack("!I", number) + frame)
                await self.process.stdin.drain()
        finally:
            self.clients.pop(number, None)

    async def close(self):
        if self.pump:
            self.pump.cancel()
            await asyncio.gather(self.pump, return_exceptions=True)
        if self.process:
            self.process.close()


async def copy_stream(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


class PacketBridge:
    """Keep the authenticated port reserved across SSH reconnects."""
    def __init__(self):
        self.secret = secrets.token_hex(24)
        self.connection = self.udp = self.server = None
        self.clients = set()

    async def listen(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def handshake(self, reader, writer):
        read = reader.readexactly
        version, count = await read(2)
        if version != 5 or 2 not in await read(count):
            raise ValueError
        writer.write(b"\x05\x02")
        if await read(1) != b"\x01":
            raise ValueError
        username = await read((await read(1))[0])
        password = await read((await read(1))[0])
        if username != b"vpn" or not hmac.compare_digest(password, self.secret.encode()):
            raise ValueError
        writer.write(b"\x01\x00")
        version, command, reserved, kind = await read(4)
        if version != 5 or reserved:
            raise ValueError
        if kind == 3:
            host = (await read((await read(1))[0])).decode("ascii")
        else:
            host = str(ipaddress.ip_address(await read({1: 4, 4: 16}[kind])))
        return command, host, int.from_bytes(await read(2), "big")

    async def handle(self, reader, writer):
        current = asyncio.current_task()
        remote = None
        tasks = []
        try:
            if not self.connection or len(self.clients) >= 1024:
                return
            self.clients.add(current)
            command, host, port = await asyncio.wait_for(self.handshake(reader, writer), 10)
            if command == 5 and self.udp:
                await self.udp.associate(reader, writer)
                return
            if command != 1 or not port or not host:
                writer.write(b"\x05\x07" + SUCCESS[2:])
                return
            upstream, remote = await asyncio.wait_for(
                self.connection.open_connection(host, port, encoding=None), 20)
            writer.write(SUCCESS)
            tasks = [asyncio.create_task(copy_stream(reader, remote)),
                     asyncio.create_task(copy_stream(upstream, writer))]
            await asyncio.gather(*tasks)
        except (ValueError, KeyError, EOFError, OSError, asyncssh.Error, asyncio.TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            if remote:
                remote.close()
            writer.close()
            self.clients.discard(current)

    async def detach(self):
        self.connection = self.udp = None
        tasks = list(self.clients)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def close(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        await self.detach()
