"""Session-only UDP transport for an authorized SSH exec channel (Python 3.8+).

stdin and stdout carry a 32-bit association ID followed by one HEV UDP frame
(network-order payload length, header length, SOCKS address and payload).
No listener, shell input, persistent state or third-party modules are required.
"""
import asyncio
import socket
import struct
import sys

MAX_FLOWS = 256
IDLE = 90
HEADER = struct.Struct("!IHB")


def destination(address):
    kind = address[0]
    port = int.from_bytes(address[-2:], "big")
    if not port:
        raise ValueError
    if kind == 1 and len(address) == 7:
        return socket.inet_ntop(socket.AF_INET, address[1:5]), port
    if kind == 4 and len(address) == 19:
        return socket.inet_ntop(socket.AF_INET6, address[1:17]), port
    if kind == 3 and len(address) == address[1] + 4 and address[1]:
        host = address[2:-2].decode("ascii")
        if "\0" not in host:
            return host, port
    raise ValueError


class Flow(asyncio.DatagramProtocol):
    def __init__(self, key, output):
        self.key = key
        self.output = output
        self.transport = None
        self.pending = []
        self.updated = asyncio.get_running_loop().time()

    def send(self, data):
        self.updated = asyncio.get_running_loop().time()
        if self.transport:
            self.transport.sendto(data)
        elif len(self.pending) < 8:
            self.pending.append(data)

    def connection_made(self, transport):
        self.transport = transport
        for data in self.pending:
            transport.sendto(data)
        self.pending.clear()

    def datagram_received(self, data, peer):
        if self.output.get_write_buffer_size() > 1048576:
            return
        self.updated = asyncio.get_running_loop().time()
        number, address = self.key
        self.output.write(HEADER.pack(number, len(data), 3 + len(address)) + address + data)

    async def serve(self, flows):
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.create_datagram_endpoint(
                lambda: self, remote_addr=destination(self.key[1])), 10)
            while True:
                remaining = self.updated + IDLE - loop.time()
                if remaining <= 0:
                    return
                await asyncio.sleep(remaining)
        except (OSError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            if self.transport:
                self.transport.close()
            flows.pop(self.key, None)


async def main():
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    output, _ = await loop.connect_write_pipe(asyncio.Protocol, sys.stdout.buffer)
    flows = {}
    output.write(b"CCUDP1\n")
    try:
        while True:
            number, size, header = HEADER.unpack(await reader.readexactly(HEADER.size))
            if header < 8 or size > 65507:
                return
            key = number, await reader.readexactly(header - 3)
            data = await reader.readexactly(size)
            if key not in flows:
                if len(flows) >= MAX_FLOWS:
                    continue
                flow = flows[key] = Flow(key, output)
                flow.task = asyncio.create_task(flow.serve(flows))
            flows[key].send(data)
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        output.close()


if __name__ == "__main__":
    asyncio.run(main())
