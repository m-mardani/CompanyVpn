"""Session-only UDP transport and remote address selection (Python 3.8+).

stdin and stdout carry a 32-bit association ID followed by one HEV UDP frame
(network-order payload length, header length, SOCKS address and payload).
Header length 3 is reserved for a lookup request ID and an ASCII hostname.
The reply contains a packed IPv4 address or an empty payload to keep the name.
No listener, shell input, persistent state or third-party modules are required.
"""
import asyncio
import socket
import struct
import sys

MAX_FLOWS = 256
IDLE = 90
HEADER = struct.Struct("!IHB")
LOOKUP = 3


async def preferred_ipv4(host):
    """Avoid waiting for the SSH server's first IPv6 connect to time out.

    Leave IPv4-first and IPv6-only hosts to the normal forwarding path.
    All DNS work runs on the final server, including for private names.
    """
    if not host or len(host) > 253 or "\0" in host:
        return None
    try:
        results = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
            host, None, type=socket.SOCK_STREAM), 3)
    except (OSError, UnicodeError, ValueError, asyncio.TimeoutError):
        return None
    if results and results[0][0] == socket.AF_INET6:
        return next((entry[4][0] for entry in results if entry[0] == socket.AF_INET), None)
    return None


async def answer_lookup(number, hostname, output):
    address = await preferred_ipv4(hostname)
    data = socket.inet_pton(socket.AF_INET, address) if address else b""
    output.write(HEADER.pack(number, len(data), LOOKUP) + data)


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
            host, port = destination(self.key[1])
            if self.key[1][0] == 3:
                host = await preferred_ipv4(host) or host
            await asyncio.wait_for(loop.create_datagram_endpoint(
                lambda: self, remote_addr=(host, port)), 10)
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
    lookups = set()
    output.write(b"CCUDP1\n")
    try:
        while True:
            number, size, header = HEADER.unpack(await reader.readexactly(HEADER.size))
            if header == LOOKUP:
                if not 1 <= size <= 253:
                    return
                hostname = (await reader.readexactly(size)).decode("ascii")
                if len(lookups) >= 128:
                    output.write(HEADER.pack(number, 0, LOOKUP))
                else:
                    task = asyncio.create_task(answer_lookup(number, hostname, output))
                    lookups.add(task)
                    task.add_done_callback(lookups.discard)
                continue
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
    except (asyncio.IncompleteReadError, OSError, UnicodeError):
        pass
    finally:
        for task in lookups:
            task.cancel()
        output.close()


if __name__ == "__main__":
    asyncio.run(main())
