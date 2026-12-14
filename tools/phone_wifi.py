"""Forward one phone's encrypted SSH stream to one fixed server over a LAN."""
import argparse
import asyncio
import base64
import hashlib
import ipaddress
import re
import subprocess

LANS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
             "ecdsa-sha2-nistp521", "ssh-rsa")


def private(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in LANS):
        raise ValueError("Specify a private IPv4 address.")
    return str(address)


def pairing_code(local, port, server, ssh_port):
    """Only use a public key already trusted by OpenSSH on this laptop."""
    private(local)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", server):
        raise ValueError("Enter the SSH hostname or IP address without a username.")
    if not (1 <= port <= 65535 and 1 <= ssh_port <= 65535):
        raise ValueError("Invalid port.")
    alias = server if ssh_port == 22 else f"[{server}]:{ssh_port}"
    result = subprocess.run(["ssh-keygen", "-F", alias], capture_output=True, text=True)
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1] in KEY_TYPES and not line.startswith(("#", "@")):
            digest = hashlib.sha256(base64.b64decode(fields[2], validate=True)).digest()
            pin = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            return f"{local},{port},{server},{ssh_port},{fields[1]},{pin}"
    raise ValueError("No supported trusted key. Verify the server in OpenSSH first.")


async def copy_stream(reader, writer):
    while data := await asyncio.wait_for(reader.read(65536), 180):
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 60)


async def serve(local, phone, port, server, ssh_port, idle=600):
    private(local)
    private(phone)
    if local == phone:
        raise ValueError("The phone and laptop must have different addresses.")
    active = set()
    loop = asyncio.get_running_loop()
    last = loop.time()

    async def forward(reader, writer):
        nonlocal last
        if writer.get_extra_info("peername")[0] != phone or active:
            writer.close()
            return
        task = asyncio.current_task()
        active.add(task)
        upstream = None
        pumps = []
        try:
            remote, upstream = await asyncio.wait_for(
                asyncio.open_connection(server, ssh_port), 15)
            print("Wi-Fi relay connected.", flush=True)
            pumps = [asyncio.create_task(copy_stream(reader, upstream)),
                     asyncio.create_task(copy_stream(remote, writer))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError):
            print("SSH endpoint unreachable.", flush=True)
        finally:
            for pump in pumps:
                pump.cancel()
            writer.close()
            if upstream:
                upstream.close()
            active.discard(task)
            last = loop.time()
            await asyncio.gather(*pumps, return_exceptions=True)
            print("Wi-Fi relay disconnected.", flush=True)

    async with await asyncio.start_server(forward, local, port, backlog=4):
        print("Ready for one phone. Stops after 10 minutes disconnected.", flush=True)
        while active or loop.time() - last < idle:
            await asyncio.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", type=private, required=True, help="Laptop LAN IPv4")
    parser.add_argument("--phone", type=private, required=True, help="Phone Wi-Fi IPv4")
    parser.add_argument("--server", required=True, help="First SSH host in the Android profile")
    parser.add_argument("--port", type=int, default=45187)
    parser.add_argument("--ssh-port", type=int, default=22)
    args = parser.parse_args()
    try:
        print("Company Connect relay code")
        print(pairing_code(args.listen, args.port, args.server, args.ssh_port), flush=True)
        asyncio.run(serve(args.listen, args.phone, args.port, args.server, args.ssh_port))
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
