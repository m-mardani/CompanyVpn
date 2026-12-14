"""Privileged device routing. The helper never sees SSH credentials or URLs.

One lifetime-bound loopback control socket, one packet engine and one cleanup
stack per VPN. Only numeric addresses and ports enter OS routing commands.
"""
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
BUNDLE = ROOT if getattr(sys, "frozen", False) else ROOT / "build" / "vpn"
ENGINE = BUNDLE / ("hev-socks5-tunnel.exe" if sys.platform == "win32" else "hev-socks5-tunnel")
DNS = "198.18.0.2"
NAME = "ccvpn0"


def run(*args, data=None, optional=False, timeout=12):
    env = os.environ.copy()
    if sys.platform != "win32":
        env.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
        env.pop("LD_LIBRARY_PATH", None)
        env.pop("DYLD_LIBRARY_PATH", None)
    result = subprocess.run(args, input=data, capture_output=True, text=True, errors="replace",
                            timeout=timeout, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode and not optional:
        raise RuntimeError(f"{Path(args[0]).name} failed")
    return result.stdout + (result.stderr if optional else "")


def engine_config(name, port, token):
    return f"""tunnel:
  name: {name}
  mtu: 1400
  ipv4: 198.18.0.1
  ipv6: 'fd98:18::1'
  icmp: 'off'
socks5:
  address: 127.0.0.1
  port: {port}
  username: vpn
  password: '{token}'
  udp: 'tcp'
mapdns:
  address: {DNS}
  port: 53
  network: 198.19.0.0
  netmask: 255.255.0.0
  cache-size: 10000
misc:
  log-level: error
  max-session-count: 1024
  connect-timeout: 20000
  tcp-read-write-timeout: 300000
  udp-read-write-timeout: 60000
"""


def dns_probe():
    # Only sent after the tunnel and outbound traffic guard have been installed.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect((DNS, 53))
        query = secrets.token_bytes(2) + bytes.fromhex("01000001000000000000") + b"\x05probe\x04test\0\0\1\0\1"
        sock.send(query)
        answer = sock.recv(512)
        if answer[:2] != query[:2] or answer[-4:-2] != bytes([198, 19]):
            raise RuntimeError("VPN DNS check failed")


class Network:
    def __init__(self, stack, peer, ssh_port):
        self.stack, self.peer, self.ssh_port = stack, peer, ssh_port
        self.name = NAME
        self.stage = "engine"
        self.cleanup_failed = False

    def undo(self, command, *args, **kwargs):
        def cleanup():
            try:
                command(*args, **kwargs)
            except Exception:
                self.cleanup_failed = True
        self.stack.callback(cleanup)

    def add(self, prefix, *items):
        run(*prefix, "add", *items)
        self.undo(run, *prefix, "del", *items)

    def linux(self):
        self.stage = "firewall"
        table = "company_connect_" + secrets.token_hex(5)
        family = "ip" if self.peer.version == 4 else "ip6"
        rules = f"""table inet {table} {{
 chain output {{
  type filter hook output priority 10; policy drop;
  oifname {{ "lo", "{self.name}" }} accept
  {family} daddr {self.peer} tcp dport {self.ssh_port} accept
  udp sport 68 udp dport 67 accept
  udp sport 546 udp dport 547 accept
  icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
 }}
}}
"""
        run("nft", "-f", "-", data=rules)
        self.undo(run, "nft", "delete", "table", "inet", table)
        self.stage = "routes"
        # Refuse earlier policy overrides. No edits to main routes or existing VPN tables.
        for version in (4, 6):
            ip = ("ip", f"-{version}")
            rules = json.loads(run(*ip, "-j", "rule", "show"))
            if any(0 < item.get("priority", 0) <= 3 for item in rules):
                raise RuntimeError("Existing policy routing takes precedence")
            if version == 6:
                self.add((*ip, "rule"), "pref", "2", "to", "ff02::/16", "lookup", "main")
            # Allocate a private routing table. Never flush a pre-existing table.
            number = str(100000 + secrets.randbelow(100000000))
            self.add((*ip, "route"), "default", "dev", self.name, "table", number)
            # Let the SSH transport fall through to the same policy rules that
            # established it. Other ports on the same host still use the VPN.
            selector = ()
            if version == self.peer.version:
                selector = ("not", "to", str(self.peer), "ipproto", "tcp", "dport", str(self.ssh_port))
            self.add((*ip, "rule"), "pref", "3", *selector, "lookup", number)
        self.stage = "dns"
        self.linux_dns()

    def linux_dns(self):
        run("resolvectl", "dns", self.name, DNS)
        self.undo(run, "resolvectl", "revert", self.name)
        run("resolvectl", "domain", self.name, "~.")
        run("resolvectl", "default-route", self.name, "yes")
        run("resolvectl", "dnssec", self.name, "no")
        run("resolvectl", "flush-caches")

    def darwin(self):
        self.stage = "routes"
        route = ("route", "-n")
        family = "-inet" if self.peer.version == 4 else "-inet6"
        if not self.peer.is_loopback:
            path = run(*route, "get", family, str(self.peer))
            gateway = re.search(r"^\s*gateway:\s*(\S+)", path, re.M)
            interface = re.search(r"^\s*interface:\s*(\w+)", path, re.M)
            if not interface:
                raise RuntimeError("No upstream interface")
            if not re.search(r"flags:.*\bHOST\b", path):
                via = (gateway[1],) if gateway else ("-interface", interface[1])
                self.mac_route(family, "-host", str(self.peer), *via)
        self.stage = "firewall"
        # Use the system's existing wildcard anchor. Never replace or flush /etc/pf.conf.
        if 'anchor "com.apple/*"' not in run("pfctl", "-sr"):
            raise RuntimeError("No system packet filter anchor")
        anchor = "com.apple/company-connect-" + secrets.token_hex(6)
        rules = f"""pass out quick on lo0 all no state
pass out quick on {self.name} all no state
pass out quick proto tcp to {self.peer} port {self.ssh_port} flags any no state
pass out quick proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 icmp6-type {{ routersol, neighbrsol, neighbradv }} no state
block drop out quick all
"""
        run("pfctl", "-a", anchor, "-f", "-", data=rules)
        self.undo(run, "pfctl", "-a", anchor, "-F", "rules")
        output = run("pfctl", "-E", optional=True)
        token = re.search(r"Token\s*:\s*(\d+)", output)
        if not token:
            raise RuntimeError("Cannot enable packet filter")
        self.undo(run, "pfctl", "-X", token[1])
        self.stage = "routes"
        for net in ("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"):
            self.mac_route("-inet6" if ":" in net else "-inet", "-net", net, "-interface", self.name)
        self.stage = "dns"
        key = f"State:/Network/Service/CompanyConnect-{self.name}/DNS"
        run("scutil", data=f'd.init\nd.add ServerAddresses * {DNS}\nd.add SupplementalMatchDomains * ""\nd.add SearchOrder # 1\nset {key}\n')
        self.undo(run, "scutil", data=f"remove {key}\n")
        for _ in range(30):
            if DNS in run("scutil", "--dns"):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("VPN resolver is missing")

    def mac_route(self, *args):
        run("route", "-n", "add", *args)
        self.undo(run, "route", "-n", "delete", *args)

    @staticmethod
    def powershell(script, **kwargs):
        root = Path(os.environ["SystemRoot"])
        exe = root / "System32/WindowsPowerShell/v1.0/powershell.exe"
        return run(str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                   "$ErrorActionPreference='Stop'; " + script, timeout=30, **kwargs)

    def windows(self):
        import ctypes
        self.stage = "routes"
        # All values are numeric addresses, validated integers or fixed constants.
        index = int(self.powershell(f"(Get-NetAdapter -Name '{self.name}').ifIndex").strip())
        if not self.peer.is_loopback:
            dest = f"{self.peer}/{self.peer.max_prefixlen}"
            result = self.powershell(f"""
              $best=Find-NetRoute -RemoteIPAddress '{self.peer}' | Where-Object {{$_.DestinationPrefix}} | Select-Object -First 1
              if (!$best) {{throw 'No upstream route'}}
              if ($best.DestinationPrefix -ne '{dest}') {{
                New-NetRoute -PolicyStore ActiveStore -DestinationPrefix '{dest}' -InterfaceIndex $best.InterfaceIndex -NextHop $best.NextHop -RouteMetric 1 | Out-Null
                $best.InterfaceIndex
              }}
            """).strip()
            if result:
                self.undo(self.powershell, f"Remove-NetRoute -InterfaceIndex {int(result)} -DestinationPrefix '{dest}' -PolicyStore ActiveStore -Confirm:$false")
        self.stage = "firewall"
        dll = ctypes.WinDLL(str(BUNDLE / "cc-filter.dll"))
        dll.protect.argtypes = (ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint16)
        dll.protect.restype = ctypes.c_uint32
        if dll.protect(index, str(self.peer), self.ssh_port):
            raise RuntimeError("Unable to activate Windows filtering")
        self.undo(dll.release)
        self.stage = "routes"
        self.powershell(f"""
            Set-NetIPInterface -InterfaceIndex {index} -InterfaceMetric 1 -PolicyStore ActiveStore
            foreach ($prefix in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')) {{
                New-NetRoute -InterfaceIndex {index} -DestinationPrefix $prefix -PolicyStore ActiveStore -RouteMetric 1 | Out-Null
            }}
            Set-DnsClientServerAddress -InterfaceIndex {index} -ServerAddresses '{DNS}'
            Clear-DnsClientCache
        """)

    def start(self, proxy_port, secret):
        if sys.platform == "darwin":
            names = run("ifconfig", "-l").split()
            self.name = next(f"utun{i}" for i in range(10, 200) if f"utun{i}" not in names)
        elif sys.platform == "linux" and Path("/sys/class/net", self.name).exists():
            raise RuntimeError("Device VPN already running")
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="cc-vpn-")))
        config = directory / "tunnel.yml"
        config.write_text(engine_config(self.name, proxy_port, secret), encoding="ascii")
        self.process = subprocess.Popen([str(ENGINE), str(config)], cwd=BUNDLE, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.undo(self.terminate)
        for _ in range(150):
            if self.process.poll() is not None:
                raise RuntimeError("Packet engine stopped")
            if sys.platform == "win32":
                if any(name == self.name for _, name in socket.if_nameindex()):
                    # Windows may supply an internal adapter name instead of its alias.
                    break
                if _ % 20 == 0 and self.powershell(f"Get-NetAdapter -Name '{self.name}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ifIndex", optional=True).strip().isdigit():
                    break
            elif sys.platform == "darwin":
                if "fd98:18::1" in run("ifconfig", self.name, optional=True):
                    break
            elif "fd98:18::1" in run("ip", "addr", "show", "dev", self.name, optional=True):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("Virtual adapter not ready")
        config.unlink(missing_ok=True)
        {"linux": self.linux, "darwin": self.darwin, "win32": self.windows}[sys.platform]()
        self.stage = "probe"
        for _ in range(5):
            try:
                dns_probe()
                break
            except OSError:
                time.sleep(.25)
        else:
            raise RuntimeError("No packet engine response")
        self.stage = "running"

    def terminate(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(4)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(3)


def settings(raw):
    peer, ssh, proxy, secret = json.loads(raw)
    peer = ipaddress.ip_address(peer)
    if "%" in str(peer) or peer.is_unspecified or peer.is_multicast:
        raise ValueError
    if type(ssh) is not int or type(proxy) is not int or not (1 <= ssh <= 65535 and 1024 <= proxy <= 65535):
        raise ValueError
    if not re.fullmatch("[0-9a-f]{48}", secret):
        raise ValueError
    return peer, ssh, proxy, secret


def helper(port, nonce):
    if not re.fullmatch("[0-9a-f]{64}", nonce):
        return 2
    with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as control:
        control.sendall(nonce.encode() + b"\n")
        with control.makefile("rb") as reader:
            peer, ssh, proxy, secret = settings(reader.readline(512))
            with ExitStack() as stack:
                vpn = Network(stack, peer, ssh)
                try:
                    vpn.start(proxy, secret)
                    control.sendall(b"READY\n")
                    control.settimeout(1)
                    while vpn.process.poll() is None:
                        try:
                            if not control.recv(1):
                                break
                            break
                        except socket.timeout:
                            continue
                    else:
                        control.sendall(b"ERROR running\n")
                except Exception as error:
                    if not getattr(sys, "frozen", False) and sys.stderr:
                        print(f"VPN setup failed during {vpn.stage}: {error}", file=sys.stderr)
                    control.sendall(f"ERROR {vpn.stage}\n".encode())
            control.sendall(b"CLEANUP_ERROR\n" if vpn.cleanup_failed else b"STOPPED\n")
    return 0


if __name__ == "__main__":
    sys.exit(helper(*sys.argv[1:]))
