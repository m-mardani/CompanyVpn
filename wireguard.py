"""Ubuntu WireGuard UI worker, strict imports and explicit SSH setup transaction."""
from __future__ import annotations

import asyncio
import base64
import concurrent.futures
from dataclasses import dataclass, field, asdict
import hashlib
import ipaddress
import json
from pathlib import Path
import platform
import re
import secrets
import ssl
import sys
import threading
import time

import core
from wg_helper import Invalid, check, address, key, validate, IFACE

HELPER = Path('/usr/local/libexec/company-connect-wg')
DELETE = object()
_keyring_lock = threading.Lock()
MISSING = "No WireGuard profile. Import a client configuration or choose Install WireGuard on server."
ERRORS = {
    'privileges': 'Setup requires root or noninteractive sudo for Python 3.',
    'unsupported': 'Unsupported server. Use a supported Ubuntu LTS installation.',
    'kernel': 'Server requires systemd and a WireGuard-capable kernel.',
    'network': 'The server needs a single supported IPv4 uplink.',
    'packages': 'Package check or installation failed. Check trusted Ubuntu repositories and package metadata.',
    'prerequisites': 'Install iproute2 and nftables on the server before running inspection.',
    'firewall': 'Incompatible firewall management or rules. No automatic policy changes are supported.',
    'conflict': 'WireGuard interface, subnet, port or service conflict. Check existing configurations.',
    'changed': 'Server state changed. Run preflight again.',
    'busy': 'Another setup is pending. Wait for rollback before retrying.',
    'drift': 'Managed configuration differs from the verified state. Review it on the server.',
    'capacity': 'No unused WireGuard device addresses remain.',
    'timer': 'The server could not schedule independent rollback.',
    'rollback': 'Rollback could not be confirmed. Verify the pending transaction on the server.',
    'server': 'Server verification or service operation failed. Check prerequisites and service state.',
}
LOCAL = {
    'busy': 'A WireGuard session is already active.',
    'stale': 'Interrupted WireGuard session. Use Restore networking before connecting again.',
    'conflict': 'Check the endpoint route, local tools and other VPNs or custom routing policies.',
    'firewall': 'Could not enable the local leak guard. Check nftables.',
    'interface': 'Could not configure native WireGuard. Check kernel support and wireguard-tools.',
    'routes': 'WireGuard routing failed. Check the current uplink.',
    'dns': 'Could not configure tunnel DNS. Check systemd-resolved.',
}


class Failure(Exception):
    """Only fixed or validated, non-secret text may reach the UI."""


def ubuntu():
    try:
        return sys.platform == 'linux' and platform.freedesktop_os_release().get('ID') == 'ubuntu'
    except OSError:
        return False


def public_key(private):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    public = X25519PrivateKey.from_private_bytes(base64.b64decode(key(private))).public_key()
    return base64.b64encode(public.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def probe_host(value):
    check(isinstance(value, str) and len(value) <= 253 and '.' in value
          and all(re.fullmatch('[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                  for label in value.split('.')) and not value.split('.')[-1].isdigit(),
          "Enter your HTTPS verification hostname without a path or port.")
    return value.lower()


@dataclass(frozen=True, repr=False)
class Profile:
    config: dict = field(repr=False)
    probe: str
    expected: str = ''
    owner: str = ''

    def __post_init__(self):
        validate(self.config)
        check(self.config['public'] != public_key(self.config['private']))
        probe_host(self.probe)
        if self.expected:
            address(self.expected, 4)
        if self.owner:
            check(re.fullmatch('[a-f0-9]{64}', self.owner))


def parse_config(text, probe, expected=''):
    """Parse a small full-tunnel wg-quick data subset. Never invoke wg-quick."""
    try:
        check(isinstance(text, str) and len(text) <= 16384 and '\0' not in text)
        allowed = {'[Interface]': {'Address', 'DNS', 'PrivateKey'},
                   '[Peer]': {'PublicKey', 'Endpoint', 'AllowedIPs', 'PresharedKey', 'PersistentKeepalive'}}
        seen, values, section = set(), {}, None
        for raw in text.splitlines():
            line = raw.partition('#')[0].strip()
            if not line:
                continue
            if line in allowed:
                check(line not in seen)
                seen.add(line)
                section = line
                continue
            name, sep, value = line.partition('=')
            name = name.strip()
            check(sep and section and name in allowed[section] and name not in values and value.strip(),
                  "Unsupported or duplicate WireGuard directive. Hooks and extra peers are forbidden.")
            values[name] = value.strip()
        check(values.get('PersistentKeepalive', '25') in ('0', '25'))
        host, port = values['Endpoint'].split(':')
        check(re.fullmatch('[1-9][0-9]{0,4}', port))
        ips = {}
        for item in values['Address'].split(','):
            ip = ipaddress.ip_interface(item.strip())
            check(ip.version not in ips and '%' not in item)
            ips[ip.version] = str(ip.ip)
        routes = [r.strip() for r in values['AllowedIPs'].split(',')]
        check(sorted(routes) == (['0.0.0.0/0', '::/0'] if 6 in ips else ['0.0.0.0/0']),
              "Import a full-tunnel profile with matching IPv4 and optional IPv6 defaults.")
        return Profile(dict(private=values['PrivateKey'], public=values['PublicKey'],
                            psk=values.get('PresharedKey', ''), endpoint=host, port=int(port),
                            v4=ips[4], v6=ips.get(6, ''), dns=values['DNS'], kill=False), probe, expected)
    except Invalid:
        raise
    except (KeyError, TypeError, ValueError):
        raise Invalid("Invalid WireGuard file. Use one peer, IPv4 endpoint, address and DNS.") from None


def profile_slot(profile_id):
    core.check_profile_id(profile_id)
    return 'active' if profile_id == 'default' else 'profile-' + profile_id


def forget_profile(profile_id):
    """Only erase this selection. Keep the server enrollment recovery key."""
    try:
        from keyring.backends.SecretService import Keyring
        slot = profile_slot(profile_id)
        store = Keyring()
        with _keyring_lock:
            if store.get_password('Company Connect WireGuard', slot) is not None:
                store.delete_password('Company Connect WireGuard', slot)
    except Exception:
        raise Failure("WireGuard needs an unlocked Secret Service keyring.") from None


def keyring_access(profile=None, slot='active'):
    try:
        from keyring.backends.SecretService import Keyring
        vault = Keyring()
        service = 'Company Connect WireGuard'
        if profile is None:
            raw = vault.get_password(service, slot)
            return Profile(**json.loads(raw)) if raw else None
        if profile is DELETE:
            if slot == 'active':
                raise ValueError
            if vault.get_password(service, slot) is not None:
                vault.delete_password(service, slot)
            return
        vault.set_password(service, slot, json.dumps(asdict(profile)))
    except Exception:
        raise Failure("WireGuard needs an unlocked Secret Service keyring.") from None


async def vault(profile=None, slot='active'):
    # A locked Secret Service may wait for a user prompt beyond cancellation.
    # Do not let asyncio shutdown wait indefinitely for a blocked executor.
    result = concurrent.futures.Future()
    def access():
        # Serialize rollback with writes still completing in Secret Service.
        with _keyring_lock:
            if result.set_running_or_notify_cancel():
                try:
                    result.set_result(keyring_access(profile, slot))
                except Exception as error:
                    result.set_exception(error)
    threading.Thread(target=access, daemon=True).start()
    return await asyncio.wait_for(asyncio.wrap_future(result), 20)


def import_profile(path, probe, expected, profile_id='default'):
    try:
        if not Path(path).is_file():
            raise OSError
        with open(path, 'rb') as stream:
            profile = parse_config(stream.read(16385).decode('ascii'), probe, expected)
        keyring_access(profile, profile_slot(profile_id))
        return profile.config['endpoint']
    except (OSError, UnicodeError):
        raise Failure("Could not read a plain-text WireGuard client configuration.") from None


@dataclass(frozen=True, repr=False)
class Setup:
    endpoint: core.Endpoint
    password: str = field(repr=False)
    port: int = 51820
    subnet: str = '10.78.0.0/24'
    dns: str = ''
    probe: str = ''
    expected: str = ''

    def validate(self):
        self.endpoint.validate()
        check(self.password and not any(c in self.password for c in '\0\r\n'), 'Enter the SSH password for setup.')
        check(type(self.port) is int and 1024 <= self.port <= 65535, 'Choose UDP port 1024–65535.')
        try:
            net = ipaddress.IPv4Network(self.subnet)
            check(net.prefixlen == 24 and any(net.subnet_of(ipaddress.ip_network(block))
                  for block in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']))
        except ValueError:
            raise Invalid("Choose an unused private IPv4 /24 subnet.") from None
        check(ipaddress.ip_address(address(self.dns, 4)) not in net, "Choose a DNS server outside the tunnel subnet.")
        probe_host(self.probe)
        if self.expected:
            address(self.expected, 4)


def trusted(alias, key_obj, path):
    from native_transport import NativeTunnelController
    import asyncssh
    matched = False
    try:
        for line in path.read_text().splitlines():
            fields = line.split()
            if not fields or fields[0].startswith('#'):
                continue
            marker = fields.pop(0) if fields[0].startswith('@') else ''
            if not NativeTunnelController._matches(alias, fields[0]):
                continue
            known = asyncssh.import_public_key(' '.join(fields[1:3]))
            if known == key_obj:
                if marker:
                    return False
                matched = True
    except Exception:
        return False
    return matched


class Management:
    def __init__(self, setup):
        self.setup = setup
        self.ip = self.identity = None
        self.source = Path(__file__).with_name('wg_server.py').read_text()

    async def call(self, action, **params):
        import asyncssh
        endpoint = self.setup.endpoint
        path = core.DATA_DIR / 'known_hosts'
        alias = core.host_key_alias(endpoint, path)
        owner = self

        class Strict(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key):
                if not trusted(alias, key, path) or (owner.identity and key != owner.identity):
                    return False
                owner.identity = key
                return True

        conn = None
        try:
            conn = await asyncio.wait_for(asyncssh.connect(
                self.ip or endpoint.host, port=endpoint.port, username=endpoint.user,
                password=self.setup.password, client_factory=Strict, config=None, known_hosts=b'',
                host_key_alias=alias, client_keys=[], agent_path=None, preferred_auth=['password'],
                login_timeout=12, connect_timeout=12), 15)
            self.ip = address(conn.get_extra_info('peername')[0], 4)
            command = ('if [ "$(id -u)" = 0 ]; then exec /usr/bin/python3 -I -B -; '
                       'else exec /usr/bin/sudo -n /usr/bin/python3 -I -B -; fi')
            request = {'action': action, **params}
            source = self.source + f'\nrespond({request!r}, {self.source!r})\n'
            result = await conn.run(command, input=source, timeout=190 if action == 'apply' else 30)
            if result.exit_status:
                raise Failure(ERRORS['privileges'] if result.exit_status in (1, 126, 127) else ERRORS['server'])
            reply = json.loads(result.stdout)
            if 'error' in reply:
                raise Failure(ERRORS.get(reply['error'], ERRORS['server']))
            return reply['result']
        except asyncssh.HostKeyNotVerifiable:
            raise Failure("Unknown or changed SSH host key. Verify the saved identity independently.") from None
        except asyncssh.PermissionDenied:
            raise Failure("SSH sign-in failed. Check the username and password.") from None
        except (asyncssh.Error, asyncio.TimeoutError, OSError):
            raise Failure("SSH is unreachable or timed out. Check the host, network and SSH port.") from None
        except (ValueError, KeyError, TypeError):
            raise Failure("Unexpected server reply. Check Ubuntu, Python 3 and administrative access.") from None
        finally:
            if conn:
                conn.close()
                try:
                    await asyncio.wait_for(conn.wait_closed(), 2)
                except (OSError, asyncio.TimeoutError):
                    conn.abort()


def review_text(setup, plan, peer, ip):
    action, device = plan['action'], plan['device']
    check(action in ('install', 'enroll', 'reuse') and re.fullmatch('[A-Za-z0-9_.-]{1,15}', device))
    check(all(re.fullmatch('[a-zA-Z0-9_.-]{1,15}', v) for v in plan['interfaces']))
    check(all(re.fullmatch('wireguard-tools=[a-zA-Z0-9.+:~-]+', p) for p in plan['missing']))
    check(ipaddress.IPv4Address(address(plan['client'], 4)) in ipaddress.IPv4Network(setup.subnet))
    if plan['public']:
        key(plan['public'])
    title = {'install': 'Install WireGuard', 'enroll': 'Enroll this device', 'reuse': 'Verify and reuse this device'}[action]
    details = (f"Verified SSH · {setup.endpoint.host}:{setup.endpoint.port} ({ip})\n"
               f"Existing WireGuard interfaces · {', '.join(plan['interfaces']) or 'none'}\n"
               f"ccsrv0 · {setup.subnet} via {device} · UDP {setup.port}\n")
    if action == 'install':
        details += (f"Packages · {', '.join(plan['missing']) or 'none needed'}\n"
                    "Create server key, enable per-interface IPv4 forwarding, restrict forwarded traffic, "
                    "masquerade tunnel egress and enable company-connect-wg.service on boot.\n")
    if action != 'reuse':
        details += (f"Add this device at {plan['client']} · {peer}\n"
                    "Rollback after six minutes unless verified. Installed packages remain.\n")
    else:
        details += "No server changes.\n"
    details += (f"Allow bidirectional UDP in the provider firewall yourself. Test this desktop’s full tunnel "
                f"with DNS {setup.dns} and https://{setup.probe}/ before saving. IPv6 will be blocked.")
    return title, details


async def launch(request):
    if not ubuntu() or not HELPER.is_file():
        raise Failure("Install the reviewed Ubuntu WireGuard helper first. See docs/WIREGUARD.md.")
    for path in (HELPER, *HELPER.parents):
        if path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o022:
            raise Failure("Use a trusted root-owned WireGuard helper and installation directory.")
    try:
        proc = await asyncio.create_subprocess_exec('/usr/bin/pkexec', str(HELPER),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            if await response(proc, 90) != 'authorized':
                raise Failure("Invalid WireGuard helper response.")
            proc.stdin.write(json.dumps(request).encode() + b'\n')
        except BaseException:
            proc.stdin.close()
            raise
        return proc
    except OSError:
        raise Failure("Administrator approval or the WireGuard helper is unavailable.") from None


async def response(proc, timeout=20):
    try:
        reply = json.loads(await asyncio.wait_for(proc.stdout.readline(), timeout))
    except (ValueError, OSError, asyncio.TimeoutError):
        raise Failure("Check administrator approval and the WireGuard helper.") from None
    if isinstance(reply, dict) and 'error' in reply:
        raise Failure(LOCAL.get(reply['error'], "Local WireGuard helper rejected the configuration."))
    return reply


async def close_helper(proc, hold=False):
    try:
        if proc.returncode is None:
            if not hold:
                proc.stdin.write(b'STOP\n')
            proc.stdin.close()
        for _ in range(4):
            result = await response(proc, 40)
            if result == ('held' if hold else 'stopped'):
                return
            if result in ('cleanup-error', 'held', 'stopped'):
                break
    except (Failure, OSError):
        pass
    finally:
        try:
            await asyncio.wait_for(proc.wait(), 3)
        except asyncio.TimeoutError:
            pass
    raise Failure("Cleanup unconfirmed. Use Restore networking after the helper exits.")


async def stats(proc):
    proc.stdin.write(b'STATS\n')
    data = await response(proc)
    if not isinstance(data, dict):
        raise Failure("The WireGuard helper stopped. Check network protection.")
    return data


async def verify(profile):
    """Require an uncached, link-specific lookup and a CA-verified HTTPS egress IP."""
    proc = await asyncio.create_subprocess_exec('/usr/bin/resolvectl', 'query', '--cache=no',
        '--protocol=dns', '--interface=' + IFACE, '--type=A', profile.probe,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), 8)
        match = re.search(rb'(?<![.0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![.0-9])', stdout)
        if proc.returncode or not match:
            raise ValueError
        ip = address(match.group().decode(), 4)
    except (asyncio.TimeoutError, ValueError):
        raise Failure("Tunnel DNS verification failed. Check the configured resolver.") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()

    async def fetch():
        reader, writer = await asyncio.open_connection(ip, 443, ssl=ssl.create_default_context(),
            server_hostname=profile.probe, local_addr=(profile.config['v4'], 0), limit=16384)
        try:
            writer.write(f'GET / HTTP/1.0\r\nHost: {profile.probe}\r\nConnection: close\r\n\r\n'.encode())
            header = await reader.readuntil(b'\r\n\r\n')
            if header.split()[1] != b'200':
                raise ValueError
            body = await reader.readline()
            return address(body.decode().strip(), 4)
        finally:
            writer.close()
    try:
        actual = await asyncio.wait_for(fetch(), 10)
    except (OSError, ValueError, IndexError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        raise Failure("Tunnel Internet check failed. Verify your HTTPS egress service.") from None
    if profile.expected and actual != profile.expected:
        raise Failure("Unexpected WireGuard egress address. Check the server and routing.")


async def verified_stats(proc, profile):
    before = await stats(proc)
    if not before['network']:
        raise Failure("No underlying route to the WireGuard endpoint.")
    try:
        await verify(profile)
    except Failure:
        current = await stats(proc)
        if not current['handshake'] or not 0 <= time.time() - current['handshake'] < 180:
            raise Failure("No current WireGuard handshake. Check bidirectional UDP, keys and the provider firewall.") from None
        raise
    current = await stats(proc)
    if not current['handshake'] or not 0 <= time.time() - current['handshake'] < 180:
        raise Failure("WireGuard handshake is missing or stale. Check bidirectional UDP and keys.")
    if current['rx'] <= before['rx'] or current['tx'] <= before['tx']:
        raise Failure("No bidirectional tunnel traffic. Check routing and forwarding.")
    if current['network'] != before['network']:
        raise Failure("The underlying network changed during verification.")
    return current


class Controller(threading.Thread):
    def __init__(self, settings, state, log, finished, *, setup=None, review=None, cleanup=False):
        super().__init__(name='company-wireguard', daemon=True)
        self.settings, self.state, self.log, self.finished = settings, state, log, finished
        self.setup, self.review, self.cleanup = setup, review, cleanup
        self.cancelled = threading.Event()
        self.loop = self.task = None

    def stop(self):
        if self.cancelled.is_set():
            return
        self.cancelled.set()
        if self.loop and self.task:
            try:
                self.loop.call_soon_threadsafe(self.task.cancel)
            except RuntimeError:
                pass

    async def tunnel(self, profile, once=False):
        self.state('connecting', "Approve native WireGuard routing and leak protection…")
        proc = await launch(dict(profile.config, kill=self.settings.wg_kill and not once))
        connected = False
        try:
            if await response(proc, 100) != 'ready':
                raise Failure("WireGuard did not start.")
            retries = 0
            while True:
                try:
                    self.state('connecting', "Checking WireGuard handshake, tunnel DNS and HTTPS egress…")
                    data = await verified_stats(proc, profile)
                    if once:
                        return
                    connected = True
                    retries = 0
                    age = int(time.time()) - data['handshake']
                    self.state('connected', f"Native WireGuard · handshake {age}s ago · ↓ {data['rx']} B ↑ {data['tx']} B")
                    started = time.time()
                    while time.time() - started < 60:
                        await asyncio.sleep(5)
                        now = await stats(proc)
                        if now['network'] != data['network'] or time.time() - started > 65:
                            self.state('reconnecting', "Network changed or system resumed. Rechecking the tunnel…")
                            break
                        if now['handshake'] < time.time() - 180:
                            raise Failure("WireGuard handshake expired. Check bidirectional UDP.")
                except Failure as error:
                    if once or not self.settings.reconnect or retries >= 5 or proc.returncode is not None:
                        raise
                    delay = min(30, 2 ** (retries + 1))
                    retries += 1
                    self.state('reconnecting', f"{error} Retrying in {delay}s…")
                    await asyncio.sleep(delay)
        finally:
            failure = sys.exc_info()[1]
            hold = (connected and self.settings.wg_kill and isinstance(failure, Exception)
                    and not self.cancelled.is_set())
            try:
                await close_helper(proc, hold=hold)
                if hold:
                    self.log("The kill switch remains active. Choose Restore networking to release it.")
            except Failure as error:
                self.log(str(error))
                if failure is None:
                    raise

    async def provision(self):
        setup = self.setup
        setup.validate()
        self.state('preparing', 'Checking trusted SSH access, Ubuntu, packages, routing and firewall…')
        owner = setup.endpoint.credential_key()
        prior = await vault(None, owner)
        private = prior.config['private'] if prior else base64.b64encode(secrets.token_bytes(32)).decode()
        peer = public_key(private)
        management = Management(setup)
        params = dict(port=setup.port, subnet=setup.subnet, peer=peer)
        plan = await management.call('inspect', **params)
        # Check the actual peer selected by SSH, including hostname resolution.
        # Its main-table exception cannot also serve as tunneled DNS or a peer.
        endpoint = ipaddress.IPv4Address(address(management.ip, 4))
        check(endpoint != ipaddress.IPv4Address(setup.dns),
              "The SSH endpoint cannot also be the tunnel DNS server.")
        check(endpoint not in ipaddress.IPv4Network(setup.subnet),
              "Choose a tunnel subnet that excludes the SSH endpoint.")
        title, details = review_text(setup, plan, peer, management.ip)
        if prior and plan['public'] and prior.config['public'] != plan['public']:
            raise Failure("Managed WireGuard server identity changed. Verify it independently.")
        if not await asyncio.wait_for(self.review(title, details), 180):
            return 'Setup cancelled. No server changes.'
        token = secrets.token_hex(16)
        changed = plan['action'] != 'reuse'
        identity_staged = False
        try:
            server = plan['public']
            if changed:
                self.state('preparing', "Applying reviewed changes with independent rollback armed…")
                applied = await management.call('apply', **params, token=token,
                    review=hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest())
                server = applied['public']
            profile = Profile(dict(private=private, public=server, psk='', endpoint=management.ip,
                port=setup.port, v4=plan['client'], v6='', dns=setup.dns, kill=False),
                setup.probe, setup.expected, owner)
            await self.tunnel(profile, once=True)
            if changed:
                self.state('preparing', "Saving the device identity and verifying a new SSH connection…")
                identity_staged = True
                await vault(profile, owner)
                if not (await management.call('commit', token=token))['committed']:
                    raise Failure(ERRORS['server'])
                changed = False
            await vault(profile, profile_slot(self.settings.profile_id))
            return 'WireGuard verified and saved. Select Connect to use it.'
        finally:
            if changed:
                self.log("Requesting rollback. The server timer covers any pending changes if SSH is lost.")
                try:
                    result = await management.call('rollback', token=token)
                except Exception:
                    result = None
                if isinstance(result, dict) and result.get('rolled_back') is True:
                    if identity_staged:
                        try:
                            await vault(prior if prior is not None else DELETE, owner)
                        except Exception:
                            self.log("Server rollback confirmed. Check the device identity in Secret Service.")
                else:
                    # A commit may have succeeded despite a lost acknowledgment.
                    # Never discard its only private key on an ambiguous reply.
                    self.log(ERRORS['rollback'])

    async def main(self):
        self.loop, self.task = asyncio.get_running_loop(), asyncio.current_task()
        if self.cancelled.is_set():
            return
        if self.cleanup:
            proc = await launch({'cleanup': True})
            if await response(proc, 100) != 'stopped':
                raise Failure("Interrupted-session cleanup failed. Check the local journal.")
            return 'Interrupted WireGuard state cleared.'
        if self.setup:
            return await self.provision()
        profile = await vault(None, profile_slot(self.settings.profile_id))
        if not profile:
            raise Failure(MISSING)
        await self.tunnel(profile)

    def run(self):
        message, status = 'Connection is off', 'disconnected'
        try:
            message = asyncio.run(self.main()) or message
        except asyncio.CancelledError:
            pass
        except (Failure, Invalid) as error:
            status, message = 'error', str(error)
        except asyncio.TimeoutError:
            status, message = 'error', 'WireGuard operation timed out. Check keyring or review access.'
        except Exception:
            status, message = 'error', 'WireGuard operation failed. Check local tools and connection settings.'
        finally:
            self.setup = None
            self.state(status, message)
            self.finished()
