"""In-process SSH routes for packaged Linux, Windows and macOS applications."""
from __future__ import annotations
import asyncio
import base64
import fnmatch
import hashlib
import hmac
import os
from pathlib import Path
import socket
import sys
import threading


def prepare_socket_limit(log):
    """Reserve room for the packet bridge, SOCKS clients and desktop UI."""
    if sys.platform != 'linux':
        return
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY or soft >= 4096:
        return
    target = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
    if target > soft:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        except (OSError, ValueError):
            pass
    if soft < 4096:
        log(f'Only {soft} file descriptors available. Limiting simultaneous VPN connections.')


class NativeTunnelController(threading.Thread):
    def __init__(self, settings, passwords, on_state, on_log, on_finished=lambda: None, data_dir=None):
        super().__init__(name='company-native-tunnel', daemon=True)
        from core import DATA_DIR
        settings.validate()
        for index, server in enumerate(settings.servers):
            if not passwords.get(server.credential_key()):
                raise ValueError(f'Enter the password for server {index + 1}.')
        self.settings, self.passwords = settings, dict(passwords)
        self.on_state, self.on_log, self.on_finished = on_state, on_log, on_finished
        self.data_dir = Path(data_dir or DATA_DIR)
        self.stop_event = threading.Event()
        self.loop = None
        self.async_stop = None
        self.connections = []
        self.listener = None
        self.processes = []
        self.vpn = self.udp = self.peer = None
        self.ever_connected = False
        self.retry_count = 0
        self.hostkey_lock = threading.Lock()

    def log(self, text):
        for value in self.passwords.values():
            if value:
                text = text.replace(value, '[hidden]')
        self.on_log(text[:3000])

    def stop(self):
        self.stop_event.set()
        if self.loop and self.async_stop and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.async_stop.set)

    @staticmethod
    def _matches(alias, patterns):
        included = False
        for pattern in patterns.split(','):
            if pattern.startswith('|1|'):
                _, _, salt, digest = pattern.split('|')
                expected = hmac.new(base64.b64decode(salt), alias.encode(), hashlib.sha1).digest()
                if hmac.compare_digest(expected, base64.b64decode(digest)):
                    included = True
            elif pattern.startswith('!'):
                if fnmatch.fnmatchcase(alias, pattern[1:]):
                    return False
            elif fnmatch.fnmatchcase(alias, pattern):
                included = True
        return included

    def validate_key(self, alias, key):
        import asyncssh
        path = self.data_dir / 'known_hosts'
        serialized = key.export_public_key('openssh').strip()
        with self.hostkey_lock:
            matching, revoked = [], []
            if path.exists():
                for line in path.read_text().splitlines():
                    fields = line.strip().split()
                    if not fields or fields[0].startswith('#'):
                        continue
                    marker = fields.pop(0) if fields[0].startswith('@') else ''
                    if len(fields) < 3 or not self._matches(alias, fields[0]):
                        continue
                    try:
                        known = asyncssh.import_public_key(' '.join(fields[1:3])).export_public_key('openssh').strip()
                    except Exception:
                        return False
                    (revoked if marker == '@revoked' else matching).append(known)
            if serialized in revoked:
                return False
            if matching:
                return serialized in matching
            with os.fdopen(os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600), 'ab') as stream:
                stream.write(alias.encode() + b' ' + serialized + b'\n')
            self.log('Recorded a first-use SSH host key in the local trust store.')
            return True

    async def close_route(self):
        listener, self.listener = self.listener, None
        if listener:
            listener.close()
            # A browser can leave a SOCKS handshake open without an SSH channel.
            # AsyncSSH wraps the asyncio servers but doesn't expose abort_clients.
            for server in getattr(listener, '_servers', ()):
                if hasattr(server, 'abort_clients'):
                    server.abort_clients()
        if self.vpn:
            await self.vpn.bridge.detach()
        if self.udp:
            await self.udp.close()
            self.udp = None
        for connection in reversed(self.connections):
            connection.close()
            try:
                await asyncio.wait_for(connection.wait_closed(), timeout=3)
            except (asyncio.TimeoutError, OSError):
                connection.abort()
        self.connections.clear()
        if listener:
            # Python 3.12+ waits for accepted clients too. Always close the
            # upstream channels first, and bound the wait on older backends.
            try:
                await asyncio.wait_for(listener.wait_closed(), timeout=1)
            except asyncio.TimeoutError:
                self.log('Stopped accepting proxy connections. A client did not close in time.')

    async def session(self):
        import asyncssh
        from core import host_key_alias, port_available, TunnelFailure
        if not port_available(self.settings.socks_port):
            raise TunnelFailure('The local port is in use. Choose another port.', False)
        parent = None
        for index, endpoint in enumerate(self.settings.servers):
            if self.stop_event.is_set():
                raise asyncio.CancelledError()
            label = endpoint.display_name(index)
            self.on_state('connecting', f'Connecting to {label} · {index + 1} of {len(self.settings.servers)}…')
            alias = host_key_alias(endpoint, self.data_dir / 'known_hosts')
            owner = self
            class Client(asyncssh.SSHClient):
                def validate_host_public_key(self, host, addr, port, key, expected_alias=alias):
                    return owner.validate_key(expected_alias, key)
            try:
                host = self.peer if index == 0 and self.peer else endpoint.host
                connection = await asyncssh.connect(host, port=endpoint.port,
                    username=endpoint.user, password=self.passwords[endpoint.credential_key()],
                    tunnel=parent, client_factory=Client, known_hosts=b'', host_key_alias=alias,
                    client_keys=[], agent_path=None, preferred_auth=['password', 'keyboard-interactive'],
                    login_timeout=15, connect_timeout=15, keepalive_interval=15, keepalive_count_max=3,
                    config=None)
            except asyncssh.PermissionDenied:
                raise TunnelFailure(f'Sign-in to server {index + 1} failed. Check its username and password.', False) from None
            except asyncssh.HostKeyNotVerifiable:
                raise TunnelFailure(f'The host key of server {index + 1} has changed or is not trusted.', False) from None
            except (socket.gaierror, ConnectionRefusedError, asyncio.TimeoutError) as error:
                if isinstance(error, socket.gaierror):
                    reason = 'could not be resolved. Check its hostname and DNS.'
                elif isinstance(error, ConnectionRefusedError):
                    reason = 'refused the connection. Check the SSH port.'
                else:
                    reason = 'timed out. Check that the SSH server is reachable from this network.'
                raise TunnelFailure(f'Server {index + 1} (SSH port {endpoint.port}) {reason}') from None
            except (OSError, asyncssh.Error) as error:
                self.log(f'Server {index + 1}: {type(error).__name__}')
                raise TunnelFailure(f'Server {index + 1} ({endpoint.host}:{endpoint.port}) could not be reached.') from None
            self.connections.append(connection)
            parent = connection
        self.listener = await parent.forward_socks('127.0.0.1', self.settings.socks_port)
        if self.settings.device_vpn:
            from device_vpn import DeviceVPN
            from vpn_bridge import DatagramRelay
            if self.settings.relay_udp:
                self.on_state('connecting', 'Checking session UDP support…')
                self.udp = DatagramRelay()
                try:
                    await asyncio.wait_for(self.udp.start(parent), 15)
                except (asyncssh.Error, OSError, EOFError, ValueError, asyncio.TimeoutError):
                    await self.udp.close()
                    self.udp = None
                    self.log('The final server did not start the temporary Python 3 relay. Other UDP is blocked.')
            if self.vpn is None:
                self.on_state('connecting', 'Approve administrator access to start the device VPN…')
                self.peer = self.connections[0].get_extra_info('peername')[0]
                self.vpn = DeviceVPN(self.log)
                await self.vpn.start(self.peer, self.settings.servers[0].port)
            if self.vpn.monitor.done():
                raise TunnelFailure('Device VPN stopped unexpectedly. Check your network before reconnecting.', False)
            self.vpn.bridge.connection, self.vpn.bridge.udp = parent, self.udp
            status = 'Device VPN · TCP, UDP and DNS' if self.udp else 'Device VPN · TCP and DNS · other UDP blocked'
        else:
            status = 'Proxy only · system routing unchanged'
        self.ever_connected = True
        self.retry_count = 0
        self.on_state('connected', status)
        self.log(f'All {len(self.connections)} server connections are ready.')
        tasks = [asyncio.create_task(connection.wait_closed()) for connection in self.connections]
        try:
            watched = list(tasks)
            if self.vpn:
                watched.append(self.vpn.monitor)
            if self.udp:
                watched.append(self.udp.pump)
            done, _ = await asyncio.wait(watched, return_when=asyncio.FIRST_COMPLETED)
            if self.vpn and self.vpn.monitor in done:
                raise TunnelFailure('Device VPN stopped unexpectedly. Check your network before reconnecting.', False)
            if self.udp and self.udp.pump in done:
                raise TunnelFailure('The UDP relay closed. Rebuilding the route.')
            raise TunnelFailure('A server connection closed. Rebuilding the route.')
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def main(self):
        from core import TunnelFailure
        self.async_stop = asyncio.Event()
        if self.stop_event.is_set():
            return
        while not self.stop_event.is_set():
            work = asyncio.create_task(self.session())
            stopping = asyncio.create_task(self.async_stop.wait())
            try:
                done, _ = await asyncio.wait((work, stopping), return_when=asyncio.FIRST_COMPLETED)
                if stopping in done:
                    work.cancel()
                    await asyncio.gather(work, return_exceptions=True)
                    return
                await work
            except TunnelFailure as error:
                if not self.ever_connected or not error.retryable or not self.settings.reconnect:
                    raise
                self.retry_count += 1
                delay = min(30, 3 * 2 ** min(self.retry_count - 1, 4))
                self.on_state('reconnecting', f'{error} Retrying in {delay} seconds…')
                await self.close_route()
                try:
                    if self.vpn:
                        finished, _ = await asyncio.wait([self.vpn.monitor, stopping], timeout=delay,
                                                          return_when=asyncio.FIRST_COMPLETED)
                        if self.vpn.monitor in finished:
                            raise TunnelFailure('Device routing stopped during reconnection.', False)
                        if not finished:
                            continue
                    else:
                        await asyncio.wait_for(self.async_stop.wait(), timeout=delay)
                    return
                except asyncio.TimeoutError:
                    pass
            finally:
                stopping.cancel()
                await asyncio.gather(stopping, return_exceptions=True)
                await self.close_route()

    async def shutdown(self):
        try:
            await self.close_route()
        finally:
            if self.vpn:
                await self.vpn.close()

    def run(self):
        error = None
        try:
            prepare_socket_limit(self.log)
            self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(self.main())
        except Exception as exception:
            if not self.stop_event.is_set():
                error = str(exception)
                self.log(error)
        finally:
            if self.loop:
                try:
                    self.loop.run_until_complete(self.shutdown())
                    self.loop.run_until_complete(self.loop.shutdown_asyncgens())
                except Exception as exc:
                    error = 'Could not confirm VPN cleanup. Check networking before reconnecting.'
                    self.log(f'{error} ({type(exc).__name__})')
                finally:
                    self.loop.close()
            self.passwords.clear()
            self.on_state('error' if error else 'disconnected', error or 'Connection is off')
            self.on_finished()
