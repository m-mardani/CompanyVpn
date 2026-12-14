"""Local-only ordered SSH routes, secure credentials, and browser support."""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

APP_DIR = Path(__file__).resolve().parent


def platform_paths(platform=None, home=None, environment=None):
    platform, home = platform or sys.platform, Path(home or Path.home())
    environment = os.environ if environment is None else environment
    if platform == "win32":
        root = Path(environment.get("LOCALAPPDATA", home / "AppData/Local")) / "CompanyConnect"
        return root / "data", root / "config"
    if platform == "darwin":
        root = home / "Library/Application Support/CompanyConnect"
        return root, root / "config"
    return home / ".local/share/company-connect", home / ".config/company-connect"


DATA_DIR, CONFIG_DIR = platform_paths()


def check_profile_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"default|[0-9a-f]{32}", value):
        raise ValueError("Invalid profile identifier.")
    return value


def settings_path(profile_id):
    check_profile_id(profile_id)
    if profile_id == "default":
        return CONFIG_DIR / "settings.json"
    return CONFIG_DIR / "profiles" / (profile_id + ".json")


def write_private_bytes(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".settings-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_private_json(path, value):
    write_private_bytes(path, json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8"))


@dataclasses.dataclass(frozen=True)
class ProfileCatalog:
    """Names are display text only. Paths and keyring slots use stable IDs."""
    active: str = "default"
    names: dict[str, str] = dataclasses.field(default_factory=lambda: {"default": "Default"})

    def __post_init__(self):
        if self.active not in self.names:
            raise ValueError("Missing selected profile.")
        seen = set()
        for key, name in self.names.items():
            check_profile_id(key)
            if not isinstance(name, str) or not name or len(name) > 60 or name != name.strip() or not name.isprintable():
                raise ValueError("Enter a profile name of 1 to 60 characters.")
            if name.casefold() in seen:
                raise ValueError("That profile name is already in use.")
            seen.add(name.casefold())

    @classmethod
    def load(cls):
        path = CONFIG_DIR / "profiles" / "index.json"
        if not path.exists():
            return cls()
        return cls(**json.loads(path.read_text(encoding="utf-8")))

    def save(self):
        write_private_json(CONFIG_DIR / "profiles" / "index.json", dataclasses.asdict(self))

    def create(self, name):
        key = secrets.token_hex(16)
        return ProfileCatalog(key, {**self.names, key: name.strip()})

    def rename(self, name):
        return ProfileCatalog(self.active, {**self.names, self.active: name.strip()})

    def select(self, key):
        return ProfileCatalog(key, self.names)

    def remove_current(self):
        names = {k: v for k, v in self.names.items() if k != self.active}
        if not names:
            key = secrets.token_hex(16)
            return ProfileCatalog(key, {key: "Default"})
        return ProfileCatalog(next(iter(names)), names)


@dataclasses.dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    user: str
    name: str = ""

    def validate(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", self.host):
            raise ValueError("Enter a valid server IP address or hostname.")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*[$]?", self.user):
            raise ValueError("Enter a valid SSH username.")
        if not 1 <= self.port <= 65535:
            raise ValueError("The server port must be between 1 and 65535.")

    def credential_key(self):
        value = json.dumps({"host": self.host, "port": self.port, "user": self.user}, sort_keys=True)
        return hashlib.sha256(value.encode()).hexdigest()

    def display_name(self, index):
        return self.name.strip() or f"Server {index + 1}"


@dataclasses.dataclass(frozen=True)
class Settings:
    servers: tuple[Endpoint, ...] = dataclasses.field(default_factory=lambda: (
        Endpoint("", 22, "", "Server 1"),))
    socks_port: int = 1080
    keycloak_url: str = ""
    swagger_url: str = ""
    reconnect: bool = True
    auto_browser: bool = False
    remember_passwords: bool = True
    device_vpn: bool = True
    relay_udp: bool = True
    transport: str = "ssh"
    wg_kill: bool = False
    profile_id: str = "default"

    def validate(self):
        check_profile_id(self.profile_id)
        if self.transport not in ("ssh", "wireguard") or type(self.wg_kill) is not bool:
            raise ValueError("Invalid connection type.")
        if type(self.device_vpn) is not bool or type(self.relay_udp) is not bool:
            raise ValueError("Invalid device routing mode.")
        if not self.servers:
            raise ValueError("Add at least one server to your route.")
        for index, server in enumerate(self.servers):
            if self.transport == "wireguard" and not server.host and not server.user:
                continue
            try:
                server.validate()
            except ValueError as error:
                raise ValueError(f"Server {index + 1}: {error}") from None
        if not 1024 <= self.socks_port <= 65535:
            raise ValueError("The local port must be between 1024 and 65535.")
        for value in (self.keycloak_url, self.swagger_url):
            if not value.strip():
                continue
            try:
                url = urlsplit(value)
                if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
                    raise ValueError()
                _ = url.port
            except ValueError:
                raise ValueError("Enter a valid website address starting with http:// or https://.") from None

    def profile_key(self):
        # Names are presentation only. This also preserves the original two-server hash.
        value = json.dumps([{k: getattr(server, k) for k in ("host", "port", "user")}
                            for server in self.servers], sort_keys=True)
        return hashlib.sha256(value.encode()).hexdigest()


def load_settings(path=None, *, profile_id=None):
    if profile_id is None:
        profile_id = ProfileCatalog.load().active if path is None else "default"
    path = Path(path) if path is not None else settings_path(profile_id)
    if not path.exists():
        return Settings(profile_id=profile_id)
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("version", None)
    # Existing accounts have never opted into running a remote command.
    data.setdefault("relay_udp", False)
    if "servers" in data:
        servers = tuple(Endpoint(**server) for server in data.pop("servers"))
    else:
        # Read v1 without altering the running app's file or any stored credentials.
        servers = (Endpoint(**data.pop("jump"), name="Public gateway"),
                   Endpoint(**data.pop("gateway"), name="Company gateway"))
    result = Settings(servers=servers, profile_id=profile_id, **data)
    result.validate()
    return result


def save_settings(settings, path=None):
    settings.validate()
    path = Path(path) if path is not None else settings_path(settings.profile_id)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    original = None
    if path.exists():
        original = path.read_bytes()
        try:
            legacy = "jump" in json.loads(original)
        except ValueError:
            legacy = True
        if legacy:
            backup = path.with_name(path.stem + ".v1.backup.json")
            try:
                backup_fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(backup_fd, "wb") as stream:
                    stream.write(original)
            except FileExistsError:
                pass
    data = dataclasses.asdict(settings)
    data.pop("profile_id")
    payload = json.dumps({"version": 3, **data}, ensure_ascii=False, indent=2).encode("utf-8")
    if original != payload:
        write_private_bytes(path, payload)


class LibSecretVault:
    """GNOME/libsecret; deliberately no plaintext fallback."""
    slot = "default"
    def __init__(self):
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
        self.api = Secret
        self.schema = Secret.Schema.new("ir.companyconnect.Credentials", Secret.SchemaFlags.NONE,
                                        {"profile": Secret.SchemaAttributeType.STRING})

    def _read(self):
        return self.api.password_lookup_sync(self.schema, {"profile": self.slot}, None)

    def _write(self, data):
        if not self.api.password_store_sync(self.schema, {"profile": self.slot}, self.api.COLLECTION_DEFAULT,
                                            "Company Connect — local SSH passwords", json.dumps(data), None):
            raise RuntimeError("Passwords could not be saved in the system keyring.")

    def load(self, settings):
        result = self._read()
        stored = self.decode(result, settings)
        return {server.credential_key(): stored[server.credential_key()] for server in settings.servers
                if server.credential_key() in stored}

    @staticmethod
    def decode(raw, settings):
        if not raw:
            return {}
        data = json.loads(raw)
        if data.get("version") == 2:
            return dict(data.get("credentials", {}))
        # Old passwords are mapped only after verifying their original endpoint pair.
        if len(settings.servers) >= 2:
            old_pair = dataclasses.replace(settings, servers=settings.servers[:2])
            if data.get("endpoint_hash") == old_pair.profile_key():
                return {server.credential_key(): data[key] for server, key in
                        zip(old_pair.servers, ("jump", "gateway")) if key in data}
        return {}

    def save(self, settings, passwords):
        existing = self._read()
        credentials = self.decode(existing, settings)
        allowed = {server.credential_key() for server in settings.servers}
        credentials.update({key: value for key, value in passwords.items() if key in allowed})
        data = {"version": 2, "credentials": credentials}
        if not existing or json.loads(existing) != data:
            self._write(data)

    def clear(self):
        self.api.password_clear_sync(self.schema, {"profile": self.slot}, None)


class SystemKeyringVault(LibSecretVault):
    """OS credential store: Keychain, Windows Credentials or Secret Service."""
    SERVICE, ACCOUNT = "Company Connect", "route-credentials"

    def __init__(self):
        import keyring
        self.keyring = keyring
        backend = keyring.get_keyring()
        if backend.priority <= 0 or type(backend).__module__.startswith("keyrings.alt"):
            raise RuntimeError("A secure system credential store is unavailable. Use session-only passwords.")

    def _read(self):
        value = self.keyring.get_password(self.SERVICE, self.ACCOUNT)
        if value is None and sys.platform == "linux":
            # Read the original libsecret schema without requiring PyGObject in a bundle.
            try:
                import secretstorage
                connection = secretstorage.dbus_init()
                collection = secretstorage.get_default_collection(connection)
                if collection.is_locked():
                    collection.unlock()
                for item in collection.search_items({"xdg:schema": "ir.companyconnect.Credentials", "profile": self.slot}):
                    if item.is_locked():
                        item.unlock()
                    return item.get_secret().decode()
            except ImportError:
                pass
        return value

    def _write(self, data):
        self.keyring.set_password(self.SERVICE, self.ACCOUNT, json.dumps(data))

    def clear(self):
        try:
            self.keyring.delete_password(self.SERVICE, self.ACCOUNT)
        except self.keyring.errors.PasswordDeleteError:
            pass
        if sys.platform == "linux":
            import secretstorage
            connection = secretstorage.dbus_init()
            collection = secretstorage.get_default_collection(connection)
            if collection.is_locked():
                collection.unlock()
            for item in collection.search_items({"xdg:schema": "ir.companyconnect.Credentials", "profile": self.slot}):
                if item.is_locked():
                    item.unlock()
                item.delete()


class SystemdUserVault(LibSecretVault):
    """Explicit Linux storage for a profile directory on a separate volume."""
    def __init__(self, profile_id):
        self.slot = check_profile_id(profile_id)
        self.path = CONFIG_DIR / "profiles" / (self.slot + ".cred")

    def _transform(self, action, content):
        mode = "--with-key=host" if action == "encrypt" else "--refuse-null"
        command = ["/usr/bin/systemd-creds", action, "--user", mode,
                   "--name=company-connect-" + self.slot, "-", "-"]
        env = os.environ.copy()
        if getattr(sys, "frozen", False):
            env["LD_LIBRARY_PATH"] = env.get("LD_LIBRARY_PATH_ORIG", "")
        try:
            return subprocess.run(command, input=content, capture_output=True,
                                  check=True, timeout=15, env=env).stdout
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("The systemd user credential store is unavailable.") from None

    def _read(self):
        if not self.path.exists():
            return None
        return self._transform("decrypt", self.path.read_bytes()).decode("utf-8")

    def _write(self, data):
        sealed = self._transform("encrypt", json.dumps(data).encode("utf-8"))
        write_private_bytes(self.path, sealed)

    def clear(self):
        self.path.unlink(missing_ok=True)


def SecretVault(profile_id="default"):
    check_profile_id(profile_id)
    if sys.platform == "linux" and profile_id != "default":
        directory = CONFIG_DIR / "profiles"
        if (directory / "systemd-user").is_file() or (directory / (profile_id + ".cred")).is_file():
            return SystemdUserVault(profile_id)
    vault = None
    if sys.platform == "linux" and not getattr(sys, "frozen", False):
        try:
            vault = LibSecretVault()
        except (ImportError, ValueError):
            pass
    if vault is None:
        vault = SystemKeyringVault()
        if profile_id != "default":
            vault.ACCOUNT += "-" + profile_id
    vault.slot = profile_id
    return vault


class AskpassBroker:
    def __init__(self, passwords, log=lambda _: None):
        self.passwords = dict(passwords)
        self.log = log
        runtime = Path(os.environ.get("XDG_RUNTIME_DIR", tempfile.gettempdir()))
        self.directory = Path(tempfile.mkdtemp(prefix="company-connect-", dir=runtime))
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "auth.sock"
        self.token = secrets.token_hex(32)
        self.stop_event = threading.Event()
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self.server.listen(8)
        self.server.settimeout(0.25)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                connection, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                try:
                    connection.settimeout(3)
                    peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    if struct.unpack("3i", peer)[1] != os.getuid():
                        continue
                    data = bytearray()
                    while b"\n" not in data and len(data) < 8192:
                        part = connection.recv(1024)
                        if not part:
                            break
                        data.extend(part)
                    request = json.loads(data)
                    stage = request.get("stage")
                    prompt = request.get("prompt", "").lower()
                    valid = hmac.compare_digest(str(request.get("token", "")), self.token)
                    valid = valid and stage in self.passwords and "password" in prompt
                    answer = {"ok": bool(valid)}
                    if valid:
                        answer["answer"] = self.passwords[stage]
                        self.log(f"Authenticating server {int(stage) + 1}…" if str(stage).isdigit()
                                 else "Authenticating SSH connection…")
                    else:
                        self.log("Unsupported authentication request. Password sign-in is required.")
                    connection.sendall(json.dumps(answer).encode() + b"\n")
                except (ValueError, OSError, TypeError):
                    pass

    def environment(self, stage):
        env = dict(os.environ)
        # Force askpass even when the desktop launcher has no terminal.
        env.update(SSH_ASKPASS=str(APP_DIR / "askpass.py"), SSH_ASKPASS_REQUIRE="force",
                   COMPANY_CONNECT_SOCKET=str(self.path), COMPANY_CONNECT_TOKEN=self.token,
                   COMPANY_CONNECT_STAGE=stage, DISPLAY=os.environ.get("DISPLAY", ":0"), LC_ALL="C")
        return env

    def close(self):
        self.stop_event.set()
        self.server.close()
        self.thread.join(timeout=4)
        self.passwords.clear()
        shutil.rmtree(self.directory, ignore_errors=True)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def port_available(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def recv_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        if not data:
            raise OSError("The proxy connection was closed.")
        result.extend(data)
    return bytes(result)


def socks_connect(port, host, target_port, timeout=8):
    connection = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        connection.sendall(b"\x05\x01\x00")
        if recv_exact(connection, 2) != b"\x05\x00":
            raise OSError("The SOCKS5 proxy is not ready.")
        try:
            address = ipaddress.ip_address(host)
            target = (b"\x01" if address.version == 4 else b"\x04") + address.packed
        except ValueError:
            raw = host.encode("idna")
            target = b"\x03" + bytes([len(raw)]) + raw
        connection.sendall(b"\x05\x01\x00" + target + struct.pack("!H", target_port))
        header = recv_exact(connection, 4)
        if header[:3] != b"\x05\x00\x00":
            raise OSError("The destination could not be reached from the company network.")
        size = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            size = recv_exact(connection, 1)[0]
        if size is None:
            raise OSError("The SOCKS5 response is invalid.")
        recv_exact(connection, size + 2)
        return connection
    except BaseException:
        connection.close()
        raise


class TunnelFailure(Exception):
    def __init__(self, text, retryable=True):
        super().__init__(text)
        self.retryable = retryable


def host_key_alias(endpoint, known_hosts):
    # Keep trusting exactly the keys already checked by the old two-server app.
    # Aliases follow the host even when the user changes its position in the route.
    suffix = f"{endpoint.host}-{endpoint.port}"
    candidates = [f"company-server-{suffix}", f"company-jump-{suffix}", f"company-gateway-{suffix}"]
    try:
        existing = {alias for line in Path(known_hosts).read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")
                    for alias in line.split()[0].split(",")}
    except OSError:
        existing = set()
    return next((alias for alias in candidates if alias in existing), candidates[0])


def ssh_command(settings, index, connect_port, forward_port, known_hosts):
    endpoint = settings.servers[index]
    last = index == len(settings.servers) - 1
    host = endpoint.host if index == 0 else "127.0.0.1"
    port = endpoint.port if index == 0 else connect_port
    command = ["/usr/bin/ssh", "-F", "/dev/null", "-N", "-T", "-p", str(port), "-l", endpoint.user]
    options = {
        "BatchMode": "no", "PreferredAuthentications": "password,keyboard-interactive",
        "PubkeyAuthentication": "no", "NumberOfPasswordPrompts": "1", "ForwardAgent": "no",
        "StrictHostKeyChecking": "accept-new", "UserKnownHostsFile": str(known_hosts),
        "GlobalKnownHostsFile": "/dev/null", "CheckHostIP": "no",
        "HostKeyAlias": host_key_alias(endpoint, known_hosts),
        "ServerAliveInterval": "15", "ServerAliveCountMax": "3", "ConnectTimeout": "12",
        "ExitOnForwardFailure": "yes", "ConnectionAttempts": "1", "LogLevel": "ERROR",
        "ControlMaster": "no", "PermitLocalCommand": "no", "RequestTTY": "no",
    }
    for key, value in options.items():
        command.extend(["-o", f"{key}={value}"])
    if not last:
        next_server = settings.servers[index + 1]
        remote = next_server.host
        if ":" in remote:
            remote = f"[{remote}]"
        command.extend(["-L", f"127.0.0.1:{forward_port}:{remote}:{next_server.port}"])
    else:
        command.extend(["-D", f"127.0.0.1:{settings.socks_port}"])
    command.append(host)
    return command


class OpenSSHTunnelController(threading.Thread):
    def __init__(self, settings, passwords, on_state, on_log, on_finished=lambda: None, data_dir=DATA_DIR):
        super().__init__(name="company-tunnel", daemon=True)
        settings.validate()
        for index, server in enumerate(settings.servers):
            if not passwords.get(server.credential_key()):
                raise ValueError(f"Enter the password for server {index + 1}.")
        self.settings = settings
        self.passwords = dict(passwords)
        self.on_state, self.on_log, self.on_finished = on_state, on_log, on_finished
        self.stop_event = threading.Event()
        self.data_dir = Path(data_dir)
        self.processes = []
        self.errors = {}
        self.readers = []
        self.broker = None

    def log(self, text):
        for value in self.passwords.values():
            if value:
                text = text.replace(value, "[hidden]")
        self.on_log(text[:3000])

    def stop(self):
        self.stop_event.set()

    def _launch(self, index, connect_port, forward_port):
        command = ssh_command(self.settings, index, connect_port, forward_port, self.data_dir / "known_hosts")
        guarded = [sys.executable, str(APP_DIR / "ssh_guard.py"), str(os.getpid()), *command]
        process = subprocess.Popen(guarded, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, text=True, env=self.broker.environment(str(index)),
                                   start_new_session=True)
        self.processes.append(process)
        self.errors[process.pid] = []
        def drain():
            for line in process.stderr:
                if line.strip():
                    self.errors[process.pid].append(line.strip())
                    self.errors[process.pid][:] = self.errors[process.pid][-12:]
        reader = threading.Thread(target=drain, daemon=True)
        self.readers.append(reader)
        reader.start()
        return process

    def _failure(self, process, index):
        time.sleep(0.08)  # Let the stderr reader drain a just-exited process.
        details = "\n".join(self.errors.get(process.pid, []))
        label = f"server {index + 1} ({self.settings.servers[index].display_name(index)})"
        self.log(f"{label}: {details or 'SSH connection closed'}")
        low = details.lower()
        if "permission denied" in low or "authentication failed" in low:
            return TunnelFailure(f"Sign-in to {label} failed. Check its username and password.", False)
        if "host key verification failed" in low or "identification has changed" in low:
            return TunnelFailure(f"The host key of {label} has changed. Connection stopped for review.", False)
        if "address already in use" in low:
            return TunnelFailure("The local port is in use. Choose another port.", False)
        if "connection timed out" in low or "operation timed out" in low:
            return TunnelFailure(f"SSH to {label} timed out. Check the server port and network access.")
        if "connection refused" in low:
            return TunnelFailure(f"SSH to {label} was refused. Check the SSH port.")
        return TunnelFailure(f"The connection to {label} was lost or could not be established.")

    def _wait_listener(self, process, port, index, last):
        deadline = time.monotonic() + 40
        while not self.stop_event.is_set() and time.monotonic() < deadline:
            for position, child in enumerate(self.processes):
                if child.poll() is not None:
                    raise self._failure(child, position)
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3) as sock:
                    if last:
                        sock.sendall(b"\x05\x01\x00")
                        if recv_exact(sock, 2) != b"\x05\x00":
                            raise OSError("SOCKS not ready")
                if process.poll() is not None:
                    raise self._failure(process, index)
                return
            except OSError:
                self.stop_event.wait(0.15)
        if not self.stop_event.is_set():
            server = self.settings.servers[index]
            raise TunnelFailure(f"Server {index + 1} ({server.host}:{server.port}) did not respond. "
                                "Check its address, SSH port and network access.")

    def _cleanup(self):
        for process in reversed(self.processes):
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)
                except ProcessLookupError:
                    pass
        for reader in self.readers:
            reader.join(timeout=1)
        for process in self.processes:
            if process.stderr:
                process.stderr.close()
        self.processes.clear()
        self.readers.clear()
        self.errors.clear()

    def run(self):
        final_error = None
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            credentials = {str(index): self.passwords[server.credential_key()]
                           for index, server in enumerate(self.settings.servers)}
            self.broker = AskpassBroker(credentials, self.log)
            attempts = 0
            ever_connected = False
            while not self.stop_event.is_set():
                try:
                    if not port_available(self.settings.socks_port):
                        raise TunnelFailure("The local port is in use. Change it in the settings.", False)
                    connect_port = None
                    used_ports = {self.settings.socks_port}
                    for index, server in enumerate(self.settings.servers):
                        if self.stop_event.is_set():
                            break
                        last = index == len(self.settings.servers) - 1
                        forward_port = self.settings.socks_port if last else free_port()
                        while not last and forward_port in used_ports:
                            forward_port = free_port()
                        used_ports.add(forward_port)
                        label = server.display_name(index)
                        self.on_state("connecting", f"Connecting to {label} · {index + 1} of {len(self.settings.servers)}…")
                        process = self._launch(index, connect_port, forward_port)
                        self._wait_listener(process, forward_port, index, last)
                        connect_port = forward_port
                    if self.stop_event.is_set():
                        break
                    attempts = 0
                    ever_connected = True
                    self.on_state("connected", "Connected to your workspace")
                    self.log(f"All {len(self.settings.servers)} server connections are ready. Company browser available.")
                    while not self.stop_event.wait(0.5):
                        for index, process in enumerate(self.processes):
                            if process.poll() is not None:
                                raise self._failure(process, index)
                    break
                except TunnelFailure as error:
                    self._cleanup()
                    if self.stop_event.is_set():
                        break
                    if not ever_connected or not error.retryable or not self.settings.reconnect:
                        raise
                    attempts += 1
                    delay = min(30, 3 * 2 ** min(attempts - 1, 4))
                    self.on_state("reconnecting", f"{error} Retrying in {delay} seconds…")
                    self.stop_event.wait(delay)
        except Exception as error:
            if not self.stop_event.is_set():
                final_error = str(error)
                self.log(final_error)
        finally:
            self._cleanup()
            if self.broker:
                self.broker.close()
            self.passwords.clear()
            self.on_state("error" if final_error else "disconnected", final_error or "Connection is off")
            self.on_finished()


def browser_command(settings, url, data_dir=DATA_DIR):
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("The website address is invalid.")
    executable = find_browser()
    if not executable:
        raise RuntimeError("Chrome or Chromium was not found on this computer.")
    native = settings.transport == "wireguard"
    base = Path(data_dir) / "browser-profile"
    if settings.profile_id != "default":
        base /= check_profile_id(settings.profile_id)
    profile = base / ("wireguard" if native else str(settings.socks_port))
    profile.mkdir(parents=True, exist_ok=True, mode=0o700)
    if native:
        return [executable, f"--user-data-dir={profile}", "--no-proxy-server", "--no-first-run",
                "--no-default-browser-check", "--new-window", url]
    return [executable, f"--user-data-dir={profile}", f"--proxy-server=socks5://127.0.0.1:{settings.socks_port}",
            "--proxy-bypass-list=<-loopback>", "--no-first-run", "--no-default-browser-check",
            "--disable-quic", "--disable-background-networking",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--new-window", url]


def find_browser():
    for name in ("google-chrome", "chromium", "chromium-browser", "msedge"):
        if executable := shutil.which(name):
            return executable
    candidates = []
    if sys.platform == "darwin":
        for root in (Path("/Applications"), Path.home() / "Applications"):
            candidates.extend((root / "Google Chrome.app/Contents/MacOS/Google Chrome",
                               root / "Chromium.app/Contents/MacOS/Chromium"))
    elif sys.platform == "win32":
        for variable in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            if root := os.environ.get(variable):
                candidates.extend((Path(root) / "Google/Chrome/Application/chrome.exe",
                                   Path(root) / "Microsoft/Edge/Application/msedge.exe"))
    return next((str(path) for path in candidates if path.is_file()), None)


def TunnelController(*args, **kwargs):
    settings = args[0] if args else kwargs["settings"]
    if (not settings.device_vpn and sys.platform == "linux" and not getattr(sys, "frozen", False)
            and os.environ.get("COMPANY_CONNECT_BACKEND") != "native"):
        return OpenSSHTunnelController(*args, **kwargs)
    from native_transport import NativeTunnelController
    return NativeTunnelController(*args, **kwargs)
