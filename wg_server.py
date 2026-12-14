"""Auditable Ubuntu server program sent over a verified SSH channel on setup only.

Preflight does not create files, load modules or change the host. The installed
copy also handles the systemd service and the independent rollback timer.
"""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path('/etc/company-connect-wg')
PROGRAM = ROOT / 'service.py'
STATE = ROOT / 'server.json'
PENDING = ROOT / 'pending.json'
SECRET = ROOT / 'private'
UNIT = Path('/etc/systemd/system/company-connect-wg.service')
IFACE = 'ccsrv0'
TABLE = 'cc_server'
SERVICE = """[Unit]
Description=Company Connect WireGuard
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I -B /etc/company-connect-wg/service.py start
ExecStop=/usr/bin/python3 -I -B /etc/company-connect-wg/service.py stop

[Install]
WantedBy=multi-user.target
"""


class Refusal(Exception):
    pass


def require(condition, reason='invalid'):
    if not condition:
        raise Refusal(reason)


def run(*args, content='', timeout=12, stage='server', optional=False):
    try:
        process = subprocess.run(args, input=content, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise Refusal(stage) from None
    if process.returncode:
        if optional:
            return ''
        raise Refusal(stage)
    return process.stdout.strip()


def atomic(path, content):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.cc-')
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def write_json(path, data):
    atomic(path, json.dumps(data, sort_keys=True))


def public(value):
    try:
        raw = base64.b64decode(value, validate=True)
        require(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == value)
    except (ValueError, TypeError):
        raise Refusal('invalid') from None
    return value


def network(subnet):
    net = ipaddress.IPv4Network(subnet)
    require(net.prefixlen == 24 and any(net.subnet_of(ipaddress.ip_network(block))
            for block in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']), 'subnet')
    return net


def forwarding(device):
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', device), 'network')
    return Path('/proc/sys/net/ipv4/conf') / device / 'forwarding'


def forward_chain(state):
    return 'forward_' + fingerprint(state.get('public', ''))[:24]


def firewall(state):
    dev, net = state['device'], network(state['subnet'])
    forwarding(dev)
    # Enabling ingress forwarding on the uplink must not open forwarding
    # between other networks when the previous value was zero.
    protect = '' if state['forward'] == '1' else f'iifname "{dev}" drop'
    return f"""create table ip {TABLE}
table ip {TABLE} {{
 chain {forward_chain(state)} {{
  type filter hook forward priority -10; policy accept;
  iifname "{IFACE}" oifname "{dev}" ip saddr {net} accept
  iifname "{IFACE}" drop
  oifname "{IFACE}" iifname "{dev}" ip daddr {net} ct state established,related accept
  oifname "{IFACE}" drop
  {protect}
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  iifname "{IFACE}" oifname "{dev}" ip saddr {net} masquerade
 }}
}}
"""


def check_firewall(managed):
    for unit in ('ufw', 'firewalld', 'nftables', 'netfilter-persistent', 'docker', 'libvirtd'):
        if run('systemctl', 'is-active', unit, optional=True) == 'active' or run(
                'systemctl', 'is-enabled', unit, optional=True) == 'enabled':
            raise Refusal('firewall')
    for name in ('ip_tables_names', 'ip6_tables_names'):
        legacy = Path('/proc/net') / name
        require(not legacy.exists() or not legacy.read_text().strip(), 'firewall')
    tables = run('nft', 'list', 'tables', stage='firewall').splitlines()
    require(tables == ([f'table ip {TABLE}'] if managed else []), 'firewall')


def check_packages():
    missing = []
    for package in ('iproute2', 'nftables', 'wireguard-tools'):
        if run('dpkg-query', '-W', '-f=${Status}', package, optional=True) != 'install ok installed':
            missing.append(package)
    # Require the inspection tools before any change.
    require(not set(missing).difference({'wireguard-tools'}), 'prerequisites')
    if missing:
        try:
            import apt
            cache = apt.Cache(memonly=True)
            for name in missing:
                candidate = cache[name].candidate
                require(candidate and candidate.origins and all(origin.trusted and origin.origin == 'Ubuntu'
                        for origin in candidate.origins), 'packages')
                missing[missing.index(name)] = name + '=' + candidate.version
            simulation = run('apt-get', '-s', '--no-install-recommends', '--no-remove', 'install',
                             *missing, stage='packages')
            require([line.split()[1] for line in simulation.splitlines() if line.startswith('Inst ')]
                    == ['wireguard-tools'], 'packages')
        except Exception:
            raise Refusal('packages') from None
    return missing


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def interfaces_by_name():
    return {dev['ifname']: dev for dev in json.loads(run('ip', '-j', '-d', 'link', 'show'))}


def owns_link(links, runtime):
    link = links.get(IFACE, {})
    return (link.get('ifindex') == runtime['ifindex']
            and link.get('linkinfo', {}).get('info_kind') == 'wireguard')


def require_peer_owner(state):
    """Validate the live link against the journal and the trusted server snapshot."""
    try:
        runtime = json.loads((ROOT / 'runtime.json').read_text())
        require(runtime.get('configured') is True and type(runtime['ifindex']) is int
                and 0 < runtime['ifindex'] < 2**31 and owns_link(interfaces_by_name(), runtime)
                and run('wg', 'show', IFACE, 'public-key') == public(state['public']), 'drift')
        return runtime
    except (OSError, ValueError, KeyError, TypeError, AttributeError, Refusal):
        raise Refusal('drift') from None


def allowed_peers():
    return {row.split()[0]: row.split()[1:]
            for row in run('wg', 'show', IFACE, 'allowed-ips').splitlines() if row.strip()}


def remove_peer(state, peer, client, stage):
    # Removal is idempotent if an earlier attempt reached the kernel but
    # failed to update the disk. Never remove a subsequently reassigned key.
    require_peer_owner(state)
    live = allowed_peers()
    if peer in live:
        require(client and live[peer] == [client + '/32'], 'drift')
    require_peer_owner(state)
    run('wg', 'set', IFACE, 'peer', public(peer), 'remove', stage=stage)


def check_running(state):
    runtime = require_peer_owner(state)
    require(runtime.get('rules') == state['rules'], 'drift')
    require(not UNIT.is_symlink() and UNIT.samefile(ROOT / 'service.unit') and
            UNIT.read_text() == SERVICE and SECRET.stat().st_mode & 0o077 == 0, 'drift')
    require(run('systemctl', 'is-enabled', UNIT.name) == 'enabled'
            and run('systemctl', 'is-active', UNIT.name) == 'active', 'drift')
    require(run('wg', 'show', IFACE, 'listen-port') == str(state['port']), 'drift')
    require(allowed_peers() == {k: [v + '/32'] for k, v in state['peers'].items()}, 'drift')
    require(forwarding(IFACE).read_text().strip() == forwarding(state['device']).read_text().strip() == '1',
            'drift')
    require(fingerprint(run('nft', 'list', 'table', 'ip', TABLE)) == state['rules'], 'drift')
    require(str(network(state['subnet'])[1]) + '/24' in run('ip', '-4', 'address', 'show', 'dev', IFACE),
            'drift')


def inspect(port, subnet, peer):
    require(type(port) is int and 1024 <= port <= 65535)
    net = network(subnet)
    public(peer)
    release = Path('/etc/os-release').read_text()
    require(re.search('^ID=ubuntu$', release, re.M) and re.search(
        r'^VERSION_ID="?(22\.04|24\.04|26\.04)"?$', release, re.M), 'unsupported')
    require(Path('/run/systemd/system').exists() and (Path('/sys/module/wireguard').exists()
            or run('modinfo', '-F', 'filename', 'wireguard', optional=True)), 'kernel')
    require(not PENDING.exists(), 'busy')
    managed = STATE.exists()
    missing = check_packages()
    check_firewall(managed)
    defaults = json.loads(run('ip', '-4', '-j', 'route', 'show', 'default'))
    require(len(defaults) == 1 and 'dev' in defaults[0], 'network')
    dev = defaults[0]['dev']
    current = forwarding(dev).read_text().strip()
    require(current in ('0', '1'), 'network')
    interfaces = json.loads(run('ip', '-j', '-d', 'link', 'show'))
    wireguard = sorted(item['ifname'] for item in interfaces
                       if item.get('linkinfo', {}).get('info_kind') == 'wireguard')
    require(all(re.fullmatch('[a-zA-Z0-9_.-]{1,15}', name) for name in wireguard), 'network')
    configured = sorted(path.stem for path in Path('/etc/wireguard').glob('*.conf'))
    # Inactive external configurations may reserve the requested port or subnet.
    require(all(name in wireguard for name in configured) and IFACE not in configured, 'conflict')
    if managed:
        state = json.loads(STATE.read_text())
        require((state['device'], state['port'], state['subnet']) == (dev, port, subnet), 'conflict')
        require(not missing and IFACE in wireguard, 'drift')
        check_running(state)
    else:
        require(not ROOT.exists() and not ROOT.is_symlink() and not UNIT.exists() and not UNIT.is_symlink()
                and not run('systemctl', 'show', '-p', 'FragmentPath', '--value', UNIT.name, optional=True)
                and not any(item['ifname'] == IFACE for item in interfaces), 'conflict')
        state = {'port': port, 'subnet': subnet, 'device': dev, 'forward': current, 'peers': {}}
    for route in json.loads(run('ip', '-4', '-j', 'route', 'show', 'table', 'all')):
        dst = route.get('dst', 'default')
        if dst != 'default' and route.get('dev') != IFACE:
            require(not net.overlaps(ipaddress.IPv4Network(dst, strict=False)), 'conflict')
    for name in wireguard:
        if name != IFACE:
            require(run('wg', 'show', name, 'listen-port') != str(port), 'conflict')
    sockets = run('ss', '-Huan', 'sport', '=', ':' + str(port))
    require(managed or not sockets, 'conflict')
    peers = state['peers']
    action = ('reuse' if peer in peers else 'enroll') if managed else 'install'
    client = peers.get(peer) or next((str(ip) for ip in list(net.hosts())[1:] if str(ip) not in peers.values()), None)
    require(client, 'capacity')
    return {'action': action, 'client': client, 'public': state.get('public', ''), 'device': dev,
            'missing': missing, 'interfaces': wireguard, 'forward': current, 'snapshot': fingerprint(state)}


def start():
    state = json.loads(STATE.read_text())
    dev = state['device']
    check_firewall(False)
    require(forwarding(dev).read_text().strip() == state['forward'], 'drift')
    links = interfaces_by_name()
    require(IFACE not in links, 'conflict')
    # Record intent before every ambiguous kernel operation. A command may
    # time out after its netlink request took effect. Keep this per-start
    # index separate from the stable installation rules and peer snapshot.
    journal = ROOT / 'runtime.json'
    runtime = {'ifindex': 65536 + secrets.randbelow(2**30),
               'uplink': links.get(dev, {}).get('ifindex')}
    write_json(journal, runtime)
    try:
        run('ip', 'link', 'add', 'dev', IFACE, 'index', str(runtime['ifindex']), 'type', 'wireguard')
        require(owns_link(interfaces_by_name(), runtime), 'conflict')
        config = f"[Interface]\nPrivateKey = {SECRET.read_text().strip()}\nListenPort = {state['port']}\n"
        for pub, addr in state['peers'].items():
            config += f"[Peer]\nPublicKey = {public(pub)}\nAllowedIPs = {ipaddress.IPv4Address(addr)}/32\n"
        run('wg', 'setconf', IFACE, '/dev/stdin', content=config)
        runtime['configured'] = True
        run('ip', '-4', 'address', 'add', str(network(state['subnet'])[1]) + '/24', 'dev', IFACE)
        run('ip', 'link', 'set', IFACE, 'mtu', '1280', 'up')
        runtime['guard'] = True
        write_json(journal, runtime)
        run('nft', '-f', '-', content=firewall(state))
        rules = run('nft', 'list', 'table', 'ip', TABLE)
        require(f"chain {forward_chain(state)} {{" in rules, 'drift')
        runtime['rules'] = fingerprint(rules)
        require(runtime['rules'] == state.get('rules', runtime['rules']), 'drift')
        runtime['forwarding'] = True
        write_json(journal, runtime)
        forwarding(IFACE).write_text('1')
        forwarding(dev).write_text('1')
    except Exception:
        stop()
        raise


def stop():
    journal = ROOT / 'runtime.json'
    if not journal.exists():
        return
    runtime = json.loads(journal.read_text())
    state = json.loads(STATE.read_text())
    links = interfaces_by_name()
    dev = state['device']
    if (runtime.get('forwarding') and forwarding(dev).exists()
            and links.get(dev, {}).get('ifindex') == runtime['uplink']):
        forwarding(dev).write_text(state['forward'])
    if owns_link(links, runtime):
        if not runtime.get('configured') or run('wg', 'show', IFACE, 'public-key') == state['public']:
            run('ip', 'link', 'delete', 'dev', IFACE)
    if runtime.get('guard') and f'table ip {TABLE}' in run('nft', 'list', 'tables').splitlines():
        rules = run('nft', 'list', 'table', 'ip', TABLE)
        if (f"chain {forward_chain(state)} {{" in rules
                and ('rules' not in runtime or fingerprint(rules) == runtime['rules'])):
            run('nft', 'delete', 'table', 'ip', TABLE)
    journal.unlink()


def remove():
    # Publish the unit with a no-clobber hard link. Its inode remains our
    # ownership proof even if setup is interrupted immediately after linking.
    saved_unit = ROOT / 'service.unit'
    if UNIT.exists() and not UNIT.is_symlink() and saved_unit.exists() and UNIT.samefile(saved_unit):
        require(UNIT.read_text() == SERVICE, 'drift')
        # Only an active service receives ExecStop. A failed start cleans up
        # its own resources, so never delete a pre-existing link by name.
        run('systemctl', 'disable', '--now', UNIT.name, stage='rollback')
        # ExecStop is skipped for a failed startup. Reconcile any remaining
        # journal after systemd has stopped the unit and before removing it.
        stop()
        UNIT.unlink()
        run('systemctl', 'daemon-reload')
    for path in (SECRET, STATE, PROGRAM, saved_unit, PENDING):
        path.unlink(missing_ok=True)
    ROOT.rmdir()


def rollback(token):
    if not PENDING.exists():
        return {'rolled_back': False}
    pending = json.loads(PENDING.read_text())
    if pending['token'] != token:
        return {'rolled_back': False}
    if pending['before'] is None:
        remove()
    else:
        before, peer = pending['before'], public(pending['peer'])
        current = json.loads(STATE.read_text())
        require(peer not in before['peers'], 'drift')
        # The kernel can have accepted the update before STATE was replaced.
        # Accept exactly these two snapshots and retain the backup on drift.
        client = pending.get('client', current['peers'].get(peer))
        after = dict(before, peers={**before['peers'], peer: client})
        require(current == before or current == after, 'drift')
        if pending.get('enrolling', True):
            remove_peer(before, peer, client, 'rollback')
            write_json(STATE, before)
        else:
            # Pre-mutation failure. No peer operation was attempted, so any
            # concurrently added peer belongs to somebody else.
            require(current == before, 'drift')
        PENDING.unlink()
    return {'rolled_back': True}


def timer_name(token):
    require(isinstance(token, str) and re.fullmatch('[a-f0-9]{32}', token))
    return 'cc-rollback-' + token


def apply(request, source):
    token, peer = request['token'], request['peer']
    unit = timer_name(token)
    plan = inspect(request['port'], request['subnet'], peer)
    require(request['review'] == fingerprint(plan) and plan['action'] in ('install', 'enroll'), 'changed')
    before = None
    if plan['action'] == 'install':
        require(not UNIT.exists() and not UNIT.is_symlink(), 'changed')
        ROOT.mkdir(mode=0o700)
    else:
        before = json.loads(STATE.read_text())
    try:
        if before is None:
            atomic(PROGRAM, source)
        pending = {'token': token, 'peer': peer, 'client': plan['client'],
                   'before': before, 'enrolling': False}
        write_json(PENDING, pending)
    except Exception:
        # No service, timer, interface or key has been touched at this point.
        if before is None:
            PROGRAM.unlink(missing_ok=True)
            PENDING.unlink(missing_ok=True)
            ROOT.rmdir()
        raise
    try:
        run('systemd-run', '--quiet', '--on-active=360', '--timer-property=AccuracySec=1s', '--unit', unit,
            '/usr/bin/python3', '-I', '-B', str(PROGRAM), 'rollback', token, stage='timer')
        if before is None:
            if plan['missing']:
                run('apt-get', '-y', '--no-remove', '--no-install-recommends', 'install', *plan['missing'],
                    timeout=110, stage='packages')
            private = run('wg', 'genkey')
            atomic(SECRET, private + '\n')
            server = public(run('wg', 'pubkey', content=private + '\n'))
            state = {'public': server, 'port': request['port'], 'subnet': request['subnet'],
                     'device': plan['device'], 'forward': plan['forward'], 'peers': {peer: plan['client']}}
            write_json(STATE, state)
            saved_unit = ROOT / 'service.unit'
            atomic(saved_unit, SERVICE)
            os.link(saved_unit, UNIT)
            run('systemctl', 'daemon-reload')
            run('systemctl', 'enable', '--now', UNIT.name, timeout=45)
            state['rules'] = fingerprint(run('nft', 'list', 'table', 'ip', TABLE))
        else:
            state = json.loads(STATE.read_text())
            require(state == before and peer not in before['peers']
                    and plan['client'] not in before['peers'].values(), 'drift')
            live = allowed_peers()
            require(peer not in live and not any(plan['client'] + '/32' in ips for ips in live.values()), 'drift')
            pending['enrolling'] = True
            write_json(PENDING, pending)
            require_peer_owner(before)
            state['peers'][peer] = plan['client']
            run('wg', 'set', IFACE, 'peer', peer, 'allowed-ips', plan['client'] + '/32')
        write_json(STATE, state)
        check_running(state)
        return {'public': state['public']}
    except Exception:
        rollback(token)
        raise


def main(request, source=''):
    require(os.geteuid() == 0, 'privileges')
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', DEBIAN_FRONTEND='noninteractive')
    action = request['action']
    if action == 'inspect':
        return inspect(request['port'], request['subnet'], request['peer'])
    if action == 'start':
        return start()
    if action == 'stop':
        return stop()
    # Lock a stable directory inode, independent of the lifetime of ROOT.
    lock = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | (0 if action == 'rollback' else fcntl.LOCK_NB))
        return locked_action(request, source)
    finally:
        os.close(lock)


def locked_action(request, source):
    action = request['action']
    if action == 'apply':
        return apply(request, source)
    if action == 'rollback':
        return rollback(request['token'])
    if action == 'commit':
        token = request['token']
        unit = timer_name(token)
        require(json.loads(PENDING.read_text())['token'] == token, 'changed')
        check_running(json.loads(STATE.read_text()))
        PENDING.unlink()
        run('systemctl', 'stop', unit + '.timer', optional=True)
        return {'committed': True}
    require(not PENDING.exists(), 'busy')
    state = json.loads(STATE.read_text())
    check_running(state)
    if action == 'remove':
        remove()
    elif action == 'revoke':
        peer = public(request['peer'])
        require(peer in state['peers'])
        remove_peer(state, peer, state['peers'][peer], 'server')
        del state['peers'][peer]
        write_json(STATE, state)
    else:
        raise Refusal('invalid')


def respond(request, source):
    try:
        print(json.dumps({'result': main(request, source)}))
    except Refusal as error:
        print(json.dumps({'error': str(error)}))
    except Exception:
        print(json.dumps({'error': 'server'}))


if __name__ == '__main__' and len(sys.argv) > 1:
    action, *args = sys.argv[1:]
    main({'action': action, 'token': args[0] if args else '', 'peer': args[0] if args else ''})
