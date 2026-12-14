#!/usr/bin/python3 -I
"""Ubuntu native WireGuard helper. Install a reviewed, root-owned copy only.

One request over inherited private pipes. No command, path or shell fragment
comes from the caller. No persistent changes outside a session's /run journal.
"""
import base64
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys

IFACE = 'ccwg0'
TABLE = 'cc_wg_guard'
MARK = '51878'
PRIORITY = '10978'
RUNTIME = Path('/run/company-connect-wg')


class Invalid(ValueError):
    pass


def check(condition, message="Invalid WireGuard configuration."):
    if not condition:
        raise Invalid(message)


def key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        check(len(decoded) == 32 and any(decoded) and base64.b64encode(decoded).decode() == value)
    except (TypeError, ValueError):
        raise Invalid("Invalid WireGuard key.") from None
    return value


def address(value, version=None):
    try:
        check(isinstance(value, str) and '%' not in value)
        ip = ipaddress.ip_address(value)
        check((not version or ip.version == version) and not ip.is_unspecified
              and not ip.is_loopback and not ip.is_link_local and not ip.is_multicast
              and not getattr(ip, 'ipv4_mapped', None) and str(ip) != '255.255.255.255')
        return str(ip)
    except ValueError:
        raise Invalid("Use a unicast IP address of the required family.") from None


def validate(data):
    check(isinstance(data, dict) and set(data) == {
        'private', 'public', 'psk', 'endpoint', 'port', 'v4', 'v6', 'dns', 'kill'})
    for name in ('private', 'public', 'psk'):
        if name != 'psk' or data[name] != '':
            key(data[name])
    check(type(data['kill']) is bool)
    check(type(data['port']) is int and 1 <= data['port'] <= 65535)
    address(data['endpoint'], 4)
    address(data['v4'], 4)
    if data['v6']:
        address(data['v6'], 6)
    else:
        check(data['v6'] == '')
    address(data['dns'], 4)
    check(len({data['v4'], data['dns'], data['endpoint']}) == 3,
          "Tunnel address, DNS and endpoint must differ.")
    return data


def run(*args, content=None, optional=False):
    result = subprocess.run(args, input=content or '', capture_output=True, text=True,
                            timeout=6, check=False)
    if result.returncode and not optional:
        raise RuntimeError()
    return result.stdout.strip() if not result.returncode else ''


def guard(data, chain='output'):
    # Only WireGuard's marked outer UDP travels on the current underlying
    # network. No host-wide exemption for plaintext destined to the endpoint.
    # An exclusive create and the complete ruleset form one nft transaction.
    return f"""create table inet {TABLE}
table inet {TABLE} {{
 chain {chain} {{
  type filter hook output priority -140; policy drop;
  oifname "lo" accept
  oifname "{IFACE}" accept
  meta mark {MARK} ip daddr {data['endpoint']} udp dport {data['port']} accept
  udp sport 68 udp dport 67 accept
  udp sport 546 udp dport 547 accept
  ip6 hoplimit 255 icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept
 }}
}}
"""


def wg_config(data):
    psk = f"PresharedKey = {data['psk']}\n" if data['psk'] else ''
    allowed = '0.0.0.0/0' + (', ::/0' if data['v6'] else '')
    return (f"[Interface]\nPrivateKey = {data['private']}\nFwMark = {MARK}\n"
            f"[Peer]\nPublicKey = {data['public']}\n{psk}AllowedIPs = {allowed}\n"
            f"Endpoint = {data['endpoint']}:{data['port']}\nPersistentKeepalive = 25\n")


def interface_state():
    return json.loads(run('ip', '-j', '-d', 'link', 'show'))


def owns_link(state):
    return any(dev['ifname'] == IFACE and dev.get('ifindex') == state.get('ifindex', -1)
               and dev.get('linkinfo', {}).get('info_kind') == 'wireguard'
               for dev in interface_state())


def owns_guard(state):
    chain = state.get('chain')
    return chain and f'chain {chain} {{' in run('nft', 'list', 'table', 'inet', TABLE)


def check_network(data):
    for item in interface_state():
        kind = item.get('linkinfo', {}).get('info_kind')
        check(item['ifname'] != IFACE and kind not in ('wireguard', 'tun', 'xfrm', 'vrf', 'vti'),
              "Disconnect other VPNs first.")
    for family in ('-4', '-6'):
        for rule in json.loads(run('ip', family, '-j', 'rule', 'show')):
            check(rule.get('priority') in (0, 32766, 32767) and rule.get('table') in
                  ('main', 'local', 'default'), "Custom policy routing or another VPN detected.")
        routes = json.loads(run('ip', family, '-j', 'route', 'show', 'table', 'all'))
        for route in routes:
            check(str(route.get('table')) != MARK and route.get('prefsrc') not in
                  (data['v4'], data['v6']), "Conflicting route or address.")
            destination = route.get('dst', 'default')
            if destination != 'default':
                network = ipaddress.ip_network(destination, strict=False)
                candidate = data['v4'] if network.version == 4 else data['v6']
                if candidate and network.prefixlen:
                    check(ipaddress.ip_address(candidate) not in network,
                          "WireGuard address overlaps a local network.")
    check(f'table inet {TABLE}' not in run('nft', 'list', 'tables').splitlines())
    check('dev ' in run('ip', '-4', 'route', 'get', data['endpoint'], 'mark', MARK))


def record(state):
    tmp = RUNTIME / 'next'
    tmp.write_text(json.dumps(state))
    tmp.replace(RUNTIME / 'state')


def policy_rules(endpoint, ipv6):
    # Preserve reverse-path lookups for encrypted packets under strict rp_filter.
    # The output guard still rejects unmarked application traffic on this route.
    rules = {
        'endpoint': ['-4', '10974', 'to', address(endpoint, 4) + '/32', 'table', 'main'],
        'dhcp4': ['-4', '10975', 'ipproto', 'udp', 'sport', '68', 'dport', '67', 'table', 'main'],
        '-4': ['-4', PRIORITY, 'not', 'fwmark', MARK, 'table', MARK],
    }
    if ipv6:
        rules.update({
            'dhcp6': ['-6', '10975', 'ipproto', 'udp', 'sport', '546', 'dport', '547', 'table', 'main'],
            'local6': ['-6', '10976', 'to', 'fe80::/10', 'table', 'main'],
            'control6': ['-6', '10977', 'to', 'ff02::/16', 'table', 'main'],
            '-6': ['-6', PRIORITY, 'not', 'fwmark', MARK, 'table', MARK],
        })
    return rules


def cleanup(state, hold=False):
    """Leave protection until every other action has completed."""
    failed = False
    # A timeout or hard interruption may leave a successful kernel change
    # without its acknowledgment. Reconcile the in-flight operation too.
    pending = state.pop('creating', None)
    if pending and pending not in state['owned']:
        state['owned'].append(pending)
    for item in reversed(state['owned'][:]):
        if item == 'guard' and (hold or failed):
            continue
        try:
            if item not in ('guard', 'link'):
                family, priority, *args = policy_rules(state['endpoint'], state['ipv6'])[item]
                rules = json.loads(run('ip', family, '-j', 'rule', 'show'))
                # The delete includes every selector. Never remove by priority
                # alone, even if another agent has reused our reserved number.
                if any(str(rule.get('priority')) == priority and
                       str(rule.get('table')) in (args[-1], '254' if args[-1] == 'main' else MARK)
                       for rule in rules):
                    run('ip', family, 'rule', 'del', 'priority', priority, *args)
            elif item == 'link':
                if owns_link(state):
                    run('resolvectl', 'revert', IFACE, optional=True)
                    # Link removal also drops per-link resolved state and our default routes.
                    run('ip', 'link', 'del', 'dev', IFACE)
            elif item == 'guard' and f'table inet {TABLE}' in run('nft', 'list', 'tables').splitlines():
                if owns_guard(state):
                    run('nft', 'delete', 'table', 'inet', TABLE)
            state['owned'].remove(item)
            record(state)
        except Exception:
            failed = True
    if not state['owned']:
        (RUNTIME / 'state').unlink(missing_ok=True)
    return not failed


def counters(data):
    def fields(name):
        result = run('wg', 'show', IFACE, name).split()
        check(result[0] == data['public'])
        return list(map(int, result[1:]))
    handshake, = fields('latest-handshakes')
    rx, tx = fields('transfer')
    route = run('ip', '-4', 'route', 'get', data['endpoint'], 'mark', MARK, optional=True)
    check(f'dev {IFACE} ' not in route)
    check(f'dev {IFACE}' in run('ip', '-4', 'route', 'get', data['dns']))
    return {'handshake': handshake, 'rx': rx, 'tx': tx,
            'network': route.split('\n')[0].split(' uid ')[0]}


def emit(value):
    print(json.dumps(value), flush=True)


def serve():
    with ExitStack() as resources:
        _serve(resources)


def _serve(resources):
    import fcntl
    stage = 'request'
    state = None
    stopped = False
    ready = False
    try:
        request = json.loads(sys.stdin.buffer.readline(4096))
        if request != {'cleanup': True}:
            validate(request)
        RUNTIME.mkdir(mode=0o700, exist_ok=True)
        lock = resources.enter_context((RUNTIME / 'lock').open('a'))
        stage = 'busy'
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal = RUNTIME / 'state'
        stage = 'stale'
        if journal.exists():
            if request != {'cleanup': True}:
                raise RuntimeError()
            check(cleanup(json.loads(journal.read_text())))
        if request == {'cleanup': True}:
            emit('stopped')
            return
        stage = 'conflict'
        check_network(request)
        # Request a positive signed-32-bit kernel index atomically at link
        # creation. Reusing a name alone must never authorize stale cleanup.
        state = {'owned': [], 'endpoint': request['endpoint'], 'ipv6': bool(request['v6']),
                 'ifindex': 65536 + secrets.randbelow(2**30), 'chain': 'output_' + secrets.token_hex(12)}

        def create(name, *args, **kwargs):
            state['creating'] = name
            record(state)
            try:
                run(*args, **kwargs)
            except RuntimeError:
                # A rejected command cannot establish ownership. A timeout
                # instead requires the pending marker check in cleanup.
                state.pop('creating', None)
                raise
            state['owned'].append(name)
            state.pop('creating', None)
            record(state)

        stage = 'firewall'
        create('guard', 'nft', '-f', '-', content=guard(request, state['chain']))
        check(owns_guard(state))
        stage = 'interface'
        create('link', 'ip', 'link', 'add', 'dev', IFACE, 'index', str(state['ifindex']), 'type', 'wireguard')
        check(owns_link(state))
        run('wg', 'setconf', IFACE, '/dev/stdin', content=wg_config(request))
        run('ip', '-4', 'address', 'add', request['v4'] + '/32', 'dev', IFACE)
        if request['v6']:
            run('ip', '-6', 'address', 'add', request['v6'] + '/128', 'dev', IFACE, 'nodad')
        run('ip', 'link', 'set', 'dev', IFACE, 'mtu', '1280', 'up')
        stage = 'routes'
        for family in ('-4', '-6'):
            if family == '-6' and not request['v6']:
                continue  # nft guard blocks unsupported IPv6
            run('ip', family, 'route', 'add', 'default', 'dev', IFACE, 'table', MARK)
        for name, rule in policy_rules(request['endpoint'], request['v6']).items():
            family, priority, *args = rule
            create(name, 'ip', family, 'rule', 'add', 'priority', priority, *args)
        stage = 'dns'
        run('resolvectl', 'dns', IFACE, request['dns'])
        run('resolvectl', 'domain', IFACE, '~.')
        run('resolvectl', 'default-route', IFACE, 'yes')
        stage = 'routes'
        ready = True
        emit('ready')
        while True:
            command = sys.stdin.buffer.readline(16)
            if command == b'STOP\n':
                stopped = True
                break
            if command != b'STATS\n':
                break
            check(owns_link(state) and owns_guard(state))
            emit(counters(request))
    except Exception:
        emit({'error': stage})
    finally:
        if state is not None:
            hold = request['kill'] and not stopped and ready
            ok = cleanup(state, hold)
            emit('cleanup-error' if not ok else 'held' if hold else 'stopped')


if __name__ == '__main__':
    if os.geteuid() or len(sys.argv) != 1:
        sys.exit(1)
    os.umask(0o077)
    os.environ.clear()
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, lambda *_: sys.exit(1))
    emit('authorized')
    serve()
