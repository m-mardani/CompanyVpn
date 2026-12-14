"""No elevation. Exercise Linux helpers against fake commands and disposable files only."""
from contextlib import ExitStack
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import warnings
from unittest import mock

import wg_helper as client
from test_wireguard import HOST, DNS, PRIVATE, PUBLIC, PLAN, PROFILE, SETUP, wg

if sys.platform == 'linux':
    import wg_server as server


@unittest.skipUnless(sys.platform == 'linux', 'Linux WireGuard helper')
class HelperTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        patch = self.stack.enter_context
        directory = Path(patch(tempfile.TemporaryDirectory()))
        patch(mock.patch.object(client, 'RUNTIME', directory))
        patch(mock.patch.object(client, 'run', side_effect=self.execute))
        self.commands = []
        self.table = self.link = False
        self.ifindex = 5
        self.nft_rules = ''
        self.rules = []
        self.routes = []
        self.fail_at = ()
        self.events = []
        patch(mock.patch.object(client, 'emit', self.events.append))

    def execute(self, *args, **kwargs):
        self.commands.append(args)
        self.assertNotIn(PRIVATE, str(args))
        if args == self.fail_at:
            raise RuntimeError
        if args == ('ip', '-j', '-d', 'link', 'show'):
            return json.dumps([{'ifname': client.IFACE, 'ifindex': self.ifindex,
                                'linkinfo': {'info_kind': 'wireguard'}}]
                              if self.link else [])
        if args == ('nft', 'list', 'tables'):
            return 'table inet ' + client.TABLE if self.table else ''
        if args == ('nft', 'list', 'table', 'inet', client.TABLE):
            if not self.table:
                raise RuntimeError('missing table')
            return self.nft_rules
        if args == ('nft', '-f', '-'):
            data = kwargs['content']
            self.assertTrue(data.startswith('create table inet ' + client.TABLE + '\n'))
            if self.table:
                raise RuntimeError('already exists')
            self.table = True
            self.nft_rules = data.split('\n', 1)[1]
        if args == ('nft', 'delete', 'table', 'inet', client.TABLE):
            self.table = False
            self.nft_rules = ''
        if args[:2] == ('ip', 'link') and args[2] != 'set':
            if args[2] == 'add':
                self.ifindex = int(args[args.index('index')+1])
                self.assertTrue(0 < self.ifindex < 2**31)
            self.link = args[2] == 'add'
        if args[0] == 'ip' and args[2:4] == ('-j', 'rule'):
            return json.dumps([dict(priority=int(r[5]), table=r[-1]) for r in self.rules if r[1] == args[1]])
        if args[0] == 'ip' and args[2:4] == ('-j', 'route'):
            return json.dumps(self.routes)
        if args[0] == 'ip' and args[2] == 'rule':
            if args[3] == 'add':
                self.rules.append(args)
            else:
                self.rules.remove((*args[:3], 'add', *args[4:]))
        if args[:4] == ('ip', '-4', 'route', 'get'):
            return 'dev uplink' if args[4] == HOST else 'dev ' + client.IFACE
        return ''

    def session(self, request, end=b'STOP\n'):
        stream = io.BytesIO(json.dumps(request).encode() + b'\n' + end)
        with mock.patch.object(client.sys, 'stdin', mock.Mock(buffer=stream)):
            client.serve()

    def test_dual_stack_and_restore(self):
        data = dict(PROFILE.config, v6='2001:db8::2')
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter('always', ResourceWarning)
            self.session(data)
        self.assertFalse([w for w in captured if issubclass(w.category, ResourceWarning)])
        self.assertEqual(self.events, ['ready', 'stopped'])
        for family in ('-4', '-6'):
            self.assertIn(('ip', family, 'route', 'add', 'default', 'dev', client.IFACE,
                           'table', client.MARK), self.commands)
            self.assertIn(('ip', family, 'rule', 'add', 'priority', client.PRIORITY,
                           'not', 'fwmark', client.MARK, 'table', client.MARK), self.commands)
        self.assertTrue(any(c[-4:] == ('to', HOST + '/32', 'table', 'main') for c in self.commands))
        self.assertIn(('resolvectl', 'dns', client.IFACE, DNS), self.commands)
        self.assertIn(('resolvectl', 'domain', client.IFACE, '~.'), self.commands)
        self.assertIn(('resolvectl', 'revert', client.IFACE), self.commands)
        self.assertIn('::/0', client.wg_config(data))
        self.assertIn('policy drop', client.guard(data))
        self.assertIn('meta mark ' + client.MARK, client.guard(data))
        self.assertFalse(self.rules or self.link or self.table)
        self.assertEqual(self.commands[-1][:2], ('nft', 'delete'))

    def test_ipv4_only_blocks_v6_and_interrupt_requires_explicit_restore(self):
        data = dict(PROFILE.config, kill=True)
        self.session(data, b'')
        self.assertEqual(self.events, ['ready', 'held'])
        self.assertNotIn('::/0', client.wg_config(data))
        self.assertIn('table inet', client.guard(data))
        self.assertIn('policy drop', client.guard(data))
        self.assertIn('nd-neighbor-solicit', client.guard(data))
        self.assertNotIn(PRIVATE, (client.RUNTIME / 'state').read_text())
        self.assertTrue(self.table)
        self.assertFalse(self.rules or self.link)
        self.session(data)
        self.assertEqual(self.events[-1], {'error': 'stale'})
        self.session({'cleanup': True})
        self.assertFalse(self.table)
        self.assertFalse((client.RUNTIME / 'state').exists())

    def test_partial_dns_failure_reverts_all_state(self):
        self.fail_at = ('resolvectl', 'domain', client.IFACE, '~.')
        self.session(PROFILE.config)
        self.assertEqual(self.events, [{'error': 'dns'}, 'stopped'])
        self.assertFalse(self.rules or self.link or self.table)

    def test_reject_invalid_requests_and_existing_vpn_before_changes(self):
        for bad in (dict(extra='command'), dict(port=True), dict(kill=1), dict(v6='fe80::1'),
                    dict(public='bad'), dict(endpoint='192.0.2.1;false'), dict(dns=HOST)):
            self.session(dict(PROFILE.config, **bad))
            self.assertEqual(self.events[-1], {'error': 'request'})
        self.assertFalse(self.commands)
        self.link = True
        self.session(PROFILE.config)
        self.assertEqual(self.events[-1], {'error': 'conflict'})
        self.assertTrue(self.link)
        self.assertFalse(self.table)

    def test_conflicting_local_subnet_refused(self):
        self.routes = [dict(dst=SETUP.subnet, dev='uplink', prefsrc='10.78.0.47', scope='link')]
        self.session(PROFILE.config)
        self.assertEqual(self.events[0], {'error': 'conflict'})

    def test_link_create_collision_preserves_other_clients_interface(self):
        # Another process claims the name after inspection but before creation.
        def collision(*args, **kwargs):
            if args[:3] == ('ip', 'link', 'add'):
                self.link = True
                raise RuntimeError('already exists')
            return self.execute(*args, **kwargs)
        with mock.patch.object(client, 'run', side_effect=collision):
            self.session(PROFILE.config)
        self.assertEqual(self.events[0], {'error': 'interface'})
        self.assertTrue(self.link, 'Cleanup removed a WireGuard link it failed to create')
        self.assertFalse(self.table)

    def test_table_create_collision_preserves_other_clients_guard(self):
        def collision(*args, **kwargs):
            if args == ('nft', '-f', '-'):
                self.table = True
                self.nft_rules = 'table inet cc_wg_guard { chain unrelated { } }'
            return self.execute(*args, **kwargs)
        with mock.patch.object(client, 'run', side_effect=collision):
            self.session(PROFILE.config)
        self.assertEqual(self.events[0], {'error': 'firewall'})
        self.assertTrue(self.table)
        self.assertIn('unrelated', self.nft_rules)
        self.assertFalse(self.link)

    def test_stale_journal_does_not_authorize_removing_replaced_link_or_table(self):
        with mock.patch.object(client, 'cleanup', return_value=False):
            self.session(PROFILE.config)
        self.assertEqual(self.events, ['ready', 'cleanup-error'])
        journal = json.loads((client.RUNTIME / 'state').read_text())
        self.assertEqual(journal['ifindex'], self.ifindex)
        self.assertIn('chain ' + journal['chain'] + ' {', self.nft_rules)
        self.ifindex += 1
        self.nft_rules = 'table inet cc_wg_guard { chain replacement { } }'
        self.commands.clear()
        self.session({'cleanup': True})
        self.assertTrue(self.link and self.table)
        self.assertFalse(self.rules)
        self.assertNotIn(('resolvectl', 'revert', client.IFACE), self.commands)
        self.assertNotIn(('ip', 'link', 'del', 'dev', client.IFACE), self.commands)
        self.assertNotIn(('nft', 'delete', 'table', 'inet', client.TABLE), self.commands)

    def test_timeout_after_kernel_applies_changes_does_not_leave_partial_state(self):
        for command in (('nft', '-f'), ('ip', 'link', 'add'), ('ip', '-4', 'rule', 'add')):
            with self.subTest(command=command):
                def timeout(*args, **kwargs):
                    result = self.execute(*args, **kwargs)
                    if args[:len(command)] == command:
                        raise subprocess.TimeoutExpired(args, 6)
                    return result
                with mock.patch.object(client, 'run', side_effect=timeout):
                    self.session(PROFILE.config)
                self.assertFalse(self.table or self.link or self.rules)
                self.assertFalse((client.RUNTIME / 'state').exists())

    def test_stop_does_not_delete_unowned_similarly_named_firewall_table(self):
        def tables(*args, **kwargs):
            if args == ('nft', 'list', 'tables'):
                return 'table inet ' + client.TABLE + '_unrelated'
            return self.execute(*args, **kwargs)
        with mock.patch.object(client, 'run', side_effect=tables):
            client.cleanup(dict(owned=['guard']))
        self.assertFalse(any(c[:2] == ('nft', 'delete') for c in self.commands))


@unittest.skipUnless(sys.platform == 'linux', 'Ubuntu server script')
class ServerTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        patch = stack.enter_context
        self.directory = Path(patch(tempfile.TemporaryDirectory()))
        root = self.directory / 'owned'
        patch(mock.patch.multiple(server, ROOT=root, STATE=root/'server.json', SECRET=root/'private',
                                  PROGRAM=root/'service.py', PENDING=root/'pending.json',
                                  UNIT=self.directory/'test.service'))
        self.commands = []
        self.plan = PLAN.copy()
        self.fail_at = None
        self.check = patch(mock.patch.object(server, 'check_running'))
        self.inspect = patch(mock.patch.object(server, 'inspect', return_value=self.plan))
        patch(mock.patch.object(server, 'run', side_effect=self.execute))
        patch(mock.patch.object(server, 'forwarding', return_value=self.directory/'forwarding'))
        self.request = dict(token='a'*32, peer=wg.public_key(PRIVATE), port=SETUP.port, subnet=SETUP.subnet,
                            review=server.fingerprint(self.plan))

    def execute(self, *args, **kwargs):
        self.commands.append(args)
        if args[:len(self.fail_at or ())] == self.fail_at:
            raise server.Refusal('fixture')
        if args == ('wg', 'genkey'):
            return PRIVATE
        if args == ('wg', 'pubkey'):
            return PUBLIC
        if args == ('ip', '-j', '-d', 'link', 'show'):
            return json.dumps([{'ifname': server.IFACE, 'ifindex': 24,
                                'linkinfo': {'info_kind': 'wireguard'}}])
        if args == ('wg', 'show', server.IFACE, 'public-key'):
            return PUBLIC
        return ''

    def apply(self):
        return server.apply(self.request, '# inert fixture')

    def test_snapshot_change_refuses_without_modifications(self):
        self.plan['device'] = 'new'
        with self.assertRaisesRegex(server.Refusal, 'changed'):
            self.apply()
        self.assertFalse(self.commands)
        self.assertFalse(server.ROOT.exists())

    def test_failed_program_write_removes_reserved_directory(self):
        with mock.patch.object(server, 'atomic', side_effect=OSError('fixture')):
            with self.assertRaises(OSError):
                self.apply()
        self.assertFalse(server.ROOT.exists(), 'Later preflight refuses a leftover directory')

    def test_failed_pending_write_removes_partial_install(self):
        with mock.patch.object(server, 'write_json', side_effect=OSError('fixture')):
            with self.assertRaises(OSError):
                self.apply()
        self.assertFalse(server.ROOT.exists(), 'Later preflight refuses a leftover service script')

    def test_rollback_timer_package_key_and_service_failures(self):
        for stage in [('systemd-run',), ('apt-get',), ('wg', 'genkey'), ('wg', 'pubkey'),
                      ('systemctl', 'enable'), ('nft', 'list', 'table')]:
            with self.subTest(stage=stage):
                self.fail_at = stage
                with self.assertRaises(server.Refusal):
                    self.apply()
                self.assertFalse(server.ROOT.exists())
                self.assertFalse(server.UNIT.exists())

    def test_independent_timer_and_idempotent_rollback(self):
        self.assertEqual(self.apply()['public'], PUBLIC)
        timer = next(i for i,c in enumerate(self.commands) if c[0] == 'systemd-run')
        install = next(i for i,c in enumerate(self.commands) if c[0] == 'apt-get')
        self.assertLess(timer, install)
        self.assertIn('rollback', self.commands[timer])
        self.assertNotIn(PRIVATE, str(self.commands))
        self.assertEqual(server.SECRET.stat().st_mode & 0o077, 0)
        self.assertEqual(server.rollback('b'*32), {'rolled_back': False})
        self.assertTrue(server.ROOT.exists())
        self.assertEqual(server.rollback(self.request['token']), {'rolled_back': True})
        self.assertFalse(server.ROOT.exists())
        before = self.commands.copy()
        self.assertEqual(server.rollback(self.request['token']), {'rolled_back': False})
        self.assertEqual(self.commands, before)

    def test_collision_during_publication_preserves_other_service(self):
        def collision(source, target):
            target.write_text('foreign')
            raise FileExistsError
        with mock.patch.object(server.os, 'link', side_effect=collision):
            with self.assertRaises(FileExistsError):
                self.apply()
        self.assertEqual(server.UNIT.read_text(), 'foreign')
        self.assertFalse(server.ROOT.exists())
        self.assertFalse(any(c[0] == 'systemctl' for c in self.commands))

    def test_commit_requires_matching_token_and_cancels_rollback(self):
        self.apply()
        with self.assertRaises(server.Refusal):
            server.locked_action({'action': 'commit', 'token': 'b'*32}, '')
        self.assertTrue(server.PENDING.exists())
        result = server.locked_action({'action': 'commit', 'token': self.request['token']}, '')
        self.assertTrue(result['committed'])
        self.assertFalse(server.PENDING.exists())
        self.assertIn(('systemctl', 'stop', server.timer_name(self.request['token']) + '.timer'), self.commands)
        self.assertFalse(server.rollback(self.request['token'])['rolled_back'])
        self.assertTrue(server.SECRET.exists())

    def test_enrollment_rollback_preserves_other_peers(self):
        server.ROOT.mkdir()
        other_key = wg.public_key(base64.b64encode(b'z'*32).decode())
        before = {'public': PUBLIC, 'peers': {other_key: '10.78.0.3'}}
        server.write_json(server.STATE, before)
        server.write_json(server.ROOT/'runtime.json', {'ifindex': 24, 'configured': True})
        self.plan.update(action='enroll', public=PUBLIC, missing=[])
        self.request['review'] = server.fingerprint(self.plan)
        self.apply()
        self.assertEqual(len(json.loads(server.STATE.read_text())['peers']), 2)
        server.rollback(self.request['token'])
        self.assertEqual(json.loads(server.STATE.read_text()), before)
        self.assertFalse(any(c[0] in ('apt-get', 'nft') for c in self.commands))
        self.assertIn(('wg', 'set', server.IFACE, 'peer', self.request['peer'], 'remove'), self.commands)

    def test_firewall_scoped_and_no_policy_replacement(self):
        rules = server.firewall(dict(device='uplink', subnet=SETUP.subnet, forward='0'))
        self.assertIn('iifname "ccsrv0" oifname "uplink" ip saddr ' + SETUP.subnet + ' masquerade', rules)
        self.assertIn('ct state established,related', rules)
        self.assertNotIn('flush', rules)
        self.assertNotIn('hook input', rules)
        with mock.patch.object(server, 'run', return_value='active'):
            with self.assertRaisesRegex(server.Refusal, 'firewall'):
                server.check_firewall(False)


@unittest.skipUnless(sys.platform == 'linux', 'Ubuntu server script')
class PreflightTest(unittest.TestCase):
    """Mirror every server path under one private temporary directory."""
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        patch = stack.enter_context
        directory = Path(patch(tempfile.TemporaryDirectory()))
        def fixture_path(name):
            path = Path(name)
            if directory in path.parents:
                return path
            return directory / str(path).lstrip('/')
        root = fixture_path('/etc/company-connect-wg')
        patch(mock.patch.multiple(server, ROOT=root, STATE=root/'server.json', SECRET=root/'private',
                                  PROGRAM=root/'service.py', PENDING=root/'pending.json',
                                  UNIT=directory/'test.service', Path=fixture_path))
        self.release = fixture_path('/etc/os-release')
        self.release.parent.mkdir()
        self.release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.module = fixture_path('/sys/module/wireguard')
        self.module.mkdir(parents=True)
        fixture_path('/run/systemd/system').mkdir(parents=True)
        self.forward = server.forwarding('eth0')
        self.forward.parent.mkdir(parents=True)
        self.forward.write_text('0')
        self.responses = {
            'ip -4 -j route show default': '[{"dev":"eth0"}]',
            'ip -j -d link show': '[{"ifname":"eth0"}]',
            'ip -4 -j route show table all': '[{"dst":"192.0.2.0/24","dev":"eth0"}]',
            'nft list tables': '',
            'ss -Huan sport = :51820': '',
        }
        patch(mock.patch.object(server, 'run', side_effect=self.command))

    def command(self, *args, **kwargs):
        if args[0] == 'dpkg-query':
            return 'install ok installed'
        if args[0] == 'systemctl' and args[1] in ('show', 'is-active', 'is-enabled'):
            return ''
        if args[0] == 'modinfo':
            return ''
        return self.responses[' '.join(args)]

    def inspect(self):
        return server.inspect(SETUP.port, SETUP.subnet, PUBLIC)

    def test_inspection_read_only_and_repeatable(self):
        first = self.inspect()
        self.assertEqual(first['action'], 'install')
        self.assertFalse(first['missing'])
        self.assertEqual(first, self.inspect())
        self.assertFalse(server.ROOT.exists())
        self.assertFalse(server.UNIT.exists())
        self.assertEqual(self.forward.read_text(), '0')

    def test_firewall_route_interface_and_udp_conflict(self):
        for command, result, code in [
            ('nft list tables', 'table inet external', 'firewall'),
            ('ip -4 -j route show table all', '[{"dst":"10.78.0.0/16","dev":"eth0"}]', 'conflict'),
            ('ip -j -d link show', '[{"ifname":"ccsrv0"}]', 'conflict'),
            ('ss -Huan sport = :51820', 'UNCONN', 'conflict'),
            ('ip -4 -j route show default', '[]', 'network'),
        ]:
            with self.subTest(command=command), mock.patch.dict(self.responses, {command: result}):
                with self.assertRaisesRegex(server.Refusal, code):
                    self.inspect()
                self.assertFalse(server.ROOT.exists())

    def test_kernel_and_os_refusals(self):
        self.module.rmdir()
        with self.assertRaisesRegex(server.Refusal, 'kernel'):
            self.inspect()
        self.release.write_text('ID=unsupported\n')
        with self.assertRaisesRegex(server.Refusal, 'unsupported'):
            self.inspect()
        self.assertFalse(server.ROOT.exists())


@unittest.skipUnless(sys.platform == 'linux', 'Ubuntu server service')
class ServiceStartTest(unittest.TestCase):
    """Model a command that updates the kernel but loses its acknowledgment."""
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        patch = stack.enter_context
        directory = Path(patch(tempfile.TemporaryDirectory()))
        patch(mock.patch.multiple(server, ROOT=directory, STATE=directory/'server.json',
                                  SECRET=directory/'private', PENDING=directory/'pending.json'))
        patch(mock.patch.object(server, 'check_firewall'))
        patch(mock.patch.object(server, 'forwarding', side_effect=lambda name: directory/name))
        patch(mock.patch.object(server.subprocess, 'run', side_effect=self.execute))
        self.uplink = directory / 'uplink'
        self.uplink.write_text('0')
        self.uplink_index = 2
        self.commands = []
        self.peers = {}
        self.link = False
        self.index = 17
        self.public = ''
        self.rules = ''
        self.timeout = None
        self.state = dict(device='uplink', subnet=SETUP.subnet, port=SETUP.port, forward='0',
                          public=wg.public_key(PRIVATE), peers={PUBLIC: '10.78.0.2'})
        server.write_json(server.STATE, self.state)
        server.atomic(server.SECRET, PRIVATE)

    def execute(self, args, **kwargs):
        self.commands.append(args)
        result = ''
        if args[:3] == ('ip', 'link', 'add'):
            self.link = True
            if 'index' in args:
                self.index = int(args[args.index('index')+1])
        if args[0] == 'ip' and '-j' in args and 'link' in args:
            devices = [{'ifname': 'uplink', 'ifindex': self.uplink_index}]
            if self.link:
                devices.append({'ifname': server.IFACE, 'ifindex': self.index,
                                'linkinfo': {'info_kind': 'wireguard'}})
            result = json.dumps(devices)
        if args[:3] in (('ip', 'link', 'delete'), ('ip', 'link', 'del')):
            self.link = False
        if args[:2] == ('wg', 'setconf'):
            self.public = self.state['public']
            self.peers = self.state['peers'].copy()
        if args == ('wg', 'show', server.IFACE, 'allowed-ips'):
            result = '\n'.join(f'{key}\t{address}/32' for key, address in self.peers.items())
        if args[:4] == ('wg', 'set', server.IFACE, 'peer') and args[-1] == 'remove':
            self.peers.pop(args[4], None)
        if args == ('wg', 'show', 'interfaces'):
            result = server.IFACE if self.link else ''
        if args == ('wg', 'show', server.IFACE, 'public-key'):
            result = self.public
        if args[:2] == ('nft', '-f'):
            self.rules = kwargs['input'].split('\n', 1)[1]
        if args == ('nft', 'list', 'tables') and self.rules:
            result = 'table ip ' + server.TABLE
        if args[:3] == ('nft', 'list', 'table'):
            result = self.rules
        if args[:2] == ('nft', 'delete'):
            self.rules = ''
        if self.timeout and args[:len(self.timeout)] == self.timeout:
            raise subprocess.TimeoutExpired(args, 12)
        return subprocess.CompletedProcess(args, 0, result, '')

    def test_start_stop_restores_forwarding_and_owned_resources(self):
        server.start()
        self.assertTrue(self.link and self.rules)
        self.assertEqual(self.uplink.read_text(), '1')
        server.stop()
        self.assertFalse(self.link or self.rules)
        self.assertEqual(self.uplink.read_text(), '0')

    def test_restarts_preserve_peers_keys_and_stable_firewall_state(self):
        server.start()
        original = self.rules
        self.state['rules'] = server.fingerprint(original.strip())
        server.write_json(server.STATE, self.state)
        server.stop()
        for _ in range(2):
            server.start()
            self.assertEqual(self.rules, original)
            self.assertEqual(self.public, self.state['public'])
            self.assertEqual(json.loads(server.STATE.read_text()), self.state)
            self.assertNotIn(PRIVATE, str(self.commands))
            server.stop()
            self.assertFalse(self.link or self.rules)
            self.assertEqual(self.uplink.read_text(), '0')
            self.assertFalse((server.ROOT/'runtime.json').exists())
        self.assertFalse(any(c[:2] == ('wg', 'genkey') for c in self.commands))

    def test_stop_preserves_replaced_link_and_table(self):
        server.start()
        self.index += 1
        self.rules = 'table ip cc_server { chain replacement { } }'
        server.stop()
        self.assertTrue(self.link)
        self.assertIn('replacement', self.rules)
        self.assertEqual(self.uplink.read_text(), '0')

    def test_stop_preserves_replaced_uplink(self):
        server.start()
        self.uplink_index += 1
        server.stop()
        self.assertEqual(self.uplink.read_text(), '1')
        self.assertFalse(self.link or self.rules)

    def test_enrollment_rollback_never_mutates_replacement_interface(self):
        server.start()
        token = 'b'*32
        client_key = wg.public_key(base64.b64encode(b'z'*32).decode())
        server.write_json(server.PENDING, dict(token=token, peer=client_key, before=self.state))
        server.write_json(server.STATE, dict(self.state, peers={**self.state['peers'], client_key: '10.78.0.3'}))
        self.index += 1
        self.public = PUBLIC
        self.commands.clear()
        try:
            server.rollback(token)
        except server.Refusal:
            pass  # Refusing ambiguous rollback with the backup intact is safe.
        self.assertFalse(any(c[:3] == ('wg', 'set', server.IFACE) for c in self.commands))
        self.assertTrue(server.PENDING.exists() or json.loads(server.STATE.read_text()) == self.state)

    def pending_enrollment(self, enrolling=True, persisted=True):
        server.start()
        token = 'c'*32
        peer = wg.public_key(base64.b64encode(b'z'*32).decode())
        self.peers[peer] = '10.78.0.3'
        server.write_json(server.PENDING, dict(token=token, peer=peer, client=self.peers[peer],
                                               before=self.state, enrolling=enrolling))
        if persisted:
            server.write_json(server.STATE, dict(self.state, peers=self.peers))
        self.commands.clear()
        return token, peer

    def assert_drift_preserves_backup(self, token):
        live = self.peers.copy()
        backup = server.PENDING.read_bytes()
        disk = server.STATE.read_bytes()
        with self.assertRaisesRegex(server.Refusal, 'drift'):
            server.rollback(token)
        self.assertFalse(any(c[:3] == ('wg', 'set', server.IFACE) for c in self.commands))
        self.assertEqual(self.peers, live)
        self.assertEqual(server.STATE.read_bytes(), disk)
        self.assertEqual(server.PENDING.read_bytes(), backup)

    def test_enrollment_rollback_refuses_changed_index(self):
        token, _ = self.pending_enrollment()
        self.index += 1
        self.assert_drift_preserves_backup(token)

    def test_enrollment_rollback_refuses_changed_key(self):
        token, _ = self.pending_enrollment()
        self.public = PUBLIC
        self.assert_drift_preserves_backup(token)

    def test_enrollment_rollback_refuses_reassigned_peer(self):
        token, peer = self.pending_enrollment()
        self.peers[peer] = '10.78.0.4'
        self.assert_drift_preserves_backup(token)

    def test_enrollment_rollback_refuses_modified_server_snapshot(self):
        token, _ = self.pending_enrollment()
        server.write_json(server.STATE, dict(self.state, peers=self.peers, port=SETUP.port+1))
        self.assert_drift_preserves_backup(token)

    def test_enrollment_interrupted_before_state_write_restores_prior_peers(self):
        token, peer = self.pending_enrollment(persisted=False)
        self.assertIn(peer, self.peers)
        self.assertTrue(server.rollback(token)['rolled_back'])
        self.assertEqual(self.peers, self.state['peers'])
        self.assertEqual(json.loads(server.STATE.read_text()), self.state)
        self.assertFalse(server.PENDING.exists())
        self.assertFalse(server.rollback(token)['rolled_back'])

    def test_interrupted_rollback_resumes_after_peer_removal(self):
        token, peer = self.pending_enrollment()
        self.peers.pop(peer)
        self.assertTrue(server.rollback(token)['rolled_back'])
        self.assertEqual(self.peers, self.state['peers'])
        self.assertEqual(json.loads(server.STATE.read_text()), self.state)
        self.assertFalse(server.PENDING.exists())

    def test_pre_mutation_failure_keeps_independently_added_peer(self):
        token, peer = self.pending_enrollment(enrolling=False, persisted=False)
        self.assertTrue(server.rollback(token)['rolled_back'])
        self.assertIn(peer, self.peers)
        self.assertFalse(any(c[:3] == ('wg', 'set', server.IFACE) for c in self.commands))
        self.assertFalse(server.PENDING.exists())

    def test_timeout_after_link_creation_does_not_strand_interface(self):
        self.timeout = ('ip', 'link', 'add')
        with self.assertRaises(server.Refusal):
            server.start()
        self.assertFalse(self.link)

    def test_timeout_after_firewall_creation_does_not_strand_rules(self):
        self.timeout = ('nft', '-f')
        with self.assertRaises(server.Refusal):
            server.start()
        self.assertFalse(self.link or self.rules)
        self.assertEqual(self.uplink.read_text(), '0')
