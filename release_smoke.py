"""Offline bundle check: no real settings, credentials or company connections."""
import importlib
import json
from pathlib import Path
import sys
from unittest import mock


def run(application, window_class, style):
    from core import ProfileCatalog, Settings
    from version import VERSION
    import asyncssh
    import keyring
    from native_transport import NativeTunnelController
    module = sys.modules[window_class.__module__]
    class EmptyVault:
        def load(self, settings): return {}
    def immediate(self, function, success, failure=None): success(function())
    with mock.patch.object(module, 'load_settings', return_value=Settings()), \
         mock.patch.object(module, 'SecretVault', EmptyVault), \
         mock.patch.object(window_class, 'run_job', immediate):
        window = window_class(catalog=ProfileCatalog())
        window.show()
        application.processEvents()
        assert len(window.server_cards) == 1
        assert not window.server_cards[0].host.text()
        assert not window.server_cards[0].user.text()
        assert not window.keycloak.text()
        assert window.toggle.isEnabled()
        window.close()
    from vpn_helper import ENGINE
    from vpn_bridge import relay_command
    if getattr(sys, "frozen", False):
        assert ENGINE.is_file() and "CCUDP1" in relay_command()
        if sys.platform == "win32":
            assert all((ENGINE.parent / item).is_file() for item in ("cc-filter.dll","wintun.dll"))
    transport_check()
    result = {'status': 'ok', 'platform': sys.platform, 'version': VERSION,
              'transport': 'asyncssh', 'blank_defaults': True, 'bundled_two_hop_http': True}
    if '--smoke-report' in sys.argv:
        path = Path(sys.argv[sys.argv.index('--smoke-report') + 1])
        path.write_text(json.dumps(result, indent=2))
    if sys.stdout: print(json.dumps(result))
    return 0


def transport_check():
    """Exercise the frozen backend against disposable loopback SSH servers."""
    import asyncio, dataclasses, tempfile, socket
    import asyncssh
    from core import Settings, Endpoint, socks_connect
    from native_transport import NativeTunnelController
    async def check():
        servers=[];task=None;controller=None
        async def http(reader,writer):
            await reader.readuntil(b'\r\n\r\n')
            writer.write(b'HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\nBUNDLE_OK');await writer.drain();writer.close()
        class Server(asyncssh.SSHServer):
            def begin_auth(self,user):return True
            def password_auth_supported(self):return True
            def validate_password(self,user,password):return user=='bundle-fixture' and password=='disposable-fixture-only'
            def connection_requested(self,host,port,*args):return host=='127.0.0.1' and port in allowed
            def session_requested(self):return False
        http_server=await asyncio.start_server(http,'127.0.0.1',0)
        http_port=http_server.sockets[0].getsockname()[1];allowed={http_port}
        with tempfile.TemporaryDirectory() as temporary:
            try:
                for i in range(2):
                    server=await asyncssh.create_server(Server,'127.0.0.1',0,server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],kbdint_auth=False)
                    servers.append(server);allowed.add(server.get_port())
                with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
                endpoints=tuple(Endpoint('127.0.0.1',s.get_port(),'bundle-fixture') for s in servers)
                settings=Settings(servers=endpoints,socks_port=port,device_vpn=False);ready=asyncio.Event()
                controller=NativeTunnelController(settings,{s.credential_key():'disposable-fixture-only' for s in endpoints},lambda state,*a:ready.set() if state=='connected' else None,lambda *a:None,data_dir=temporary)
                controller.data_dir.mkdir(exist_ok=True)
                task=asyncio.create_task(controller.session());wait=asyncio.create_task(ready.wait())
                done,_=await asyncio.wait((task,wait),timeout=30,return_when=asyncio.FIRST_COMPLETED)
                if task in done:await task
                assert ready.is_set(),'Bundled SSH route timed out'
                wait.cancel();await asyncio.gather(wait,return_exceptions=True)
                def request():
                    with socks_connect(port,'127.0.0.1',http_port) as sock:
                        sock.sendall(b'GET / HTTP/1.0\r\nHost: fixture\r\n\r\n');result=b''
                        while part:=sock.recv(4096):result+=part
                        assert b'BUNDLE_OK' in result
                await asyncio.to_thread(request)
            finally:
                if task:task.cancel();await asyncio.gather(task,return_exceptions=True)
                if controller:await controller.close_route()
                for server in servers:server.close();await server.wait_closed()
                http_server.close();await http_server.wait_closed()
    asyncio.run(check())
