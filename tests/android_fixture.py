"""Disposable SSH chain for the Android emulator. Contains no real credentials."""
import asyncio,asyncssh,json,shlex,sys
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import threading
hits=[]
class HTTP(BaseHTTPRequestHandler):
    def do_GET(self):
        body=b'ANDROID_VPN_OK';self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*a):pass
class SSH(asyncssh.SSHServer):
    def __init__(self,index):self.index=index;self.conn=None
    def connection_made(self,conn):self.conn=conn
    def begin_auth(self,user):return True
    def password_auth_supported(self):return True
    def validate_password(self,user,password):
        if user=='fixture-disconnect':
            self.conn.disconnect(asyncssh.DISC_PROTOCOL_ERROR,'Too many authentication failures')
            return False
        return user==f'user{self.index}' and password==f'fixture-password-{self.index}'
    def connection_requested(self,host,port,*a):
        hits.append([self.index,host,port]);Path('/tmp/android-vpn-forwards.json').write_text(json.dumps(hits))
        if self.index<3 and host=='127.0.0.1' and port==[27602,27604,27605][self.index]:return True
        if self.index==3 and host in ('192.0.2.123','fixture.company.test') and port==27603:
            return self.conn.forward_connection('127.0.0.1',27603)
        return False
    def session_requested(self):return False
class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport): self.transport = transport
    def datagram_received(self, data, addr):
        if data == b"device-probe":
            self.transport.sendto(b"ANDROID_UDP_OK", addr)


async def relay_process(process):
    # Only run the checked-in test target. Never execute a client-provided command.
    path = Path(__file__).resolve().parents[1] / "android/app/src/main/assets/udp_relay.py"
    command = "python3 -I -B -u -c " + shlex.quote(path.read_text(encoding="utf8"))
    if process.command != command:
        process.exit(1)
        return
    fixture = Path(__file__).with_name("relay_fixture.py")
    child = await asyncio.create_subprocess_exec(sys.executable, "-I", "-B", "-u", str(fixture),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    async def copy(reader, writer):
        while data := await reader.read(32768):
            writer.write(data)
            await writer.drain()
    tasks = [asyncio.create_task(copy(process.stdin, child.stdin)),
             asyncio.create_task(copy(child.stdout, process.stdout))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        child.stdin.close()
        if child.returncode is None:
            child.kill()
        await child.wait()
        process.exit(0)


async def main(host="127.0.0.1"):
    await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=("192.0.2.123",27606))
    http=ThreadingHTTPServer(('127.0.0.1',27603),HTTP);threading.Thread(target=http.serve_forever,daemon=True).start()
    for i,port in enumerate([27601,27602,27604,27605]):
        # Explicit ports keep the HTTP endpoint separate from SSH.
        await asyncssh.create_server(lambda i=i:SSH(i),host,port,server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],kbdint_auth=False,encoding=None,process_factory=relay_process if i==3 else None)
    await asyncio.Event().wait()
if __name__=='__main__':asyncio.run(main())
