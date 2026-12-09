"""Disposable SSH chain for the Android emulator. Contains no real credentials."""
import asyncio,asyncssh,json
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
    def validate_password(self,user,password):return user==f'user{self.index}' and password==f'fixture-password-{self.index}'
    async def connection_requested(self,host,port,*a):
        hits.append([self.index,host,port]);Path('/tmp/android-vpn-forwards.json').write_text(json.dumps(hits))
        if self.index<3 and host=='127.0.0.1' and port==[27602,27604,27605][self.index]:return True
        if self.index==3 and host in ('192.0.2.123','fixture.company.test') and port==27603:
            return await self.conn.forward_connection('127.0.0.1',27603)
        return False
    def session_requested(self):return False
async def main():
    http=ThreadingHTTPServer(('127.0.0.1',27603),HTTP);threading.Thread(target=http.serve_forever,daemon=True).start()
    for i,port in enumerate([27601,27602,27604,27605]):
        # Explicit ports keep the HTTP endpoint separate from SSH.
        await asyncssh.create_server(lambda i=i:SSH(i),'0.0.0.0',port,server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],kbdint_auth=False)
    await asyncio.Event().wait()
if __name__=='__main__':asyncio.run(main())
