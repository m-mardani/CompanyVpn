package io.github.companyvpn;

import android.net.Network;
import android.net.VpnService;
import com.jcraft.jsch.*;
import java.net.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.security.Security;
import java.util.function.Consumer;

/** All SSH clients and credentials stay on this device. No remote shell is opened. */
public final class SshRoute implements AutoCloseable {
    private final List<Session> sessions=new CopyOnWriteArrayList<>();
    private final Set<Socket> sockets=java.util.concurrent.ConcurrentHashMap.newKeySet();
    private volatile boolean closed=false;
    private SocksServer socks;
    public synchronized SocksServer socks() { return socks; }
    public void connect(Profile profile,VpnService vpn,Network network,Consumer<String> status) throws Exception {
        Security.removeProvider("BC");Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        JSch jsch=new JSch();File known=new File(vpn.getNoBackupFilesDir(),"known_hosts");
        if(!known.exists())known.createNewFile();jsch.setKnownHosts(known.getAbsolutePath());
        HostKeyRepository repository=jsch.getHostKeyRepository();
        jsch.setHostKeyRepository(new HostKeyRepository() {
            public synchronized int check(String host,byte[] key) {
                int result=repository.check(host,key);
                if(result==NOT_INCLUDED)try {repository.add(new HostKey(host,key),null);return OK;}catch(JSchException e){return CHANGED;}
                return result;
            }
            public void add(HostKey k,UserInfo u){repository.add(k,u);}
            public void remove(String h,String t){repository.remove(h,t);}
            public void remove(String h,String t,byte[] k){repository.remove(h,t,k);}
            public String getKnownHostsRepositoryID(){return repository.getKnownHostsRepositoryID();}
            public HostKey[] getHostKey(){return repository.getHostKey();}
            public HostKey[] getHostKey(String h,String t){return repository.getHostKey(h,t);}
        });
        Session previous=null;
        for(int i=0;i<profile.servers.size();i++) {
            if(closed)throw new IOException("Connection cancelled.");
            Profile.Server endpoint=profile.servers.get(i);status.accept("Connecting to server "+(i+1)+" of "+profile.servers.size()+"…");
            String host=endpoint.host;int port=endpoint.port;
            if(previous!=null) { port=previous.setPortForwardingL("127.0.0.1",0,endpoint.host,endpoint.port);host="127.0.0.1"; }
            final boolean first=previous==null;
            Session session=jsch.getSession(endpoint.user,host,port);sessions.add(session);
            session.setHostKeyAlias(endpoint.alias());session.setPassword(endpoint.password);
            session.setUserInfo(new PasswordPrompt(endpoint.password));
            session.setConfig("StrictHostKeyChecking","yes");
            session.setConfig("PreferredAuthentications","password,keyboard-interactive");
            session.setServerAliveInterval(15000);session.setServerAliveCountMax(3);
            session.setSocketFactory(new SocketFactory() {
                public Socket createSocket(String h,int p) throws IOException {
                    Socket socket=first&&network!=null?network.getSocketFactory().createSocket():new Socket();
                    sockets.add(socket);
                    try {
                        if(closed)throw new IOException("Connection cancelled.");
                        // Allocate the descriptor without binding an IPv6 wildcard address. Mark protection
                        // after the underlying Network binding, so its fwmark remains outside the VPN.
                        socket.setTcpNoDelay(true);
                        if(!vpn.protect(socket))throw new IOException("Cannot protect SSH socket from VPN routing.");
                        InetAddress address=first&&network!=null?network.getAllByName(h)[0]:InetAddress.getByName(h);
                        socket.connect(new InetSocketAddress(address,p),15000);socket.setTcpNoDelay(true);return socket;
                    }catch(IOException e){socket.close();sockets.remove(socket);throw e;}
                }
                public InputStream getInputStream(Socket s)throws IOException{return s.getInputStream();}
                public OutputStream getOutputStream(Socket s)throws IOException{return s.getOutputStream();}
            });
            session.connect(20000);if(closed){session.disconnect();throw new IOException("Connection cancelled.");}previous=session;
        }
        if(closed)throw new IOException("Connection cancelled.");
        synchronized(this) { socks=new SocksServer(previous);socks.start(); }
    }
    private static final class PasswordPrompt implements UserInfo, UIKeyboardInteractive {
        final String password;PasswordPrompt(String p){password=p;}
        public String getPassphrase(){return null;}public String getPassword(){return password;}
        public boolean promptPassword(String message){return true;}public boolean promptPassphrase(String message){return false;}
        public boolean promptYesNo(String message){return false;}public void showMessage(String message){}
        public String[] promptKeyboardInteractive(String destination,String name,String instruction,String[] prompts,boolean[] echo){
            String[] answers=new String[prompts.length];
            for(int i=0;i<prompts.length;i++) {
                if(echo[i]||!prompts[i].toLowerCase(java.util.Locale.ROOT).contains("password"))return null;
                answers[i]=password;
            }return answers;
        }
    }
    public boolean healthy(){return !closed&&!sessions.isEmpty()&&sessions.stream().allMatch(Session::isConnected);}
    public void close() {
        closed=true;
        synchronized(this){if(socks!=null){socks.close();socks=null;}}
        for(Socket s:sockets)try{s.close();}catch(IOException ignored){}sockets.clear();
        List<Session> copy=new ArrayList<>(sessions);Collections.reverse(copy);for(Session s:copy)s.disconnect();sessions.clear();
    }
}
