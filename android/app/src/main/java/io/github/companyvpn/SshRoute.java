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
    private volatile DatagramRelay udp;
    public synchronized SocksServer socks() { return socks; }
    public void connect(Profile profile,VpnService vpn,Network network,ConnectionAttempt attempt,Consumer<String> status) throws Exception {
        Security.removeProvider("BC");Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        JSch jsch=new JSch();File known=new File(vpn.getNoBackupFilesDir(),"known_hosts");
        if(!known.exists())known.createNewFile();jsch.setKnownHosts(known.getAbsolutePath());
        HostKeyRepository repository=jsch.getHostKeyRepository();
        jsch.setHostKeyRepository(new TofuHostKeys(repository));
        WifiRelay relay=profile.relay();
        Session previous=null;
        for(int i=0;i<profile.servers.size();i++) {
            if(closed)throw new IOException("Connection cancelled.");
            Profile.Server endpoint=profile.servers.get(i);
            status.accept(attempt.connecting(i+1,profile.servers.size(),endpoint.port));
            String host=endpoint.host;int port=endpoint.port;
            if(previous!=null) { port=previous.setPortForwardingL("127.0.0.1",0,endpoint.host,endpoint.port);host="127.0.0.1"; }
            final boolean first=previous==null;
            Session session=jsch.getSession(endpoint.user,host,port);sessions.add(session);
            session.setHostKeyAlias(endpoint.alias());
            if(first&&relay!=null) {
                session.setConfig("server_host_key",relay.algorithms);
                session.setHostKeyRepository(new TofuHostKeys(repository,relay));
            }
            // Let the UDP channel absorb bursts without stalling the SSH reader for TCP.
            session.setConfig("max_input_buffer_size","1048576");
            SshAuthentication.configure(session,endpoint.password);
            session.setConfig("StrictHostKeyChecking","yes");
            session.setServerAliveInterval(15000);session.setServerAliveCountMax(3);
            session.setSocketFactory(new SocketFactory() {
                public Socket createSocket(String h,int p) throws IOException {
                    // On cellular, dial the server directly but keep the paired key check above.
                    String target=first&&attempt.relay?relay.address:h;
                    int targetPort=first&&attempt.relay?relay.port:p;
                    InetAddress[] addresses=first?network.getAllByName(target):InetAddress.getAllByName(target);
                    return EndpointDialer.connect(addresses,(address,timeout)->{
                        if(closed)throw new IOException("Connection cancelled.");
                        Socket socket=first?network.getSocketFactory().createSocket():new Socket();
                        sockets.add(socket);
                        try {
                            if(closed)throw new IOException("Connection cancelled.");
                            socket.setTcpNoDelay(true);
                            if(!vpn.protect(socket))throw new IOException("Cannot protect SSH socket from VPN routing.");
                            socket.connect(new InetSocketAddress(address,targetPort),timeout);
                            return socket;
                        }catch(IOException|RuntimeException e){sockets.remove(socket);socket.close();throw e;}
                    });
                }
                public InputStream getInputStream(Socket s)throws IOException{return s.getInputStream();}
                public OutputStream getOutputStream(Socket s)throws IOException{return s.getOutputStream();}
            });
            session.connect(20000);if(closed){session.disconnect();throw new IOException("Connection cancelled.");}previous=session;
        }
        if(closed)throw new IOException("Connection cancelled.");
        if(profile.relayUdp) {
            status.accept("Checking session UDP support…");
            try(InputStream asset=vpn.getAssets().open("udp_relay.py")) {
                udp=new DatagramRelay(previous,DatagramRelay.command(asset));
            } catch(IOException | JSchException unavailable) {
                status.accept("UDP unavailable · continuing with TCP and DNS");
            }
        }
        synchronized(this) {
            if(closed){if(udp!=null)udp.close();throw new IOException("Connection cancelled.");}
            socks=new SocksServer(previous,udp);socks.start();
        }
    }
    public boolean udpActive(){return udp!=null&&udp.healthy();}
    public boolean healthy(){return (udp==null||udp.healthy())&&!closed&&!sessions.isEmpty()&&sessions.stream().allMatch(Session::isConnected);}
    boolean interrupted(){return closed;}
    void interruptTransport() {
        closed=true;
        // Closing sockets also wakes a pending TCP connect or SSH read on a lost network.
        for(Socket s:sockets)try{s.close();}catch(IOException ignored){}
    }
    public void close() {
        interruptTransport();
        if(udp!=null)udp.close();
        synchronized(this){if(socks!=null){socks.close();socks=null;}}
        sockets.clear();
        List<Session> copy=new ArrayList<>(sessions);Collections.reverse(copy);for(Session s:copy)s.disconnect();sessions.clear();
    }
}
