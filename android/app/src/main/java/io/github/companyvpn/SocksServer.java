package io.github.companyvpn;

import com.jcraft.jsch.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Authenticated loopback SOCKS5 CONNECT and HEV UDP-in-TCP bridge. */
public final class SocksServer implements AutoCloseable {
    private final Session session;
    private final DatagramRelay udp;
    private final String secret=UUID.randomUUID().toString();
    public String secret(){return secret;}
    private final ServerSocket listener;
    private final Set<Socket> clients=ConcurrentHashMap.newKeySet();
    private final Set<Channel> channels=ConcurrentHashMap.newKeySet();
    private final ExecutorService pool=new ThreadPoolExecutor(0,96,60,TimeUnit.SECONDS,new SynchronousQueue<>());
    private volatile boolean closed;
    public SocksServer(Session s,DatagramRelay relay)throws IOException {session=s;udp=relay;listener=new ServerSocket(0,128,InetAddress.getByName("127.0.0.1"));}
    public int port(){return listener.getLocalPort();}
    public void start(){pool.execute(()->{while(!closed)try {Socket c=listener.accept();clients.add(c);try{pool.execute(()->serve(c));}catch(RejectedExecutionException full){clients.remove(c);c.close();}}catch(IOException e){if(!closed)close();}});}
    private static void reply(OutputStream out,int code)throws IOException {out.write(new byte[]{5,(byte)code,0,1,0,0,0,0,0,0});out.flush();}
    public static String readAddress(DataInputStream in,int type)throws IOException {
        if(type==3){int n=in.readUnsignedByte();if(n==0)throw new IOException("Empty host");byte[] b=new byte[n];in.readFully(b);return new String(b,StandardCharsets.US_ASCII);}
        int n=type==1?4:type==4?16:0;if(n==0)throw new IOException("Unsupported address");byte[] b=new byte[n];in.readFully(b);return InetAddress.getByAddress(b).getHostAddress();
    }
    private void serve(Socket socket) {
        ChannelDirectTCPIP channel=null;boolean connected=false;
        try {
            socket.setSoTimeout(20000);socket.setTcpNoDelay(true);DataInputStream in=new DataInputStream(socket.getInputStream());OutputStream out=socket.getOutputStream();
            if(in.readUnsignedByte()!=5)return;int n=in.readUnsignedByte();boolean auth=false;
            for(int i=0;i<n;i++)if(in.readUnsignedByte()==2)auth=true;
            out.write(new byte[]{5,(byte)(auth?2:255)});out.flush();if(!auth||in.readUnsignedByte()!=1)return;
            byte[] user=new byte[in.readUnsignedByte()];in.readFully(user);
            byte[] token=new byte[in.readUnsignedByte()];in.readFully(token);
            if(!Arrays.equals(user,"vpn".getBytes(StandardCharsets.US_ASCII))||
               !java.security.MessageDigest.isEqual(token,secret.getBytes(StandardCharsets.US_ASCII)))return;
            out.write(new byte[]{1,0});out.flush();
            if(in.readUnsignedByte()!=5)return;int command=in.readUnsignedByte();in.readUnsignedByte();int type=in.readUnsignedByte();
            String host=readAddress(in,type);int port=in.readUnsignedShort();
            if(command==5&&udp!=null){
                reply(out,0);connected=true;socket.setSoTimeout(0);udp.associate(socket,in);return;
            }
            if(command!=1){reply(out,7);return;}
            String target=type==3&&udp!=null?udp.tcpTarget(host):host;
            GateOutput gate;
            while(true){
                channel=(ChannelDirectTCPIP)session.openChannel("direct-tcpip");channels.add(channel);channel.setHost(target);channel.setPort(port);
                channel.setOrgIPAddress("127.0.0.1");channel.setOrgPort(socket.getPort());
                // Delay early banners until after the SOCKS success reply.
                gate=new GateOutput(socket);channel.setOutputStream(gate,false);
                try {
                    channel.connect(target.equals(host)?15000:5000);
                    break;
                } catch(JSchException e) {
                    if(closed||target.equals(host))throw e;
                    // A hostname-only SSH forwarding rule may reject numeric destinations.
                    channels.remove(channel);channel.disconnect();target=host;
                }
            }
            reply(out,0);connected=true;gate.open();socket.setSoTimeout(0);
            OutputStream remote=channel.getOutputStream();byte[] buffer=new byte[32768];int length;
            while(!closed&&(length=in.read(buffer))!=-1) {remote.write(buffer,0,length);remote.flush();}
            remote.close();
            while(!closed&&channel.isConnected()&&!channel.isClosed()&&!channel.isEOF())Thread.sleep(20);
        }catch(Exception e){try{if(!connected)reply(socket.getOutputStream(),1);}catch(IOException ignored){}}
        finally {if(channel!=null){channel.disconnect();channels.remove(channel);}clients.remove(socket);try{socket.close();}catch(IOException ignored){}}
    }
    static final class GateOutput extends OutputStream {
        private final OutputStream target;private final Socket socket;
        private final ByteArrayOutputStream pending=new ByteArrayOutputStream();private boolean open,finished;
        GateOutput(OutputStream out){target=out;socket=null;}
        GateOutput(Socket client)throws IOException{target=client.getOutputStream();socket=client;}
        public synchronized void write(int b)throws IOException{write(new byte[]{(byte)b},0,1);}
        public synchronized void write(byte[] b,int off,int len)throws IOException {
            if(finished)throw new IOException("Remote stream is closed.");
            if(open){target.write(b,off,len);target.flush();}else {if(pending.size()+len>65536)throw new IOException("Early response too large");pending.write(b,off,len);}
        }
        synchronized void open()throws IOException {
            open=true;pending.writeTo(target);pending.reset();target.flush();if(finished)finishOutput();
        }
        public synchronized void close()throws IOException {finished=true;if(open)finishOutput();}
        private void finishOutput()throws IOException {target.flush();if(socket!=null&&!socket.isClosed()&&!socket.isOutputShutdown())socket.shutdownOutput();}
    }
    public void close(){closed=true;try{listener.close();}catch(IOException ignored){}for(Channel c:channels)c.disconnect();for(Socket s:clients)try{s.close();}catch(IOException ignored){}pool.shutdownNow();}
}
