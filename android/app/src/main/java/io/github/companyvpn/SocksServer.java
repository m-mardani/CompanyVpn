package io.github.companyvpn;

import com.jcraft.jsch.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Loopback-only SOCKS5 CONNECT bridge. UDP is explicitly rejected. */
public final class SocksServer implements AutoCloseable {
    private final Session session;
    private final ServerSocket listener;
    private final Set<Socket> clients=ConcurrentHashMap.newKeySet();
    private final Set<Channel> channels=ConcurrentHashMap.newKeySet();
    private final ExecutorService pool=new ThreadPoolExecutor(0,96,60,TimeUnit.SECONDS,new SynchronousQueue<>());
    private volatile boolean closed;
    public SocksServer(Session s)throws IOException {session=s;listener=new ServerSocket(0,128,InetAddress.getByName("127.0.0.1"));}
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
            if(in.readUnsignedByte()!=5)return;int n=in.readUnsignedByte();boolean noAuth=false;
            for(int i=0;i<n;i++)if(in.readUnsignedByte()==0)noAuth=true;
            out.write(new byte[]{5,(byte)(noAuth?0:255)});out.flush();if(!noAuth)return;
            if(in.readUnsignedByte()!=5)return;int command=in.readUnsignedByte();in.readUnsignedByte();int type=in.readUnsignedByte();
            String host=readAddress(in,type);int port=in.readUnsignedShort();
            if(command!=1){reply(out,7);return;}
            channel=(ChannelDirectTCPIP)session.openChannel("direct-tcpip");channels.add(channel);channel.setHost(host);channel.setPort(port);
            channel.setOrgIPAddress("127.0.0.1");channel.setOrgPort(socket.getPort());
            // Delay remote data until after the SOCKS success reply, including servers that send a banner immediately.
            GateOutput gate=new GateOutput(out);channel.setInputStream(in,true);channel.setOutputStream(gate,true);
            channel.connect(20000);reply(out,0);connected=true;gate.open();socket.setSoTimeout(0);
            while(!closed&&!socket.isClosed()&&channel.isConnected()&&!channel.isClosed())Thread.sleep(100);
        }catch(Exception e){try{if(!connected)reply(socket.getOutputStream(),1);}catch(IOException ignored){}}
        finally {if(channel!=null){channel.disconnect();channels.remove(channel);}clients.remove(socket);try{socket.close();}catch(IOException ignored){}}
    }
    static final class GateOutput extends OutputStream {
        private final OutputStream target;private final ByteArrayOutputStream pending=new ByteArrayOutputStream();private boolean open;
        GateOutput(OutputStream out){target=out;}
        public synchronized void write(int b)throws IOException{write(new byte[]{(byte)b},0,1);}
        public synchronized void write(byte[] b,int off,int len)throws IOException {
            if(open){target.write(b,off,len);target.flush();}else {if(pending.size()+len>65536)throw new IOException("Early response too large");pending.write(b,off,len);}
        }
        synchronized void open()throws IOException {open=true;pending.writeTo(target);pending.reset();target.flush();}
    }
    public void close(){closed=true;try{listener.close();}catch(IOException ignored){}for(Channel c:channels)c.disconnect();for(Socket s:clients)try{s.close();}catch(IOException ignored){}pool.shutdownNow();}
}
