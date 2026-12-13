package io.github.companyvpn;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import hev.htproxy.TProxyService;

public final class CompanyVpnService extends VpnService {
    public static final String STOP="io.github.companyvpn.STOP";
    public static volatile String status="Disconnected";
    public static volatile boolean active=false;
    private final AtomicBoolean stopping=new AtomicBoolean();
    private volatile SshRoute route;
    private ParcelFileDescriptor tun;
    private Thread worker;
    public int onStartCommand(Intent intent,int flags,int id) {
        if(intent!=null&&STOP.equals(intent.getAction())){disconnect();return START_NOT_STICKY;}
        if(worker!=null)return START_NOT_STICKY;
        stopping.set(false);active=true;notifyStatus("Preparing secure route…");
        worker=new Thread(this::runVpn,"company-vpn");worker.start();return START_NOT_STICKY;
    }
    private void notifyStatus(String text) {
        status=text;
        NotificationManager manager=getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel("connection","VPN connection",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop=PendingIntent.getService(this,1,new Intent(this,CompanyVpnService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n=new Notification.Builder(this,"connection").setSmallIcon(R.drawable.ic_app).setContentTitle("Company Connect")
            .setContentText(text).setOngoing(true).setContentIntent(open).addAction(new Notification.Action.Builder(null,"Disconnect",stop).build()).build();
        if(Build.VERSION.SDK_INT>=34)startForeground(1,n,ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);else startForeground(1,n);
    }
    private Network underlying(int failures) throws IOException {
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        Network activeNetwork=manager.getActiveNetwork();
        java.util.List<Network> candidates=new java.util.ArrayList<>();
        for(Network n:manager.getAllNetworks()) {
            NetworkCapabilities c=manager.getNetworkCapabilities(n);
            if(c==null || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))continue;
            if(c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))candidates.add(0,n);
            else candidates.add(n);
        }
        if(candidates.isEmpty())throw new IOException("No Wi-Fi or mobile network is available.");
        if(candidates.remove(activeNetwork))candidates.add(0,activeNetwork);
        // A mobile interface may still be advertised after it has lost its route.
        return candidates.get(failures % candidates.size());
    }
    private void establish(SshRoute current,Network network)throws Exception {
        if(stopping.get())return;
        if(tun==null) {
            Intent settings=new Intent(this,MainActivity.class);
            tun=new Builder().setSession("Company Connect").setMtu(1500).setBlocking(false)
                .addAddress("198.18.0.1",30).addAddress("fc00::1",126)
                .addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer("198.18.0.2")
                .setConfigureIntent(PendingIntent.getActivity(this,2,settings,PendingIntent.FLAG_IMMUTABLE)).setMetered(false).establish();
            if(tun==null)throw new IOException("VPN permission was revoked.");
        }
        setUnderlyingNetworks(new Network[]{network});
        File config=new File(getNoBackupFilesDir(),"tunnel.yml");
        String yaml="tunnel:\n  name: company0\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fc00::1'\n  icmp: 'off'\n"+
            "socks5:\n  address: 127.0.0.1\n  port: "+current.socks().port()+"\n  username: vpn\n  password: '"+current.socks().secret()+"'\n  udp: 'tcp'\n"+
            "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 198.19.0.0\n  netmask: 255.255.0.0\n  cache-size: 10000\n"+
            "misc:\n  log-level: warn\n  connect-timeout: 15000\n  read-write-timeout: 300000\n";
        try(FileOutputStream out=new FileOutputStream(config)){out.write(yaml.getBytes(StandardCharsets.UTF_8));}
        if(!TProxyService.TProxyStartService(config.getAbsolutePath(),tun.getFd()))throw new IOException("Could not start the VPN packet engine.");
    }
    // VpnService.establish() can return before Android has installed the
    // default network and resolver. Probe the tunnel before reporting success.
    private void waitForVpn() throws Exception {
        ConnectivityManager manager=getSystemService(ConnectivityManager.class);
        InetAddress dns=InetAddress.getByName("198.18.0.2");
        byte[] query={42,17,1,0,0,1,0,0,0,0,0,0,5,112,114,111,98,101,4,116,101,115,116,0,0,1,0,1};
        long deadline=SystemClock.elapsedRealtime()+15000;
        while(!stopping.get()&&SystemClock.elapsedRealtime()<deadline) {
            Network n=manager.getActiveNetwork();
            NetworkCapabilities c=n==null?null:manager.getNetworkCapabilities(n);
            LinkProperties properties=n==null?null:manager.getLinkProperties(n);
            if(c!=null&&c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&
                    properties!=null&&properties.getDnsServers().contains(dns)){
                try(DatagramSocket socket=new DatagramSocket()){
                    n.bindSocket(socket);
                    socket.connect(dns,53);
                    socket.setSoTimeout(800);
                    socket.send(new DatagramPacket(query,query.length));
                    byte[] buffer=new byte[512];
                    DatagramPacket answer=new DatagramPacket(buffer,buffer.length);
                    socket.receive(answer);
                    int len=answer.getLength();
                    if(len>=16&&buffer[0]==42&&buffer[1]==17&&buffer[len-4]==(byte)198&&buffer[len-3]==19)return;
                } catch(IOException notReady) { /* Wait for the routing update. */ }
            }
            Thread.sleep(100);
        }
        throw new IOException("VPN interface or resolver not ready.");
    }
    private void runVpn() {
        try {
            Profile profile=new ProfileStore(this).load();profile.validate();int failures=0;
            while(!stopping.get()) {
                try {
                    Network network=underlying(failures);SshRoute current=new SshRoute();route=current;
                    if(stopping.get())break;
                    current.connect(profile,this,network,this::notifyStatus);
                    if(stopping.get())break;
                    establish(current,network);waitForVpn();notifyStatus(current.udpActive()?"Connected · TCP, UDP and DNS":"Connected · TCP and DNS · other UDP blocked");failures=0;
                    while(!stopping.get()&&current.healthy()&&TProxyService.TProxyIsRunning())Thread.sleep(500);
                    if(!stopping.get())throw new IOException("Connection interrupted.");
                }catch(Exception e) {
                    if(stopping.get())break;
                    String diagnostic=e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage());
                    for(Profile.Server endpoint:profile.servers)if(!endpoint.password.isEmpty())diagnostic=diagnostic.replace(endpoint.password,"[hidden]");
                    android.util.Log.w("CompanyConnect",diagnostic.substring(0,Math.min(diagnostic.length(),500)));
                    if(TProxyService.TProxyIsRunning())TProxyService.TProxyStopService();
                    if(route!=null)route.close();route=null;
                    if(e instanceof com.jcraft.jsch.JSchException && (e.getMessage().contains("Auth fail")||e.getMessage().contains("HostKey")||e.getMessage().contains("reject HostKey")))throw e;
                    notifyStatus("Reconnecting · check network and server availability");
                    long until=System.currentTimeMillis()+Math.min(30000,3000L*(++failures));
                    while(!stopping.get()&&System.currentTimeMillis()<until)Thread.sleep(200);
                }
            }
        }catch(Exception e){ status=e instanceof com.jcraft.jsch.JSchException?"SSH sign-in or host key verification failed. Check the route.":"Unable to connect. Check the saved route and VPN permission."; }
        finally {
            stopping.set(true);if(TProxyService.TProxyIsRunning())TProxyService.TProxyStopService();
            if(route!=null)route.close();route=null;
            if(tun!=null)try{tun.close();}catch(IOException ignored){}tun=null;
            new File(getNoBackupFilesDir(),"tunnel.yml").delete();
            active=false;if(!status.contains("failed")&&!status.startsWith("Unable"))status="Disconnected";
            stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();
        }
    }
    private void disconnect(){stopping.set(true);if(route!=null)route.close();if(worker!=null)worker.interrupt();else{active=false;stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();}}
    public void onRevoke(){disconnect();}
    public void onDestroy(){disconnect();super.onDestroy();}
}
