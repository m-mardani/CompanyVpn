package io.github.companyvpn;
import android.content.*;
import android.net.VpnService;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.core.app.ActivityScenario;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.*;
import org.junit.*;
import org.junit.runner.RunWith;
import java.net.*;
import java.io.*;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class VpnIntegrationTest {
    private Context context;
    private ActivityScenario<MainActivity> scenario;
    private String fetch(String host)throws Exception {
        HttpURLConnection c=(HttpURLConnection)new URL("http://"+host+":27603/").openConnection(Proxy.NO_PROXY);c.setConnectTimeout(20000);c.setReadTimeout(20000);
        try(InputStream in=c.getInputStream()){byte[] b=new byte[100];int n=in.read(b);return new String(b,0,n,java.nio.charset.StandardCharsets.UTF_8);}finally{c.disconnect();}
    }
    private void udpEcho() throws Exception {
        byte[] data = "device-probe".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(InetAddress.getByName("192.0.2.123"),27606);
            socket.setSoTimeout(10000);
            socket.send(new DatagramPacket(data,data.length));
            DatagramPacket response = new DatagramPacket(new byte[128],128);
            socket.receive(response);
            assertEquals("ANDROID_UDP_OK", new String(response.getData(),0,response.getLength(),
                java.nio.charset.StandardCharsets.US_ASCII));
        }
    }
    @Before public void setup()throws Exception {
        context=InstrumentationRegistry.getInstrumentation().getTargetContext();
        if(android.os.Build.VERSION.SDK_INT>=33)UiDevice.getInstance(InstrumentationRegistry.getInstrumentation()).executeShellCommand("pm grant io.github.companyvpn android.permission.POST_NOTIFICATIONS");
        // Verify emulator-to-host reachability before testing any VPN behavior.
        try(Socket probe=new Socket()) {
            probe.connect(new InetSocketAddress("10.0.2.2",27601),10000);probe.setSoTimeout(10000);
            assertTrue(new BufferedReader(new InputStreamReader(probe.getInputStream())).readLine().startsWith("SSH-"));
        }
        Profile p=new Profile();p.servers.clear();int[] ports={27601,27602,27604,27605};
        for(int i=0;i<4;i++){Profile.Server s=new Profile.Server();s.host=i==0?"10.0.2.2":"127.0.0.1";s.port=ports[i];s.user="user"+i;s.password="fixture-password-"+i;p.servers.add(s);}
        new ProfileStore(context).save(p);
        scenario=ActivityScenario.launch(MainActivity.class);
        Intent permission=VpnService.prepare(context);
        if(permission!=null) {
            scenario.onActivity(activity->activity.startActivityForResult(VpnService.prepare(activity),99));
            UiDevice device=UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
            assertTrue("VPN consent dialog was not shown",device.wait(Until.hasObject(By.res("android:id/button1")),10000));
            device.findObject(By.res("android:id/button1")).click();
            long until=System.currentTimeMillis()+5000;
            while(VpnService.prepare(context)!=null&&System.currentTimeMillis()<until)Thread.sleep(100);
            assertNull("VPN permission not granted",VpnService.prepare(context));
        }
        assertEquals(4,new ProfileStore(context).load().servers.size());
        try(FileInputStream in=new FileInputStream(new File(context.getNoBackupFilesDir(),"profile.enc"))) {
            byte[] data=new byte[8192];int n=in.read(data);String encrypted=new String(data,0,n,java.nio.charset.StandardCharsets.ISO_8859_1);
            assertFalse(encrypted.contains("fixture-password"));assertFalse(encrypted.contains("10.0.2.2"));
        }
    }
    @After public void cleanup()throws Exception {
        context.startService(new Intent(context,CompanyVpnService.class).setAction(CompanyVpnService.STOP));
        long until=System.currentTimeMillis()+15000;while(CompanyVpnService.active&&System.currentTimeMillis()<until)Thread.sleep(100);
        assertFalse("VPN service failed to stop",CompanyVpnService.active);new ProfileStore(context).clear();
        if(scenario!=null)scenario.close();
    }
    @Test public void savedRelayCodeNeverForcesTheNextConnectionOntoWifi()throws Exception {
        Profile p=new ProfileStore(context).load();
        p.wifiRelay="old pairing for a different server";
        p.useWifiRelay=true;
        Profile loaded=Profile.decode(p.encode());
        loaded.validate();
        assertFalse(loaded.useWifiRelay);
        assertNull(loaded.relay());
        assertEquals(p.wifiRelay,loaded.wifiRelay);
        loaded.useWifiRelay=true;
        assertThrows(IllegalArgumentException.class,loaded::validate);
    }
    @Test public void wrongPasswordStopsWithoutReconnecting()throws Exception {
        assertSignInStops("user0");
    }
    @Test public void serverAuthenticationDisconnectStopsWithoutReconnecting()throws Exception {
        assertSignInStops("fixture-disconnect");
    }
    private void assertSignInStops(String user)throws Exception {
        UiDevice.getInstance(InstrumentationRegistry.getInstrumentation()).wait(Until.hasObject(By.text("Connect")),10000);
        Profile p=new ProfileStore(context).load();
        p.servers.get(0).user=user;
        p.servers.get(0).password="deliberately-wrong-fixture-password";
        new ProfileStore(context).save(p);
        CompanyVpnService.status="Starting sign-in test";
        context.startForegroundService(new Intent(context,CompanyVpnService.class));
        long until=System.currentTimeMillis()+30000;
        do {Thread.sleep(200);}while((CompanyVpnService.active||!CompanyVpnService.status.contains("failed"))&&System.currentTimeMillis()<until);
        assertFalse(CompanyVpnService.active);
        assertTrue(CompanyVpnService.status,CompanyVpnService.status.startsWith("SSH sign-in failed"));
    }
    @Test public void forwardingOnlyBlocksUdp()throws Exception {
        Profile p=new ProfileStore(context).load();p.relayUdp=false;new ProfileStore(context).save(p);
        context.startForegroundService(new Intent(context,CompanyVpnService.class));
        long until=System.currentTimeMillis()+60000;
        while(!CompanyVpnService.status.startsWith("Connected")&&System.currentTimeMillis()<until)Thread.sleep(200);
        assertTrue(CompanyVpnService.status,CompanyVpnService.status.contains("UDP blocked"));
        assertEquals("ANDROID_VPN_OK",fetch("fixture.company.test"));
        try { udpEcho();fail("UDP was forwarded with relay disabled"); } catch(IOException expected){}
    }
    @Test public void wholeDeviceTcpDnsFourHopsAndDisconnect()throws Exception {
        UiDevice device=UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
        assertTrue(device.wait(Until.hasObject(By.text("Connect")),10000));device.findObject(By.text("Connect")).click();
        if(device.wait(Until.hasObject(By.res("android:id/button1")),5000))device.findObject(By.res("android:id/button1")).click();
        long until=System.currentTimeMillis()+90000;
        while(!CompanyVpnService.status.startsWith("Connected")&&System.currentTimeMillis()<until)Thread.sleep(500);
        assertTrue(CompanyVpnService.status,CompanyVpnService.status.startsWith("Connected"));
        assertNull(VpnService.prepare(context));
        assertTrue(CompanyVpnService.status,CompanyVpnService.status.contains("TCP, UDP"));
        assertTrue(CompanyVpnService.status,CompanyVpnService.status.contains("Direct"));
        udpEcho();
        assertEquals("ANDROID_VPN_OK",fetch("192.0.2.123"));
        assertEquals("ANDROID_VPN_OK",fetch("dualstack.company.test"));
        assertEquals("ANDROID_VPN_OK",fetch("fixture.company.test"));
        context.startService(new Intent(context,CompanyVpnService.class).setAction(CompanyVpnService.STOP));
        until=System.currentTimeMillis()+15000;while(CompanyVpnService.active&&System.currentTimeMillis()<until)Thread.sleep(100);
        assertFalse(CompanyVpnService.active);
        try {fetch("192.0.2.123");fail("Traffic still reaches the SSH fixture after disconnect");}catch(IOException expected){}
    }
}
