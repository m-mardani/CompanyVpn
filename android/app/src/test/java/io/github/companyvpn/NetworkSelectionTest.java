package io.github.companyvpn;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static org.junit.Assert.*;

public class NetworkSelectionTest {
    @Test public void wifiToMobileDoesNotReopenStaleWifi() {
        ActiveLink<String> link = new ActiveLink<>();
        AtomicInteger count = new AtomicInteger();
        assertNull(link.current());
        link.available("wifi");
        assertTrue(link.attach("wifi", count::incrementAndGet));
        link.available("wifi");
        assertEquals(0, count.get());
        link.available("mobile");
        assertEquals(1, count.get());
        assertFalse(link.attach("wifi", count::incrementAndGet));
        assertTrue(link.attach("mobile", count::incrementAndGet));
        link.lost("wifi");
        link.blocked("wifi", true);
        assertEquals("mobile", link.current());
        assertEquals(1, count.get());
        link.lost("mobile");
        assertNull(link.current());
        assertEquals(2, count.get());
    }

    @Test public void blockedOrSuspendedLinkMustRecoverBeforeReuse() {
        ActiveLink<Integer> link = new ActiveLink<>();
        AtomicInteger count = new AtomicInteger();
        link.available(10);
        assertTrue(link.attach(10, count::incrementAndGet));
        link.suspended(10, true);
        link.blocked(10, true);
        link.suspended(10, false);
        assertNull(link.current());
        assertFalse(link.attach(10, count::incrementAndGet));
        link.blocked(10, false);
        assertTrue(link.attach(10, count::incrementAndGet));
        link.detach();
        link.available(11);
        assertEquals(1, count.get());
    }

    @Test public void switchFamiliesBeforeTryingAnotherStalledAddress() throws Exception {
        InetAddress v6=InetAddress.getByName("2001:db8::1"), v4=InetAddress.getByName("192.0.2.5");
        List<InetAddress> tried = new ArrayList<>();
        try(Socket socket = new Socket()) {
            assertSame(socket, EndpointDialer.connect(new InetAddress[]{v6, v6, InetAddress.getByName("2001:db8::2"), v4},
                    (address, timeout)->{
                        tried.add(address);
                        assertTrue(timeout > 0 && timeout <= 2000);
                        if(address.equals(v6))throw new SocketTimeoutException();
                        return socket;
                    }));
            assertEquals(java.util.Arrays.asList(v6,v4),tried);
        }
    }

    @Test public void oneIpGetsTheFullConnectBudgetAndOneAttempt() throws Exception {
        InetAddress v4=InetAddress.getByName("192.0.2.5");
        AtomicInteger tries=new AtomicInteger();
        assertThrows(IOException.class, ()->EndpointDialer.connect(new InetAddress[]{v4,v4},
                (address,timeout)->{
                    assertTrue(timeout>10000 && timeout<=15000);
                    tries.incrementAndGet();
                    throw new IOException();
                }));
        assertEquals(1,tries.get());
        assertThrows(UnknownHostException.class, ()->EndpointDialer.connect(new InetAddress[0],(a,t)->null));
    }

    @Test public void firstTimeoutEndsWithAnActionableErrorOnMobileData() {
        ConnectionAttempt a=new ConnectionAttempt(ConnectionAttempt.Link.CELLULAR,true,false);
        assertFalse(a.relay);
        assertTrue(a.connecting(1,1,2222).contains("mobile data"));
        Exception error=new com.jcraft.jsch.JSchException("private endpoint",new SocketTimeoutException());
        String result=a.terminalFailure(error,false);
        assertTrue(result.contains("2222"));
        assertTrue(result.contains("timed out over mobile data"));
        assertFalse(result.contains("private endpoint"));
        assertNull(a.terminalFailure(error,true));
    }

    @Test public void afterSuccessfulConnectionKeepRecoveryButStopOnRejection() {
        ConnectionAttempt a=new ConnectionAttempt(ConnectionAttempt.Link.CELLULAR,false,true);
        assertTrue(a.connecting(1,1,22).startsWith("VPN paused"));
        assertNull(a.terminalFailure(new SocketTimeoutException(),false));
        assertTrue(a.terminalFailure(new com.jcraft.jsch.JSchException("Auth fail"),false).contains("sign-in"));
        assertTrue(a.terminalFailure(new com.jcraft.jsch.JSchException("reject HostKey"),true).contains("host key"));
    }

    @Test public void relayOnlyAppliesToWifiAndReportsWhichHopFailed() {
        ConnectionAttempt a=new ConnectionAttempt(ConnectionAttempt.Link.WIFI,true,false);
        assertTrue(a.relay);
        assertFalse(new ConnectionAttempt(ConnectionAttempt.Link.WIFI,false,false).relay);
        assertFalse(new ConnectionAttempt(ConnectionAttempt.Link.OTHER,true,false).relay);
        a.connecting(1,2,22);
        assertTrue(a.failure(new IOException()).contains("Laptop"));
        a.connecting(2,2,2211);
        assertTrue(a.failure(new SocketTimeoutException()).contains("Server 2 (SSH port 2211)"));
        a.configuringVpn();
        assertTrue(a.failure(new SocketTimeoutException()).contains("VPN setup"));
    }

    @Test public void distinguishDnsRefusalAndDevicePolicyWithoutLoggingDetails() {
        ConnectionAttempt a=new ConnectionAttempt(ConnectionAttempt.Link.CELLULAR,false,false);
        a.connecting(1,1,22);
        assertTrue(a.failure(new UnknownHostException()).contains("resolve"));
        assertTrue(a.failure(new java.net.ConnectException()).contains("SSH port"));
        assertTrue(a.failure(new java.net.SocketException("EACCES")).contains("permissions"));
    }
}
