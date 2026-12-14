package io.github.companyvpn;
import java.io.*;
import java.nio.charset.StandardCharsets;
import org.junit.Test;
import static org.junit.Assert.*;
public class SocksProtocolTest {
    @Test public void ipv4AndIpv6AreParsedWithoutDns()throws Exception {
        assertEquals("192.0.2.10",SocksServer.readAddress(new DataInputStream(new ByteArrayInputStream(new byte[]{(byte)192,0,2,10})),1));
        byte[] ipv6=new byte[16];ipv6[15]=1;
        assertTrue(SocksServer.readAddress(new DataInputStream(new ByteArrayInputStream(ipv6)),4).endsWith(":1"));
    }
    @Test public void domainIsKeptForRemoteResolution()throws Exception {
        byte[] domain="fixture.company.test".getBytes(StandardCharsets.US_ASCII);ByteArrayOutputStream data=new ByteArrayOutputStream();data.write(domain.length);data.write(domain);
        assertEquals("fixture.company.test",SocksServer.readAddress(new DataInputStream(new ByteArrayInputStream(data.toByteArray())),3));
    }
    @Test public void remoteBannerWaitsUntilSocksReply()throws Exception {
        ByteArrayOutputStream wire=new ByteArrayOutputStream();SocksServer.GateOutput gate=new SocksServer.GateOutput(wire);
        gate.write("SSH-banner".getBytes(StandardCharsets.US_ASCII));assertEquals(0,wire.size());wire.write("SOCKS-OK".getBytes(StandardCharsets.US_ASCII));gate.open();gate.write('!');
        assertEquals("SOCKS-OKSSH-banner!",wire.toString("UTF-8"));
    }
    @Test public void eofBeforeSocksReplyPreservesTheBufferedBanner()throws Exception {
        ByteArrayOutputStream wire=new ByteArrayOutputStream();SocksServer.GateOutput gate=new SocksServer.GateOutput(wire);
        gate.write("banner".getBytes(StandardCharsets.US_ASCII));gate.close();assertEquals(0,wire.size());
        wire.write("OK".getBytes(StandardCharsets.US_ASCII));gate.open();assertEquals("OKbanner",wire.toString("UTF-8"));
    }
    @Test(expected=IOException.class) public void invalidAddressRejected()throws Exception {
        SocksServer.readAddress(new DataInputStream(new ByteArrayInputStream(new byte[0])),9);
    }
    @Test public void udpFramesKeepBoundaries()throws Exception {
        byte[] frame={0,2,10,1,(byte)192,0,2,123,1,2,3,4};
        ByteArrayOutputStream wire=new ByteArrayOutputStream();wire.write(frame);wire.write(frame);
        DataInputStream input=new DataInputStream(new ByteArrayInputStream(wire.toByteArray()));
        assertArrayEquals(frame,DatagramRelay.readFrame(input));
        assertArrayEquals(frame,DatagramRelay.readFrame(input));
        assertEquals(0,input.available());
    }
    @Test(expected=IOException.class) public void malformedUdpHeadersRejected() throws Exception {
        DatagramRelay.readFrame(new DataInputStream(new ByteArrayInputStream(new byte[]{0,0,1})));
    }
    @Test public void lookupReplyPreservesFollowingDatagram() throws Exception {
        byte[] packet={0,1,10,1,(byte)192,0,2,5,1,2,42};
        ByteArrayOutputStream stream=new ByteArrayOutputStream();
        stream.write(new byte[]{(byte)192,0,2,7});
        stream.write(packet);
        DataInputStream in=new DataInputStream(new ByteArrayInputStream(stream.toByteArray()));
        assertNull(DatagramRelay.readLookup(in,0));
        assertEquals("192.0.2.7",DatagramRelay.readLookup(in,4));
        assertArrayEquals(packet,DatagramRelay.readFrame(in));
    }
    @Test(expected=IOException.class) public void invalidAddressReplyRejected() throws Exception {
        DatagramRelay.readLookup(new DataInputStream(new ByteArrayInputStream(new byte[8])),8);
    }
    @Test(expected=IOException.class) public void udpClientsCannotSubmitLookupFrames() throws Exception {
        DatagramRelay.readFrame(new DataInputStream(new ByteArrayInputStream(new byte[]{0,1,3,42})));
    }
}
