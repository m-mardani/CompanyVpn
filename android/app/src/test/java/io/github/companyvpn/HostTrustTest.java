package io.github.companyvpn;
import com.jcraft.jsch.*;
import org.junit.*;
import java.io.ByteArrayInputStream;
import static org.junit.Assert.*;
public class HostTrustTest {
    private static byte[] rsa,otherRsa,ecdsa;
    private TofuHostKeys store;
    @BeforeClass public static void keys()throws Exception {
        JSch jsch=new JSch();rsa=KeyPair.genKeyPair(jsch,KeyPair.RSA,2048).getPublicKeyBlob();
        otherRsa=KeyPair.genKeyPair(jsch,KeyPair.RSA,2048).getPublicKeyBlob();
        ecdsa=KeyPair.genKeyPair(jsch,KeyPair.ECDSA,256).getPublicKeyBlob();
    }
    @Before public void setup()throws Exception {JSch jsch=new JSch();jsch.setKnownHosts(new ByteArrayInputStream(new byte[0]));store=new TofuHostKeys(jsch.getHostKeyRepository());}
    @Test public void firstKeyIsRecordedAndSameKeyRemainsTrusted() {
        assertEquals(HostKeyRepository.OK,store.check("[fixture.company.test]:22",rsa));
        assertEquals(HostKeyRepository.OK,store.check("[fixture.company.test]:22",rsa));assertEquals(1,store.getHostKey().length);
    }
    @Test public void changedKeyIsRejected() {
        store.check("[fixture.company.test]:22",rsa);assertEquals(HostKeyRepository.CHANGED,store.check("[fixture.company.test]:22",otherRsa));
    }
    @Test public void changingKeyAlgorithmCannotBypassAnExistingHostKey() {
        store.check("[fixture.company.test]:22",rsa);assertEquals(HostKeyRepository.CHANGED,store.check("[fixture.company.test]:22",ecdsa));
    }
    @Test public void aSeparateEndpointCanHaveItsOwnFirstUseKey() {
        store.check("[fixture.company.test]:22",rsa);assertEquals(HostKeyRepository.OK,store.check("[fixture.company.test]:2222",ecdsa));
    }
    private String code(byte[] key) throws Exception {
        return "192.168.1.2,45187,fixture.company.test,22,ssh-rsa,"+
                java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                        java.security.MessageDigest.getInstance("SHA-256").digest(key));
    }
    @Test public void relayRejectsWrongKeyBeforeFirstUse() throws Exception {
        WifiRelay relay=WifiRelay.parse(code(rsa),"fixture.company.test",22);
        assertEquals("rsa-sha2-512,rsa-sha2-256",relay.algorithms);
        TofuHostKeys pinned=new TofuHostKeys(store,relay);
        String host="[fixture.company.test]:22";
        assertEquals(HostKeyRepository.CHANGED,pinned.check(host,otherRsa));
        assertEquals(0,store.getHostKey().length);
        assertEquals(HostKeyRepository.OK,pinned.check(host,rsa));
        assertEquals(HostKeyRepository.CHANGED,pinned.check(host,otherRsa));
    }
    @Test public void relayCannotReplacePreviouslyTrustedKey() throws Exception {
        String host="[fixture.company.test]:22";
        store.check(host,otherRsa);
        TofuHostKeys pinned=new TofuHostKeys(store,WifiRelay.parse(code(rsa),"fixture.company.test",22));
        assertEquals(HostKeyRepository.CHANGED,pinned.check(host,rsa));
    }
    @Test public void relayOnlyAcceptsPrivateAddressesAndMatchingFirstHop() throws Exception {
        assertNull(WifiRelay.parse("","fixture.company.test",22));
        String valid=code(rsa);
        for(String invalid:new String[]{valid.replace("192.168.1.2","203.0.113.24"),
                valid.replace("192.168.1.2","10.0.0.300"),valid.replace("192.168.1.2","example.com"),
                valid.replace("45187","65536"),valid.replace("fixture","other"),
                valid.replace(",22,",",23,"),valid.substring(0,valid.length()-5)})
            assertThrows(IllegalArgumentException.class,()->WifiRelay.parse(invalid,"fixture.company.test",22));
    }
}
