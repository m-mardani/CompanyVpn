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
}
