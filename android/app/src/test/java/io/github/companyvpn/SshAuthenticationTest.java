package io.github.companyvpn;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import java.io.IOException;
import java.net.SocketTimeoutException;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

public class SshAuthenticationTest {
    private Session session;
    private UserInfo login;
    private UIKeyboardInteractive keyboard;

    @Before public void prepare() throws Exception {
        session = new JSch().getSession("fixture", "fixture.company.test", 22);
        SshAuthentication.configure(session, "fixture-password");
        login = session.getUserInfo();
        keyboard = (UIKeyboardInteractive) login;
    }

    private String[] answer(String prompt, boolean visible) {
        return keyboard.promptKeyboardInteractive("", "", "", new String[]{prompt}, new boolean[]{visible});
    }

    @Test public void savedPasswordCanOnlyBeSubmittedOnce() {
        assertEquals("1", session.getConfig("MaxAuthTries"));
        assertTrue(login.promptPassword("Password:"));
        assertEquals("fixture-password", login.getPassword());
        assertFalse(login.promptPassword("Password:"));
        assertNull(login.getPassword());
        assertNull(answer("Password:", false));
        assertNull(answer("New password:", false));
    }

    @Test public void interactivePasswordOnlyAnswersOneHiddenPasswordPrompt() {
        assertNull(answer("Password:", true));
        assertNull(answer("One-time password:", false));
        assertNull(answer("Verification code:", false));
        assertNull(answer("New Password:", false));
        assertNull(keyboard.promptKeyboardInteractive("", "", "",
                new String[]{"Password:", "Code:"}, new boolean[]{false, false}));
        assertArrayEquals(new String[]{"fixture-password"}, answer("Password:", false));
        assertNull(answer("Password:", false));
        assertFalse(login.promptPassword("Password:"));
    }

    @Test public void serverRejectionNeverTriggersAutomaticReconnect() {
        for (String message : new String[]{
                "Auth fail for methods 'publickey,password'", "Auth cancel for methods 'password'",
                "SSH_MSG_DISCONNECT: 2 Too many authentication failures",
                "SSH_MSG_DISCONNECT: 2 Authentication failed for fixture",
                "SSH_MSG_DISCONNECT: 2 Permission denied"}) {
            String result = SshAuthentication.failureMessage(new IOException(new JSchException(message)));
            assertNotNull(message, result);
            assertTrue(result.contains("sign-in failed"));
            assertFalse(result.contains("fixture"));
        }
    }

    @Test public void hostKeyRejectionIsDistinctFromAuthentication() {
        String result = SshAuthentication.failureMessage(new JSchException("HostKey has been changed: fixture"));
        assertTrue(result.contains("host key verification failed"));
        assertFalse(result.contains("fixture"));
    }

    @Test public void ordinaryConnectivityFailuresRemainRetryable() {
        assertNull(SshAuthentication.failureMessage(new SocketTimeoutException()));
        assertNull(SshAuthentication.failureMessage(new JSchException("Connection reset")));
        assertNull(SshAuthentication.failureMessage(new JSchException("Socket error: EACCES (Permission denied)")));
        assertNull(SshAuthentication.failureMessage(new JSchException("SSH_MSG_DISCONNECT: 11 Server restarting")));
        assertNull(SshAuthentication.failureMessage(new JSchException()));
    }
}
