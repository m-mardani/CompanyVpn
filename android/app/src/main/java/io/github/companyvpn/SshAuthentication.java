package io.github.companyvpn;

import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.JSchHostKeyException;
import com.jcraft.jsch.JSchSessionDisconnectException;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import java.util.Locale;

/** A saved password can answer one sign-in challenge on one SSH hop. */
final class SshAuthentication implements UserInfo, UIKeyboardInteractive {
    private String password;

    private SshAuthentication(String password) {
        this.password = password;
    }

    static void configure(Session session, String password) {
        session.setConfig("PreferredAuthentications", "password,keyboard-interactive");
        session.setConfig("MaxAuthTries", "1");
        // Use a single source for both methods. JSch can otherwise prompt again
        // after using session.setPassword(), including during a password change.
        session.setUserInfo(new SshAuthentication(password));
    }

    static String failureMessage(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (!(cause instanceof JSchException)) continue;
            String message = String.valueOf(cause.getMessage()).toLowerCase(Locale.ROOT);
            if (cause instanceof JSchHostKeyException || message.contains("hostkey")) {
                return "SSH host key verification failed. Verify the server before reconnecting.";
            }
            // Some servers disconnect instead of replying with USERAUTH_FAILURE.
            // SSH disconnect codes 14 and 15 mean no methods remain or an illegal username.
            boolean serverDisconnect = cause instanceof JSchSessionDisconnectException
                    || message.startsWith("ssh_msg_disconnect:");
            if ((cause instanceof JSchSessionDisconnectException disconnect
                    && (disconnect.getReasonCode() == 14 || disconnect.getReasonCode() == 15))
                    || message.startsWith("auth fail") || message.startsWith("auth cancel")
                    || message.contains("too many authentication failures")
                    || message.contains("authentication failed") || message.startsWith("permission denied")
                    || (serverDisconnect && message.contains("permission denied"))) {
                return "SSH sign-in failed. Check the username, password and server login policy.";
            }
        }
        return null;
    }

    @Override public boolean promptPassword(String message) { return password != null; }
    @Override public String getPassword() {
        String answer = password;
        password = null;
        return answer;
    }
    @Override public String[] promptKeyboardInteractive(String destination, String name,
            String instruction, String[] prompts, boolean[] echo) {
        if (prompts.length == 0) return new String[0];
        if (password == null || prompts.length != 1 || echo.length != 1 || echo[0]) return null;
        String prompt = prompts[0].toLowerCase(Locale.ROOT);
        if (!prompt.contains("password") || prompt.contains("new password")
                || prompt.contains("one-time") || prompt.contains("one time")) return null;
        return new String[]{getPassword()};
    }
    @Override public String getPassphrase() { return null; }
    @Override public boolean promptPassphrase(String message) { return false; }
    @Override public boolean promptYesNo(String message) { return false; }
    @Override public void showMessage(String message) {}
}
