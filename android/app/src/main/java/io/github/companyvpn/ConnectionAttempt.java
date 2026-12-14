package io.github.companyvpn;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.Locale;

/** Describes a single SSH route without exposing usernames, hosts or exception strings. */
final class ConnectionAttempt {
    enum Link {
        CELLULAR("mobile data"), WIFI("Wi-Fi"), OTHER("the current network");
        final String name;
        Link(String name) { this.name=name; }
    }

    final Link link;
    final boolean relay;
    final boolean reconnecting;
    private int hop=1, port;
    private boolean configuring;

    ConnectionAttempt(Link link, boolean relayRequested, boolean reconnecting) {
        this.link=link;
        this.relay=relayRequested && link==Link.WIFI;
        this.reconnecting=reconnecting;
    }

    String connecting(int hop, int count, int port) {
        this.hop=hop;
        this.port=port;
        String action=reconnecting?"VPN paused · reconnecting":"Connecting";
        return action+" to server "+hop+" of "+count+" over "+link.name+"…";
    }

    void configuringVpn() { configuring=true; }

    String failure(Throwable error) {
        if(configuring)return "VPN setup failed. Check VPN permission and DNS settings.";
        if(hop==1 && relay)return "Laptop relay unavailable. Check shared Wi-Fi and the relay code.";
        String endpoint="Server "+hop+" (SSH port "+port+")";
        for(Throwable cause=error;cause!=null;cause=cause.getCause()) {
            if(cause instanceof UnknownHostException)return "Cannot resolve server "+hop+". Check the host name.";
            if(cause instanceof NoRouteToHostException)return endpoint+" is unreachable over "+link.name+".";
            if(cause instanceof ConnectException)return "Cannot connect to "+endpoint+". Check the SSH port.";
            String message=String.valueOf(cause.getMessage()).toLowerCase(Locale.ROOT);
            if(cause instanceof SocketTimeoutException || message.contains("timed out") || message.contains("timeout"))
                return endpoint+" timed out over "+link.name+". Check the address and port or try another network.";
            if(message.contains("eacces") || message.contains("eperm"))
                return "Network access denied. Check the app’s data permissions.";
        }
        return "SSH connection to server "+hop+" failed over "+link.name+". Check the server and port.";
    }

    String terminalFailure(Exception error, boolean changedNetwork) {
        String rejection=SshAuthentication.failureMessage(error);
        if(rejection!=null)return rejection;
        if(changedNetwork || reconnecting)return null;
        return "VPN off · "+failure(error);
    }
}
