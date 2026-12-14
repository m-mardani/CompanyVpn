package io.github.companyvpn;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/** A private LAN socket for the first hop, with a mandatory SSH key pin. */
final class WifiRelay {
    final String address, algorithms;
    final int port;
    private final byte[] digest;

    private WifiRelay(String[] parts) {
        address = parts[0];
        String[] octets = address.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException();
        for (String part : octets) {
            if (!part.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(part) > 255)
                throw new IllegalArgumentException();
        }
        int second = Integer.parseInt(octets[1]);
        if (!(octets[0].equals("10") || (octets[0].equals("192") && second == 168)
                || (octets[0].equals("172") && second >= 16 && second <= 31)))
            throw new IllegalArgumentException();
        port = Integer.parseInt(parts[1]);
        if (port < 1 || port > 65535) throw new IllegalArgumentException();
        algorithms = switch (parts[4]) {
            case "ssh-rsa" -> "rsa-sha2-512,rsa-sha2-256";
            case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521" -> parts[4];
            default -> throw new IllegalArgumentException();
        };
        digest = Base64.getUrlDecoder().decode(parts[5]);
        if (digest.length != 32) throw new IllegalArgumentException();
    }

    static WifiRelay parse(String code, String host, int port) {
        if (code.isEmpty()) return null;
        String[] parts = code.split(",", -1);
        if (parts.length == 6 && (!parts[2].equalsIgnoreCase(host)
                || !parts[3].equals(Integer.toString(port))))
            throw new IllegalArgumentException("The Wi-Fi relay code is for a different first server. Replace or clear it.");
        try {
            if (parts.length != 6) throw new IllegalArgumentException();
            return new WifiRelay(parts);
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("Paste the complete Wi-Fi relay code from your laptop or clear it.");
        }
    }

    boolean matches(byte[] key) {
        try {
            return MessageDigest.isEqual(digest, MessageDigest.getInstance("SHA-256").digest(key));
        } catch (NoSuchAlgorithmException unavailable) {
            return false;
        }
    }
}
