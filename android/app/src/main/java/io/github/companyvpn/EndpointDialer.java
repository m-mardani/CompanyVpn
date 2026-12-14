package io.github.companyvpn;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.ArrayDeque;
import java.util.LinkedHashSet;
import java.util.concurrent.TimeUnit;

/** Try both address families on the selected network before starting one SSH login. */
final class EndpointDialer {
    interface Attempt {
        Socket connect(InetAddress address, int timeoutMillis) throws IOException;
    }

    static Socket connect(InetAddress[] addresses, Attempt attempt) throws IOException {
        if (addresses.length == 0) throw new UnknownHostException("No server address");
        ArrayDeque<InetAddress> first = new ArrayDeque<>(), other = new ArrayDeque<>();
        for (InetAddress address : new LinkedHashSet<>(java.util.Arrays.asList(addresses))) {
            (address.getClass() == addresses[0].getClass() ? first : other).add(address);
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        IOException last = null;
        while (!first.isEmpty() || !other.isEmpty()) {
            long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (left <= 0 && last != null) break;
            InetAddress next = first.isEmpty() ? other.remove() : first.remove();
            ArrayDeque<InetAddress> swap = first;
            first = other;
            other = swap;
            int timeout = (int)Math.max(1, left);
            if (!first.isEmpty() || !other.isEmpty()) timeout = Math.min(timeout, 2000);
            try { return attempt.connect(next, timeout); }
            catch (IOException failed) { last = failed; }
        }
        throw last;
    }
}
