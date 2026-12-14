package io.github.companyvpn;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.Session;
import java.io.*;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/** One short-lived SSH exec channel for all HEV UDP-in-TCP associations. */
final class DatagramRelay implements AutoCloseable {
    private final ChannelExec channel;
    private final DataInputStream input;
    private final DataOutputStream output;
    private final ConcurrentMap<Integer,Socket> peers = new ConcurrentHashMap<>();
    private static final int LOOKUP = 3; // No valid UDP frame has a three-byte header.
    private final ConcurrentMap<Integer,CompletableFuture<String>> lookups = new ConcurrentHashMap<>();
    private final ConcurrentMap<String,CompletableFuture<String>> pending = new ConcurrentHashMap<>();
    private final ConcurrentMap<String,Target> cache = new ConcurrentHashMap<>();
    private static final class Target {
        final String address;
        final long created = System.nanoTime();
        Target(String address) { this.address = address; }
    }
    private final AtomicInteger next = new AtomicInteger();
    private volatile boolean closed;

    static String command(InputStream asset) throws IOException {
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        byte[] bytes = new byte[4096];
        for (int n; (n = asset.read(bytes)) != -1;) code.write(bytes, 0, n);
        return "python3 -I -B -u -c '" + code.toString("UTF-8").replace("'", "'\"'\"'") + "'";
    }

    DatagramRelay(Session session, String command) throws Exception {
        channel = (ChannelExec)session.openChannel("exec");
        try {
            channel.setCommand(command);
            input = new DataInputStream(new BufferedInputStream(channel.getInputStream(), 32768));
            output = new DataOutputStream(channel.getOutputStream());
            channel.connect(10000);
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (input.available() < 7 && !channel.isClosed() && System.nanoTime() < until) Thread.sleep(25);
            byte[] greeting = new byte[7];
            if (input.available() < 7) throw new IOException("No session UDP support");
            input.readFully(greeting);
            if (!Arrays.equals(greeting, "CCUDP1\n".getBytes(StandardCharsets.US_ASCII)))
                throw new IOException("Invalid session UDP response");
            Thread receiver = new Thread(this::receive, "company-udp");
            receiver.setDaemon(true);
            receiver.start();
        } catch (Exception e) {
            channel.disconnect();
            throw e;
        }
    }

    static byte[] readFrame(DataInputStream in) throws IOException {
        int size = in.readUnsignedShort(), header = in.readUnsignedByte();
        return readFrame(in,size,header);
    }

    private static byte[] readFrame(DataInputStream in, int size, int header) throws IOException {
        if (header < 8 || size > 65507) throw new IOException("Invalid UDP frame");
        byte[] frame = new byte[header + size];
        frame[0] = (byte)(size >>> 8);
        frame[1] = (byte)size;
        frame[2] = (byte)header;
        in.readFully(frame, 3, frame.length - 3);
        return frame;
    }

    // Only the server resolves these names. Normal SSH forwarding still
    // handles private and IPv6-only hosts if the relay returns no address.
    String tcpTarget(String host) throws InterruptedException {
        if (closed || host.isEmpty() || host.length() > 253) return host;
        Target cached = cache.get(host);
        if (cached != null && System.nanoTime() - cached.created < TimeUnit.SECONDS.toNanos(30))
            return cached.address;
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        int number = next.incrementAndGet();
        CompletableFuture<String> reply = new CompletableFuture<>();
        // Browsers often open several sockets for the same name in parallel.
        // Share the in-flight SSH request without serializing unrelated hosts.
        CompletableFuture<String> inFlight = pending.putIfAbsent(host, reply);
        if (inFlight != null) {
            try {
                String address = inFlight.get(4, TimeUnit.SECONDS);
                return address == null ? host : address;
            } catch (ExecutionException | TimeoutException unavailable) {
                return host;
            }
        }
        lookups.put(number, reply);
        try {
            synchronized (output) {
                if (closed) return host;
                output.writeInt(number);
                output.writeShort(name.length);
                output.writeByte(LOOKUP);
                output.write(name);
                output.flush();
            }
            String address = reply.get(4, TimeUnit.SECONDS);
            if (address == null) address = host;
            if (cache.size() >= 512) cache.clear();
            cache.put(host, new Target(address));
            return address;
        } catch (IOException | ExecutionException | TimeoutException unavailable) {
            return host;
        } finally {
            reply.complete(null);
            lookups.remove(number);
            pending.remove(host, reply);
        }
    }

    static String readLookup(DataInputStream input, int size) throws IOException {
        if (size == 0) return null;
        if (size != 4) throw new IOException("Invalid address reply");
        byte[] bytes = new byte[4];
        input.readFully(bytes);
        return InetAddress.getByAddress(bytes).getHostAddress();
    }

    void associate(Socket socket, DataInputStream local) throws IOException {
        int number = next.incrementAndGet();
        peers.put(number, socket);
        try {
            while (!closed) {
                byte[] frame = readFrame(local);
                synchronized (output) {
                    output.writeInt(number);
                    output.write(frame);
                    output.flush();
                }
            }
        } finally {
            peers.remove(number);
        }
    }

    private void receive() {
        try {
            while (!closed) {
                int number = input.readInt();
                int size = input.readUnsignedShort(), header = input.readUnsignedByte();
                if (header == LOOKUP) {
                    String address = readLookup(input, size);
                    CompletableFuture<String> reply = lookups.get(number);
                    if (reply != null) reply.complete(address);
                    continue;
                }
                byte[] frame = readFrame(input,size,header);
                Socket target = peers.get(number);
                if (target != null) {
                    try { target.getOutputStream().write(frame); }
                    catch (IOException e) { peers.remove(number); }
                }
            }
        } catch (IOException ignored) {
            // The service monitors health and rebuilds the SSH route.
        } finally { close(); }
    }

    boolean healthy() { return !closed && channel.isConnected() && !channel.isClosed(); }

    public void close() {
        closed = true;
        for (CompletableFuture<String> reply : lookups.values()) reply.complete(null);
        lookups.clear();
        cache.clear();
        channel.disconnect();
        for (Socket s : peers.values()) try { s.close(); } catch (IOException ignored) {}
        peers.clear();
    }
}
