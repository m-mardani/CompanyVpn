package io.github.companyvpn;

import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.Session;
import java.io.*;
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
            input = new DataInputStream(channel.getInputStream());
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
        if (header < 8 || size > 65507) throw new IOException("Invalid UDP frame");
        byte[] frame = new byte[header + size];
        frame[0] = (byte)(size >>> 8);
        frame[1] = (byte)size;
        frame[2] = (byte)header;
        in.readFully(frame, 3, frame.length - 3);
        return frame;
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
                byte[] frame = readFrame(input);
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
        channel.disconnect();
        for (Socket s : peers.values()) try { s.close(); } catch (IOException ignored) {}
        peers.clear();
    }
}
