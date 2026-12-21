import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

/** Fixed loopback-only Minecraft Java status probe. No login, RCON or player commands. */
public final class StatusProbe {
    private static final int LIMIT = 65536;
    static int readVar(DataInputStream in) throws IOException {
        int result = 0;
        for (int i = 0; i < 5; i++) {
            int b = in.readUnsignedByte();
            if (i == 4 && (b & 0xf0) != 0) throw new IOException("invalid VarInt");
            result |= (b & 127) << (7 * i);
            if ((b & 128) == 0) return result;
        }
        throw new IOException("invalid VarInt");
    }
    static void var(DataOutputStream out, int x) throws IOException {
        do { int b = x & 127; x >>>= 7; out.writeByte(b | (x == 0 ? 0 : 128)); } while (x != 0);
    }
    static void packet(DataOutputStream out, byte[] payload) throws IOException {
        var(out, payload.length); out.write(payload); out.flush();
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !args[0].matches("[0-9]{1,5}")) throw new IOException("port required");
        int port = Integer.parseInt(args[0]);
        if (port < 1 || port > 65535) throw new IOException("invalid port");
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 1500);
            s.setSoTimeout(2000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            DataOutputStream h = new DataOutputStream(buf);
            var(h, 0); var(h, -1); byte[] host = "localhost".getBytes(StandardCharsets.UTF_8);
            var(h, host.length); h.write(host); h.writeShort(port); var(h, 1);
            packet(out, buf.toByteArray()); packet(out, new byte[] {0});
            int len = readVar(in);
            if (len <= 0 || len > LIMIT) throw new IOException("oversized status packet");
            byte[] raw = new byte[len]; in.readFully(raw);
            DataInputStream p = new DataInputStream(new ByteArrayInputStream(raw));
            if (readVar(p) != 0) throw new IOException("unexpected packet");
            int size = readVar(p);
            if (size <= 0 || size != p.available()) throw new IOException("invalid status size");
            byte[] body = new byte[size]; p.readFully(body);
            // Do not print server logs or receive unbounded data; caller parses a strict JSON projection.
            System.out.write(body); System.out.flush();
        }
    }
}
