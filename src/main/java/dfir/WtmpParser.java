package dfir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads a Linux wtmp file (64-bit "utmp" records, 384 bytes each) and keeps the login records.
 * Timestamps in wtmp are UTC; auth.log has no zone, so compare them with that in mind.
 */
public class WtmpParser {
    private static final int RECORD = 384;
    private static final int USER_PROCESS = 7;

    public List<LogEvent> parse(Path file) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(Files.readAllBytes(file)).order(ByteOrder.LITTLE_ENDIAN);
        List<LogEvent> events = new ArrayList<>();
        String src = file.getFileName().toString();
        for (int off = 0; off + RECORD <= buf.limit(); off += RECORD) {
            if (buf.getShort(off) != USER_PROCESS) continue;
            String line = text(buf, off + 8, 32);
            String user = text(buf, off + 44, 32);
            String host = text(buf, off + 76, 256);
            long sec = buf.getInt(off + 340) & 0xFFFFFFFFL;
            LocalDateTime t = LocalDateTime.ofInstant(Instant.ofEpochSecond(sec), ZoneOffset.UTC);
            events.add(new LogEvent(t, Type.LOGIN_SUCCESS, user, host.isEmpty() ? null : host, "tty=" + line, src));
        }
        return events;
    }

    static String text(ByteBuffer b, int start, int len) {
        int end = start;
        while (end < start + len && b.get(end) != 0) end++;
        byte[] out = new byte[end - start];
        b.get(start, out);
        return new String(out, java.nio.charset.StandardCharsets.ISO_8859_1);
    }
}
