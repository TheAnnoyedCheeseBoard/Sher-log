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

/** Reads Linux btmp (failed logins; same 384-byte utmp records as wtmp). Each record is one failed attempt. */
public class BtmpParser {
    private static final int RECORD = 384;

    public List<LogEvent> parse(Path file) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(Files.readAllBytes(file)).order(ByteOrder.LITTLE_ENDIAN);
        List<LogEvent> events = new ArrayList<>();
        String src = file.getFileName().toString();
        for (int off = 0; off + RECORD <= buf.limit(); off += RECORD) {
            if (buf.getShort(off) == 0) continue;
            String user = WtmpParser.text(buf, off + 44, 32);
            String host = WtmpParser.text(buf, off + 76, 256);
            if (user.isEmpty()) continue;
            long sec = buf.getInt(off + 340) & 0xFFFFFFFFL;
            LocalDateTime t = LocalDateTime.ofInstant(Instant.ofEpochSecond(sec), ZoneOffset.UTC);
            events.add(new LogEvent(t, Type.FAILED_PASSWORD, user, host.isEmpty() ? null : host, "failed login (btmp)", src));
        }
        return events;
    }
}
