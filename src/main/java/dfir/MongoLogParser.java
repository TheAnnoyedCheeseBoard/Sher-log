package dfir;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads MongoDB structured (JSON-lines) logs, MongoDB 4.4 and later, and keeps the three
 * connection events used to spot MongoBleed:
 *   22943 = connection accepted, 51800 = client metadata received, 22944 = connection ended.
 */
public class MongoLogParser {
    private static final Pattern DATE = Pattern.compile("\"\\$date\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern ID = Pattern.compile("\"id\"\\s*:\\s*(\\d+)");
    private static final Pattern REMOTE = Pattern.compile("\"remote\"\\s*:\\s*\"([^\"]+)\"");

    public List<LogEvent> parse(Path file) throws IOException {
        List<LogEvent> events = new ArrayList<>();
        String src = file.getFileName().toString();
        try (BufferedReader r = Files.newBufferedReader(file, StandardCharsets.ISO_8859_1)) {
            String line;
            while ((line = r.readLine()) != null) {
                if (!line.startsWith("{")) continue;
                Matcher id = ID.matcher(line);
                if (!id.find()) continue;
                Type type;
                switch (Integer.parseInt(id.group(1))) {
                    case 22943: type = Type.CONNECTION_ACCEPTED; break;
                    case 51800: type = Type.CLIENT_METADATA; break;
                    case 22944: type = Type.CONNECTION_ENDED; break;
                    default: continue;
                }
                Matcher d = DATE.matcher(line), rem = REMOTE.matcher(line);
                if (!d.find() || !rem.find()) continue;
                String ip = ipOf(rem.group(1));
                if (ip == null) continue;
                LocalDateTime t;
                try {
                    t = OffsetDateTime.parse(d.group(1)).withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime();
                } catch (RuntimeException e) {
                    continue;
                }
                events.add(new LogEvent(t, type, null, ip, "", src));
            }
        }
        return events;
    }

    /** "1.2.3.4:5555" -> "1.2.3.4", "[::1]:27017" -> "::1", unix sockets -> null. */
    static String ipOf(String remote) {
        if (remote.startsWith("[")) {
            int end = remote.indexOf(']');
            return end > 1 ? remote.substring(1, end) : null;
        }
        int colon = remote.lastIndexOf(':');
        return colon > 0 ? remote.substring(0, colon) : null;
    }
}
