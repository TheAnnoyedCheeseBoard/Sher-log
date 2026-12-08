package dfir;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads Apache/Nginx access logs (common or combined format). To stay small on big logs it keeps only
 * interesting requests: errors (status 400+), attack patterns, scanner user-agents, and POSTs to login-style paths.
 */
public class WebAccessLogParser {
    private static final Pattern LINE = Pattern.compile(
            "^(\\S+) \\S+ \\S+ \\[([^\\]]+)] \"(\\S+) (\\S+)(?: [^\"]*)?\" (\\d{3}) (\\S+)(?: \"([^\"]*)\" \"([^\"]*)\")?");
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);
    private static final Pattern LOGIN_PATH = Pattern.compile("(?i)login|signin|auth|admin|xmlrpc");

    public List<LogEvent> parse(Path file) throws IOException {
        List<LogEvent> out = new ArrayList<>();
        String src = file.getFileName().toString();
        try (BufferedReader r = Files.newBufferedReader(file, StandardCharsets.ISO_8859_1)) {
            String line;
            while ((line = r.readLine()) != null) {
                Matcher m = LINE.matcher(line);
                if (!m.find()) continue;
                String ip = m.group(1), method = m.group(3), path = m.group(4);
                int status = Integer.parseInt(m.group(5));
                String ua = m.group(8) == null ? "" : m.group(8);
                String attack = WebSignatures.attackKind(path, ua);
                boolean loginPost = method.equals("POST") && LOGIN_PATH.matcher(path).find();
                if (status < 400 && attack == null && !loginPost) continue;
                LocalDateTime t;
                try {
                    t = OffsetDateTime.parse(m.group(2), TIME).withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime();
                } catch (DateTimeParseException e) {
                    continue;
                }
                Map<String, String> a = new LinkedHashMap<>();
                a.put("method", method);
                a.put("path", path);
                a.put("status", String.valueOf(status));
                a.put("ua", ua);
                a.put("attack", attack == null ? "" : attack);
                a.put("loginpost", loginPost ? "1" : "");
                out.add(new LogEvent(t, Type.WEB_REQUEST, null, ip,
                        method + " " + path + " -> " + status + (attack == null ? "" : "  [" + attack + "]"), src, a));
            }
        }
        return out;
    }
}
