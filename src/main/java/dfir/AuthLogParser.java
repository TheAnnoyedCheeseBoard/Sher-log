package dfir;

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
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.LogEvent;
import model.LogEvent.Type;

/** Turns auth.log / secure lines into LogEvents. Syslog has no year, so the caller supplies it. */
public class AuthLogParser {
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy MMM d HH:mm:ss", Locale.ENGLISH);

    // "Mar  6 06:31:31 host program[pid]: message"  (Alpine/busybox adds "auth.info" before the program)
    private static final Pattern HEADER = Pattern.compile(
            "^([A-Z][a-z]{2})\\s+(\\d{1,2})\\s+(\\d{2}:\\d{2}:\\d{2})\\s+\\S+\\s+(?:[a-z0-9]+\\.[a-z]+\\s+)?([^\\s:\\[]+)(?:\\[\\d+])?:\\s+(.*)$");
    // Newer Ubuntu/Debian: "2025-12-29T05:07:42.123456+00:00 host program[pid]: message"
    private static final Pattern ISO_HEADER = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T[\\d:.]+(?:Z|[+-]\\d{2}:?\\d{2})?)\\s+\\S+\\s+([^\\s:\\[]+)(?:\\[\\d+])?:\\s+(.*)$");
    private static final Pattern FAILED = Pattern.compile("Failed password for (invalid user )?(\\S+) from (\\S+) port \\d+");
    private static final Pattern INVALID = Pattern.compile("Invalid user (\\S*) from (\\S+)");
    private static final Pattern ACCEPTED = Pattern.compile("Accepted (\\w+) for (\\S+) from (\\S+) port \\d+");
    private static final Pattern NEW_USER = Pattern.compile("new user: name=([^,\\s]+)");
    private static final Pattern GROUP_ADD = Pattern.compile("add '([^']+)' to (?:shadow )?group '([^']+)'");
    private static final Pattern SUDO = Pattern.compile("^(\\S+)\\s*:\\s.*COMMAND=(.*)$");

    public List<LogEvent> parse(Path file, int year) throws IOException {
        List<LogEvent> events = new ArrayList<>();
        String src = file.getFileName().toString();
        for (String line : Files.readAllLines(file, StandardCharsets.ISO_8859_1)) {
            LocalDateTime t;
            String program, msg;
            Matcher h = HEADER.matcher(line);
            Matcher iso = ISO_HEADER.matcher(line);
            try {
                if (h.matches()) {
                    t = LocalDateTime.parse(year + " " + h.group(1) + " " + h.group(2) + " " + h.group(3), TIME);
                    program = h.group(4);
                    msg = h.group(5);
                } else if (iso.matches()) {
                    t = isoTime(iso.group(1));
                    program = iso.group(2);
                    msg = iso.group(3);
                } else {
                    continue;
                }
            } catch (DateTimeParseException e) {
                continue;
            }
            Matcher m;
            if (program.startsWith("sshd")) {
                if ((m = FAILED.matcher(msg)).find()) {
                    events.add(new LogEvent(t, Type.FAILED_PASSWORD, m.group(2), m.group(3),
                            m.group(1) != null ? "invalid user" : "", src));
                } else if ((m = INVALID.matcher(msg)).find()) {
                    events.add(new LogEvent(t, Type.INVALID_USER, m.group(1), m.group(2), "", src));
                } else if ((m = ACCEPTED.matcher(msg)).find()) {
                    events.add(new LogEvent(t, Type.LOGIN_SUCCESS, m.group(2), m.group(3), m.group(1), src));
                }
            } else if (program.equals("useradd") && (m = NEW_USER.matcher(msg)).find()) {
                events.add(new LogEvent(t, Type.USER_CREATED, m.group(1), null, "", src));
            } else if ((program.equals("usermod") || program.equals("gpasswd")) && (m = GROUP_ADD.matcher(msg)).find()) {
                events.add(new LogEvent(t, Type.GROUP_ADDED, m.group(1), null, "group=" + m.group(2), src));
            } else if (program.equals("sudo") && (m = SUDO.matcher(msg)).find()) {
                events.add(new LogEvent(t, Type.SUDO_COMMAND, m.group(1), null, "command=" + m.group(2).trim(), src));
            }
        }
        return events;
    }

    /** ISO timestamps carry their own year and offset; convert to UTC so they line up with wtmp. */
    private static LocalDateTime isoTime(String s) {
        try {
            return OffsetDateTime.parse(s).withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime();
        } catch (DateTimeParseException e) {
            return LocalDateTime.parse(s);
        }
    }
}
