package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads /etc/shadow, but only records accounts that cannot log in with a password: '*' (no password,
 * key-only) or a '!' prefix (locked). Password hashes are never copied anywhere.
 */
public class ShadowParser {

    public List<LogEvent> parse(Path file) throws IOException {
        List<LogEvent> out = new ArrayList<>();
        String src = file.getFileName().toString();
        for (String line : Files.readAllLines(file, StandardCharsets.ISO_8859_1)) {
            String[] f = line.split(":", -1);
            if (f.length < 2 || f[0].isEmpty()) continue;
            String pw = f[1];
            String state;
            if (pw.equals("*")) state = "no-password";
            else if (pw.startsWith("!")) state = "locked";
            else continue;
            LocalDateTime t = LocalDateTime.of(1970, 1, 1, 0, 0);
            if (f.length > 2 && f[2].matches("\\d+"))
                t = LocalDate.ofEpochDay(Long.parseLong(f[2])).atStartOfDay();
            Map<String, String> attrs = new LinkedHashMap<>();
            attrs.put("state", state);
            out.add(new LogEvent(t, Type.ACCOUNT_STATE, f[0], null,
                    "shadow entry is " + (state.equals("no-password") ? "'*' (no password, key-only)" : "locked ('!')"),
                    src, attrs));
        }
        return out;
    }
}
