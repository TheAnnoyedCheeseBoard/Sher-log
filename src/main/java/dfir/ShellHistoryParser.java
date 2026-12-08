package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads .ash_history / .bash_history / .zsh_history. The owner is the name of the folder holding the file
 * (home/adminsvc/.ash_history -> adminsvc). Most shells store no timestamps, so commands get the history
 * file's last-modified time and keep their order; bash "#1700000000" timestamp lines are used when present.
 */
public class ShellHistoryParser {

    public List<LogEvent> parse(Path file) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        String user = parent == null || parent.getFileName() == null ? "unknown" : parent.getFileName().toString();
        LocalDateTime modified = LocalDateTime.ofInstant(Files.getLastModifiedTime(file).toInstant(), ZoneOffset.UTC);
        String src = file.getFileName().toString();

        List<LogEvent> out = new ArrayList<>();
        LocalDateTime pending = null;
        int seq = 0;
        for (String raw : Files.readAllLines(file, StandardCharsets.ISO_8859_1)) {
            String line = raw.trim();
            if (line.isEmpty()) continue;
            if (line.matches("#\\d{9,11}")) {
                pending = LocalDateTime.ofInstant(Instant.ofEpochSecond(Long.parseLong(line.substring(1))), ZoneOffset.UTC);
                continue;
            }
            Map<String, String> attrs = new LinkedHashMap<>();
            attrs.put("command", line);
            attrs.put("seq", String.valueOf(++seq));
            attrs.put("time_basis", pending != null ? "history timestamp" : "file modified time");
            out.add(new LogEvent(pending != null ? pending : modified, Type.SHELL_COMMAND, user, null,
                    "command=" + line, src, attrs));
            pending = null;
        }
        return out;
    }
}
