package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads the JSON that regipy produces for shellbags (usrclass_shellbag_plugin, ntuser_shellbag_plugin).
 * Each shellbag entry becomes a SHELLBAG_ENTRY event timed at the registry key's last_write. Every event keeps
 * the folder path, shell type, the registry path it came from, all four timestamps regipy provides, and (when
 * the JSON was made by Sherlock) the original hive path and hash and the extractor version.
 * A shellbag shows Explorer folder navigation or a namespace reference; it does not show that a file was opened,
 * copied, executed or exfiltrated.
 */
public class ShellbagParser {

    /** For a shellbag JSON that was scanned directly: the owner is taken from the file name (admin_shellbags.json). */
    public List<LogEvent> parse(Path file) throws IOException {
        String owner = file.getFileName().toString().replaceAll("(?i)[_.-]*shellbags?.*$", "");
        return parse(file, owner.isEmpty() ? "unknown" : owner, Map.of());
    }

    /** @param provenance extra attributes copied onto every event (hive_path, hive_sha256, extractor ...) */
    public List<LogEvent> parse(Path file, String owner, Map<String, String> provenance) throws IOException {
        String text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        Object root;
        try {
            root = MiniJson.parse(text);
        } catch (RuntimeException e) {
            throw new IOException("Not valid JSON: " + e.getMessage());
        }
        String name = file.getFileName().toString();
        List<LogEvent> out = new ArrayList<>();
        if (root instanceof Map) {
            boolean any = false;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) root).entrySet()) {
                String key = String.valueOf(e.getKey());
                if (key.toLowerCase().contains("shellbag")) {
                    any = true;
                    walk(e.getValue(), owner, name, out, key, provenance);
                }
            }
            if (!any) walk(root, owner, name, out, "", provenance);   // a bare list or unknown layout
        } else {
            walk(root, owner, name, out, "", provenance);
        }
        return out;
    }

    /** Parses one plugin's output (used for the shellbag plugin inside an NTUSER extraction). */
    public List<LogEvent> parseNode(Object pluginValue, String owner, String source, String plugin, Map<String, String> provenance) {
        List<LogEvent> out = new ArrayList<>();
        walk(pluginValue, owner, source, out, plugin, provenance);
        return out;
    }

    private void walk(Object node, String owner, String source, List<LogEvent> out, String plugin, Map<String, String> prov) {
        if (node instanceof List) {
            for (Object o : (List<?>) node) walk(o, owner, source, out, plugin, prov);
        } else if (node instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) node;
            Object path = m.get("path");
            if (path instanceof String) {
                LocalDateTime t = firstTime(m, "last_write", "modification_time", "creation_time");
                if (t != null) {
                    Map<String, String> attrs = new LinkedHashMap<>();
                    attrs.put("path", (String) path);
                    attrs.put("shell_type", str(m.get("shell_type")));
                    attrs.put("created", str(m.get("creation_time")));
                    attrs.put("accessed", str(m.get("access_time")));
                    attrs.put("modified", str(m.get("modification_time")));
                    attrs.put("last_write", str(m.get("last_write")));
                    attrs.put("reg_path", str(m.get("reg_path")));
                    attrs.put("full_path", str(m.get("full path")));
                    attrs.put("location_description", str(m.get("location description")));
                    attrs.put("plugin", plugin);
                    attrs.put("confidence", "low");   // navigation/namespace reference, not proof of file activity
                    attrs.putAll(prov);
                    String shell = attrs.get("shell_type");
                    out.add(new LogEvent(t, Type.SHELLBAG_ENTRY, owner, null,
                            (shell.isEmpty() ? "" : "[" + shell + "] ") + path, source, attrs));
                }
            }
            for (Object child : m.values()) if (child instanceof Map || child instanceof List) walk(child, owner, source, out, plugin, prov);
        }
    }

    private static String str(Object o) {
        if (o instanceof Double && (Double) o == Math.rint((Double) o)) return String.valueOf(((Double) o).longValue());
        return o == null ? "" : String.valueOf(o);
    }

    private static LocalDateTime firstTime(Map<?, ?> m, String... keys) {
        for (String k : keys) {
            LocalDateTime t = parseTime(str(m.get(k)));
            if (t != null) return t;
        }
        return null;
    }

    /** Accepts "2025-09-03T07:08:55.123+00:00", "...Z", or a time with no offset (assumed UTC). */
    static LocalDateTime parseTime(String s) {
        if (s == null || s.isEmpty()) return null;
        try {
            return OffsetDateTime.parse(s).withOffsetSameInstant(ZoneOffset.UTC).toLocalDateTime().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        } catch (DateTimeParseException e) {
            try { return LocalDateTime.parse(s.replace(' ', 'T')).truncatedTo(java.time.temporal.ChronoUnit.MILLIS); }
            catch (DateTimeParseException e2) { return null; }
        }
    }
}
