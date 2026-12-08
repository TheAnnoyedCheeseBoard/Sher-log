package dfir;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads MFTECmd CSV output for $MFT (file creation times) and $J, the USN journal (FileCreate records).
 * To keep memory small it only keeps files under \Users\ with an interesting extension (programs, shortcuts,
 * archives, documents). $J usually has no folder path, so PathResolver fills it in from the $MFT rows.
 */
public class NtfsCsvParser {
    static final Set<String> INTERESTING = Set.of("exe", "dll", "lnk", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js",
            "jse", "hta", "iso", "img", "rar", "zip", "7z", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx");
    private static final Pattern USER_IN_PATH = Pattern.compile("(?i)\\\\Users\\\\([^\\\\]+)(?:\\\\|$)");

    public List<LogEvent> parse(Path file) throws IOException {
        List<LogEvent> out = new ArrayList<>();
        String srcFile = file.getFileName().toString();
        try (CsvReader r = new CsvReader(file)) {
            String[] header = r.next();
            if (header == null) return out;
            CsvReader.Cols c = new CsvReader.Cols(header);
            boolean usn = c.has("updatereasons");
            if (!usn && !(c.has("parentpath") && c.has("filename")))
                throw new IOException("not an MFTECmd CSV for $MFT or $J");
            String[] row;
            while ((row = r.next()) != null) {
                if (row.length < 4) continue;
                String name, parent, timeText;
                if (usn) {
                    if (!c.get(row, "updatereasons").contains("FileCreate")) continue;
                    name = c.get(row, "name");
                    parent = normParent(c.get(row, "parentpath"));
                    timeText = c.get(row, "updatetimestamp");
                } else {
                    if (c.get(row, "isdirectory").equalsIgnoreCase("true")) continue;
                    name = c.get(row, "filename");
                    parent = normParent(c.get(row, "parentpath"));
                    timeText = c.get(row, "created0x10");
                }
                String ext = extOf(name);
                if (!INTERESTING.contains(ext)) continue;
                boolean havePath = !parent.isEmpty() || !usn;
                String path = havePath ? parent + "\\" + name : "";
                if (havePath && !USER_IN_PATH.matcher(path).find()) continue;   // only user profiles
                LocalDateTime t = ShellbagTime.parse(timeText);
                if (t == null) continue;
                Map<String, String> a = new LinkedHashMap<>();
                a.put("path", path);
                a.put("name", name);
                a.put("source", usn ? "usn" : "mft");
                a.put("key", c.get(row, "entrynumber") + "-" + c.get(row, "sequencenumber"));
                Matcher um = USER_IN_PATH.matcher(path);
                out.add(new LogEvent(t, Type.FILE_CREATED, um.find() ? um.group(1) : "", null,
                        (usn ? "[USN FileCreate] " : "[MFT created] ") + (path.isEmpty() ? name : path), srcFile, a));
            }
        }
        return out;
    }

    /** ".\Users\susan\Documents" -> "\Users\susan\Documents"; "." -> "". */
    private static String normParent(String p) {
        if (p == null) return "";
        p = p.trim();
        if (p.startsWith(".")) p = p.substring(1);
        return p.endsWith("\\") ? p.substring(0, p.length() - 1) : p;
    }

    private static String extOf(String name) {
        int i = name.lastIndexOf('.');
        return i < 0 ? "" : name.substring(i + 1).toLowerCase();
    }
}
