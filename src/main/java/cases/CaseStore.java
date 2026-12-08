package cases;

import java.io.IOException;
import java.nio.file.*;
import java.time.Instant;
import java.util.regex.*;

/** Reads and writes case.json by hand, so the project needs no external libraries. */
final class CaseStore {
    private CaseStore() {}

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    private static String unesc(String s) {
        return s.replace("\\\"", "\"").replace("\\\\", "\\");
    }

    static String toJson(Investigation inv) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"caseId\": \"").append(esc(inv.caseId())).append("\",\n");
        sb.append("  \"name\": \"").append(esc(inv.name())).append("\",\n");
        sb.append("  \"status\": \"").append(esc(inv.status())).append("\",\n");
        sb.append("  \"created\": \"").append(inv.created()).append("\",\n");
        sb.append("  \"lastUpdated\": \"").append(inv.lastUpdated()).append("\",\n");
        sb.append("  \"findings\": ").append(inv.findings()).append(",\n");
        sb.append("  \"modules\": [");
        for (int i = 0; i < inv.modules().size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append("\"").append(esc(inv.modules().get(i))).append("\"");
        }
        sb.append("],\n  \"evidence\": [\n");
        for (int i = 0; i < inv.evidence().size(); i++) {
            Evidence e = inv.evidence().get(i);
            sb.append("    {\"path\": \"").append(esc(e.path()))
              .append("\", \"sha256\": \"").append(e.sha256())
              .append("\", \"size\": ").append(e.size())
              .append(", \"analysed\": ").append(e.analysed()).append("}");
            sb.append(i < inv.evidence().size() - 1 ? ",\n" : "\n");
        }
        sb.append("  ],\n  \"derived\": [\n");
        for (int i = 0; i < inv.derived().size(); i++) {
            DerivedEvidence d = inv.derived().get(i);
            sb.append("    {\"sourcePath\": \"").append(esc(d.sourcePath()))
              .append("\", \"sourceSha256\": \"").append(esc(d.sourceSha256()))
              .append("\", \"kind\": \"").append(esc(d.kind()))
              .append("\", \"derivedPath\": \"").append(esc(d.derivedPath()))
              .append("\", \"derivedSha256\": \"").append(esc(d.derivedSha256()))
              .append("\", \"tool\": \"").append(esc(d.tool()))
              .append("\", \"toolVersion\": \"").append(esc(d.toolVersion()))
              .append("\", \"processedAt\": \"").append(esc(d.processedAt()))
              .append("\", \"status\": \"").append(d.status().name())
              .append("\", \"note\": \"").append(esc(d.note())).append("\"}");
            sb.append(i < inv.derived().size() - 1 ? ",\n" : "\n");
        }
        sb.append("  ]\n}\n");
        return sb.toString();
    }

    private static String str(String json, String key) {
        Matcher m = Pattern.compile("\"" + key + "\": \"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
        if (!m.find()) throw new IllegalStateException("Missing field: " + key);
        return unesc(m.group(1));
    }

    static Investigation fromJson(String json) {
        Investigation inv = new Investigation(
                str(json, "caseId"), str(json, "name"), Instant.parse(str(json, "created")));
        inv.setLastUpdated(Instant.parse(str(json, "lastUpdated")));
        inv.setStatusQuiet(str(json, "status"));
        Matcher f = Pattern.compile("\"findings\": (\\d+)").matcher(json);
        if (f.find()) inv.setFindingsQuiet(Integer.parseInt(f.group(1)));

        Matcher mods = Pattern.compile("\"modules\": \\[(.*?)]").matcher(json);
        if (mods.find()) {
            Matcher each = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(mods.group(1));
            while (each.find()) inv.modules().add(unesc(each.group(1)));
        }
        Matcher ev = Pattern.compile(
                "\\{\"path\": \"((?:[^\"\\\\]|\\\\.)*)\", \"sha256\": \"(\\w*)\", "
              + "\"size\": (\\d+), \"analysed\": (true|false)}").matcher(json);
        while (ev.find()) {
            inv.evidence().add(new Evidence(unesc(ev.group(1)), ev.group(2),
                    Long.parseLong(ev.group(3)), Boolean.parseBoolean(ev.group(4))));
        }
        // derived evidence (absent in cases saved by older versions)
        try {
            Object root = dfir.MiniJson.parse(json);
            Object list = root instanceof java.util.Map ? ((java.util.Map<?, ?>) root).get("derived") : null;
            if (list instanceof java.util.List) {
                for (Object o : (java.util.List<?>) list) {
                    if (!(o instanceof java.util.Map)) continue;
                    java.util.Map<?, ?> m = (java.util.Map<?, ?>) o;
                    inv.derived().add(new DerivedEvidence(f(m, "sourcePath"), f(m, "sourceSha256"), f(m, "kind"),
                            f(m, "derivedPath"), f(m, "derivedSha256"), f(m, "tool"), f(m, "toolVersion"),
                            f(m, "processedAt"), DerivedEvidence.Status.valueOf(f(m, "status")), f(m, "note")));
                }
            }
        } catch (RuntimeException e) {
            throw new IllegalStateException("case.json has an unreadable derived-evidence section: " + e.getMessage(), e);
        }
        return inv;
    }

    private static String f(java.util.Map<?, ?> m, String key) {
        Object v = m.get(key);
        return v == null ? "" : String.valueOf(v);
    }

    static void write(Path file, Investigation inv) throws IOException {
        Files.writeString(file, toJson(inv));
    }

    static Investigation read(Path file) throws IOException {
        return fromJson(Files.readString(file));
    }
}