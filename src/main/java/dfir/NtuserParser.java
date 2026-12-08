package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads the JSON regipy produced for an NTUSER.DAT: user_assist, ntuser_persistence (Run/RunOnce and related),
 * typed_paths, recentdocs and the NTUSER shellbag plugin. The shapes were checked against regipy 6.5.0 output
 * (recentdocs against its source, because no test hive contains RecentDocs data).
 * Timestamps are only the ones regipy provides: UserAssist has a per-entry last-run time; Run values, TypedPaths and
 * RecentDocs only have their registry KEY's last-write time, which is recorded as such (time_basis) and is not
 * the time an individual value was added. Entries with no timestamp at all are counted in {@link #warnings()}
 * and kept out of the timeline rather than given an invented time.
 */
public class NtuserParser {
    private final List<String> warnings = new ArrayList<>();

    public List<String> warnings() { return warnings; }

    public List<LogEvent> parse(Path json, String owner, Map<String, String> provenance) throws IOException {
        warnings.clear();
        Object root;
        try {
            root = MiniJson.parse(new String(Files.readAllBytes(json), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new IOException("Not valid JSON: " + e.getMessage());
        }
        if (!(root instanceof Map)) throw new IOException("unexpected regipy output (not a plugin dictionary)");
        String src = json.getFileName().toString();
        List<LogEvent> out = new ArrayList<>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) root).entrySet()) {
            String plugin = String.valueOf(e.getKey());
            Object v = e.getValue();
            if (v instanceof Map && ((Map<?, ?>) v).containsKey("error")) {
                warnings.add("plugin " + plugin + " failed: " + ((Map<?, ?>) v).get("error"));
                continue;
            }
            switch (plugin) {
                case "user_assist": userAssist(v, owner, src, plugin, provenance, out); break;
                case "ntuser_persistence": persistence(v, owner, src, plugin, provenance, out); break;
                case "typed_paths": typedPaths(v, owner, src, plugin, provenance, out); break;
                case "recentdocs": recentDocs(v, owner, src, plugin, provenance, out); break;
                default:
                    if (plugin.toLowerCase().contains("shellbag"))
                        out.addAll(new ShellbagParser().parseNode(v, owner, src, plugin, provenance));
                    break;
            }
        }
        return out;
    }

    private void userAssist(Object v, String owner, String src, String plugin, Map<String, String> prov, List<LogEvent> out) {
        int undated = 0;
        if (v instanceof List) for (Object o : (List<?>) v) {
            if (!(o instanceof Map)) continue;
            Map<?, ?> m = (Map<?, ?>) o;
            String name = str(m.get("name"));
            LocalDateTime t = ShellbagTime.parse(str(m.get("timestamp")));
            if (name.isEmpty()) continue;
            if (t == null) { undated++; continue; }
            Map<String, String> a = base("UserAssist", plugin, prov);
            a.put("path", name);
            a.put("value", name);
            a.put("run_counter", str(m.get("run_counter")));
            a.put("focus_count", str(m.get("focus_count")));
            a.put("time_basis", "per-entry timestamp (last execution recorded by UserAssist)");
            a.put("confidence", "medium");
            out.add(new LogEvent(t, Type.PROGRAM_RUN, owner, null,
                    "UserAssist: " + name + " (run count " + str(m.get("run_counter")) + ")", src, a));
        }
        if (undated > 0) warnings.add(undated + " UserAssist entr" + (undated == 1 ? "y has" : "ies have") + " no timestamp and " + (undated == 1 ? "was" : "were") + " not placed on the timeline");
    }

    private void persistence(Object v, String owner, String src, String plugin, Map<String, String> prov, List<LogEvent> out) {
        if (!(v instanceof Map)) return;
        int undated = 0;
        for (Map.Entry<?, ?> k : ((Map<?, ?>) v).entrySet()) {
            String keyPath = String.valueOf(k.getKey());
            if (!(k.getValue() instanceof Map)) continue;
            Map<?, ?> key = (Map<?, ?>) k.getValue();
            LocalDateTime t = ShellbagTime.parse(str(key.get("timestamp")));
            Object values = key.get("values");
            if (!(values instanceof List)) continue;
            for (Object o : (List<?>) values) {
                if (!(o instanceof Map)) continue;
                Map<?, ?> val = (Map<?, ?>) o;
                if (t == null) { undated++; continue; }
                Map<String, String> a = base(artefactOf(keyPath), plugin, prov);
                a.put("reg_path", keyPath);
                a.put("value_name", str(val.get("name")));
                a.put("value", str(val.get("value")));
                a.put("value_type", str(val.get("value_type")));
                a.put("time_basis", "registry key last write (not the time this value was added)");
                a.put("confidence", "medium");
                out.add(new LogEvent(t, Type.REGISTRY_ARTIFACT, owner, null,
                        "[" + a.get("artefact") + "] " + str(val.get("name")) + " = " + str(val.get("value")), src, a));
            }
        }
        if (undated > 0) warnings.add(undated + " autostart value(s) had no key timestamp and were not placed on the timeline");
    }

    private void typedPaths(Object v, String owner, String src, String plugin, Map<String, String> prov, List<LogEvent> out) {
        if (!(v instanceof Map)) return;
        Map<?, ?> m = (Map<?, ?>) v;
        LocalDateTime t = ShellbagTime.parse(str(m.get("last_write")));
        Object entries = m.get("entries");
        if (!(entries instanceof List)) return;
        int n = 0;
        for (Object o : (List<?>) entries) {
            if (!(o instanceof Map)) continue;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                n++;
                if (t == null) continue;
                Map<String, String> a = base("TypedPaths", plugin, prov);
                a.put("reg_path", "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths");
                a.put("value_name", String.valueOf(e.getKey()));
                a.put("value", str(e.getValue()));
                a.put("time_basis", "registry key last write (not the time this path was typed)");
                a.put("confidence", "medium");
                out.add(new LogEvent(t, Type.REGISTRY_ARTIFACT, owner, null, "[TypedPaths] " + str(e.getValue()), src, a));
            }
        }
        if (t == null && n > 0) warnings.add(n + " TypedPaths entr" + (n == 1 ? "y has" : "ies have") + " no key timestamp and " + (n == 1 ? "was" : "were") + " not placed on the timeline");
    }

    private void recentDocs(Object v, String owner, String src, String plugin, Map<String, String> prov, List<LogEvent> out) {
        if (!(v instanceof List)) return;
        int undated = 0;
        for (Object o : (List<?>) v) {
            if (!(o instanceof Map)) continue;
            Map<?, ?> key = (Map<?, ?>) o;
            LocalDateTime t = ShellbagTime.parse(str(key.get("last_write")));
            Object docs = key.get("documents");
            if (!(docs instanceof List)) continue;
            for (Object d : (List<?>) docs) {
                if (!(d instanceof Map)) continue;
                Map<?, ?> doc = (Map<?, ?>) d;
                if (t == null) { undated++; continue; }
                Map<String, String> a = base("RecentDocs", plugin, prov);
                a.put("reg_path", str(key.get("key_path")));
                a.put("value", str(doc.get("name")));
                a.put("extension", str(key.get("extension")));
                a.put("mru_index", str(doc.get("index")));
                a.put("time_basis", "registry key last write, shared by every entry under this key");
                a.put("confidence", "low (regipy marks the RecentDocs plugin unvalidated; a name here is not proof the file was opened)");
                out.add(new LogEvent(t, Type.REGISTRY_ARTIFACT, owner, null, "[RecentDocs] " + str(doc.get("name")), src, a));
            }
        }
        if (undated > 0) warnings.add(undated + " RecentDocs entr" + (undated == 1 ? "y has" : "ies have") + " no key timestamp and " + (undated == 1 ? "was" : "were") + " not placed on the timeline");
    }

    private static Map<String, String> base(String artefact, String plugin, Map<String, String> prov) {
        Map<String, String> a = new LinkedHashMap<>();
        a.put("artefact", artefact);
        a.put("plugin", plugin);
        a.putAll(prov);
        return a;
    }

    /** ...\CurrentVersion\Run -> "Run", ...\RunOnce / RunOnceEx / RunOnce\Setup -> "RunOnce", anything else -> last key name. */
    static String artefactOf(String keyPath) {
        String p = keyPath.toLowerCase();
        if (p.contains("\\runonce")) return "RunOnce";
        if (p.endsWith("\\run") || p.endsWith("\\policies\\explorer\\run")) return "Run";
        int i = keyPath.lastIndexOf('\\');
        return i < 0 ? keyPath : keyPath.substring(i + 1);
    }

    private static String str(Object o) {
        if (o instanceof Double && (Double) o == Math.rint((Double) o)) return String.valueOf(((Double) o).longValue());
        return o == null ? "" : String.valueOf(o);
    }
}
