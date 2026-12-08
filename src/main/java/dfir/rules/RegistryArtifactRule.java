package dfir.rules;

import java.util.*;
import java.util.regex.Pattern;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** NTUSER.DAT artefacts: Run/RunOnce autostart values, TypedPaths, RecentDocs and UserAssist. Each is listed, risky ones are flagged. */
public class RegistryArtifactRule implements Rule {
    private static final Pattern RISKY_AUTOSTART = Pattern.compile(
            "(?i)\\\\appdata\\\\|\\\\temp\\\\|\\\\users\\\\public\\\\|\\\\programdata\\\\|powershell|cmd(\\.exe)?\\s*/c|wscript|cscript|mshta|rundll32|regsvr32|\\s-enc|https?://");
    private static final Pattern NETWORK_PATH = Pattern.compile("^\\\\\\\\[^\\\\]+\\\\[^\\\\]+|(?i)\\\\\\\\[^\\\\]+\\\\[a-z]\\$");
    private static final int SHOWN = 8;

    @Override public String name() { return "registry-artefacts"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : events) {
            String artefact = e.attr("artefact");
            if (artefact.isEmpty()) continue;
            if (e.type() != Type.REGISTRY_ARTIFACT && !(e.type() == Type.PROGRAM_RUN && artefact.equals("UserAssist"))) continue;
            groups.computeIfAbsent(e.user() + "|" + artefact, k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : groups.entrySet()) {
            String[] key = g.getKey().split("\\|", 2);
            String user = key[0], artefact = key[1];
            List<LogEvent> l = new ArrayList<>(g.getValue());
            l.sort(Comparator.comparing(LogEvent::time));
            switch (artefact) {
                case "Run":
                case "RunOnce":
                    out.add(autostart(user, artefact, l));
                    break;
                case "TypedPaths":
                    out.add(typedPaths(user, l));
                    break;
                case "RecentDocs":
                    out.add(listing(Severity.INFO, "RecentDocs entries for " + user + ": " + l.size(), l,
                            "Document names the shell recorded as recently used (regipy's RecentDocs plugin is marked unvalidated). "
                                    + "A name here does not prove the user opened or read the file, and the time is the registry key's last write. Confidence: low.",
                            false));
                    break;
                case "UserAssist":
                    out.add(userAssist(user, l));
                    break;
                default:
                    out.add(listing(Severity.INFO, artefact + " entries for " + user + ": " + l.size(), l, "Confidence: medium.", false));
                    break;
            }
        }
        return out;
    }

    private Finding autostart(String user, String artefact, List<LogEvent> l) {
        long risky = l.stream().filter(e -> RISKY_AUTOSTART.matcher(e.attr("value")).find()).count();
        String caution = "A " + artefact + " value means a program is configured to start at logon; it does not prove it ran. "
                + "The time is the registry key's last write, not when the individual value was added.";
        return listing(risky > 0 ? Severity.MEDIUM : Severity.INFO,
                artefact + " autostart entries for " + user + ": " + l.size() + (risky > 0 ? " (" + risky + " in risky locations or launchers)" : ""),
                l, caution + (risky > 0 ? " Flagged: user-writable folders, script hosts, encoded commands or URLs. Confidence: medium." : " Confidence: medium."), true);
    }

    private Finding typedPaths(String user, List<LogEvent> l) {
        long net = l.stream().filter(e -> NETWORK_PATH.matcher(e.attr("value")).find()).count();
        return listing(net > 0 ? Severity.MEDIUM : Severity.INFO,
                "TypedPaths for " + user + ": " + l.size() + (net > 0 ? " (" + net + " network or admin-share path(s))" : ""), l,
                "Paths this user typed into the Explorer address bar: shows intent to browse them, not what was opened or copied. "
                        + "Time is the key's last write. Confidence: medium.", false);
    }

    private Finding userAssist(String user, List<LogEvent> l) {
        StringBuilder d = new StringBuilder(l.size() + " program launch record(s). Most recent: ");
        for (int i = l.size() - 1, shown = 0; i >= 0 && shown < SHOWN; i--, shown++) {
            if (shown > 0) d.append("; ");
            d.append(l.get(i).time()).append(" ").append(l.get(i).attr("path")).append(" (run count ").append(l.get(i).attr("run_counter")).append(")");
        }
        d.append(". UserAssist records programs this user started from the Windows shell, with a last-run time and counter. Confidence: medium.");
        return new Finding(Severity.INFO, name(), "UserAssist programs for " + user + ": " + l.size(), d.toString(), cap(l));
    }

    private Finding listing(Severity sev, String title, List<LogEvent> l, String caution, boolean valueWithName) {
        StringBuilder d = new StringBuilder();
        for (int i = 0; i < Math.min(l.size(), SHOWN); i++) {
            if (i > 0) d.append("; ");
            LogEvent e = l.get(i);
            d.append(valueWithName ? e.attr("value_name") + " = " + e.attr("value") : e.attr("value"));
        }
        if (l.size() > SHOWN) d.append("; and ").append(l.size() - SHOWN).append(" more");
        return new Finding(sev, name(), title, d + ". " + caution + " Key last write: " + l.get(0).time() + ".", cap(l));
    }

    private static List<LogEvent> cap(List<LogEvent> l) { return new ArrayList<>(l.subList(0, Math.min(l.size(), 200))); }
}
