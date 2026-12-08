package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** Folders whose names suggest credentials, VPN configs or other secrets, and when they were browsed. */
public class SensitiveFolderRule implements Rule {
    private static final List<String> KEYWORDS = List.of("password", "passwd", "masterpass", "credential", "vpn",
            "secret", "private key", "id_rsa", ".ssh", "keepass", "vault", "wallet", "confidential");

    @Override public String name() { return "sensitive-folders"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> byUser = new TreeMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELLBAG_ENTRY) continue;
            String p = e.attr("path").toLowerCase();
            if (KEYWORDS.stream().anyMatch(p::contains))
                byUser.computeIfAbsent(e.user(), k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> entry : byUser.entrySet()) {
            List<LogEvent> list = entry.getValue();
            StringBuilder d = new StringBuilder("Folder names that look sensitive: ");
            for (int i = 0; i < Math.min(list.size(), 6); i++) {
                if (i > 0) d.append("; ");
                d.append(list.get(i).attr("path")).append(" (last write ").append(list.get(i).time()).append(")");
            }
            if (list.size() > 6) d.append("; and ").append(list.size() - 6).append(" more");
            out.add(new Finding(Severity.MEDIUM, name(),
                    list.size() + " sensitive-looking folder name(s) appear in shellbags for " + entry.getKey(), d + ". These are folder-navigation or namespace records; they do not show that any file inside was opened or copied. Confidence: low.", list));
        }
        return out;
    }
}
