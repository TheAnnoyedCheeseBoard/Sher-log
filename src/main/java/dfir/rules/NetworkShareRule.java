package dfir.rules;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Network shares (\\host\share) that appear in a user's shellbags. A share is recognised only from an entry whose
 * shell type is a network location. A "\\" inside a path is not enough: regipy joins path parts with doubled
 * backslashes (for example D:\\Folder), which previously made local folders look like network shares.
 */
public class NetworkShareRule implements Rule {
    private static final Pattern UNC = Pattern.compile("\\\\\\\\([^\\\\]+)\\\\([^\\\\]+)");

    @Override public String name() { return "network-share-access"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, LogEvent> roots = new LinkedHashMap<>();       // user|share -> the network-location entry
        Map<String, String> shareName = new HashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELLBAG_ENTRY || !e.attr("shell_type").toLowerCase().contains("network")) continue;
            Matcher m = UNC.matcher(e.attr("path"));
            String share = m.find() ? "\\\\" + m.group(1) + "\\" + m.group(2) : lastPart(e.attr("path"));
            String key = e.user() + "|" + share;
            roots.putIfAbsent(key, e);
            shareName.put(key, share);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, LogEvent> r : roots.entrySet()) {
            LogEvent root = r.getValue();
            String rootPath = root.attr("path");
            List<LogEvent> list = new ArrayList<>(List.of(root));
            Set<String> folders = new LinkedHashSet<>();
            for (LogEvent e : events) {
                if (e == root || e.type() != Type.SHELLBAG_ENTRY || !Objects.equals(e.user(), root.user())) continue;
                String p = e.attr("path");
                if (p.startsWith(rootPath + "\\")) {
                    list.add(e);
                    folders.add(p.substring(rootPath.length() + 1));
                }
            }
            list.sort(Comparator.comparing(LogEvent::time));
            out.add(new Finding(Severity.MEDIUM, name(),
                    "Network share appears in shellbags for " + root.user() + ": " + shareName.get(r.getKey()),
                    "Explorer navigation to this share is recorded, first at " + list.get(0).time() + ", last at "
                            + list.get(list.size() - 1).time() + "."
                            + (folders.isEmpty() ? "" : " Folders recorded inside it: " + String.join("; ", folders) + ".")
                            + " Shellbags show folder navigation or namespace references, not that any file was opened, copied or taken."
                            + " Confidence: medium that the share was browsed; low for any data movement.", list));
        }
        return out;
    }

    private static String lastPart(String path) {
        int i = path.lastIndexOf('\\');
        return i < 0 ? path : path.substring(i + 1);
    }
}
