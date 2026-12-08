package dfir.rules;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Explorer unpacks a zip it opens into ...\Temp\Temp<N>_<archive>\ and records that path as a shellbag.
 * So these entries show what a user looked at inside an archive, even after the archive is deleted.
 */
public class ArchiveBrowsingRule implements Rule {
    private static final Pattern TEMP = Pattern.compile(
            "(?i)\\\\Temp\\d*_([^\\\\]+\\.(?:zip|rar|7z|tar|gz))(?:\\\\(.*))?$");
    private static final Pattern RISKY = Pattern.compile("(?i)\\.(exe|dll|ps1|bat|cmd|msi|zip|rar|7z)$");

    @Override public String name() { return "archive-browsing"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> byArchive = new TreeMap<>();
        Map<String, Set<String>> inside = new HashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELLBAG_ENTRY) continue;
            Matcher m = TEMP.matcher(e.attr("path"));
            if (!m.find()) continue;
            String key = e.user() + "|" + m.group(1);
            byArchive.computeIfAbsent(key, k -> new ArrayList<>()).add(e);
            if (m.group(2) != null) inside.computeIfAbsent(key, k -> new LinkedHashSet<>()).add(m.group(2));
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> entry : byArchive.entrySet()) {
            String[] key = entry.getKey().split("\\|", 2);
            Set<String> items = inside.getOrDefault(entry.getKey(), Set.of());
            boolean risky = items.stream().anyMatch(s -> RISKY.matcher(s).find());
            LogEvent first = entry.getValue().get(0);
            out.add(new Finding(risky ? Severity.MEDIUM : Severity.INFO, name(),
                    "Archive referenced in shellbags for " + key[0] + ": " + key[1],
                    "First seen " + first.time() + ". Windows creates a Temp<N>_ folder like this when an archive is opened in Explorer."
                            + (items.isEmpty() ? "" : " Items recorded inside: " + String.join("; ", items) + ".")
                            + " This shows the archive was browsed; it does not show that anything inside was extracted, run or copied."
                            + " Confidence: medium that it was opened, low for anything further.",
                    entry.getValue()));
        }
        return out;
    }
}
