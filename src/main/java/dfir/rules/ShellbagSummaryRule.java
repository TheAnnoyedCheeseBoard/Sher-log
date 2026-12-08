package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Makes every extracted shellbag record visible. Other rules only report entries that match a pattern, so
 * without this a hive full of shellbags could produce "0 findings" and look like nothing was extracted.
 * One INFO finding per user and hive: counts, the most recent entries, and the evidence limits.
 */
public class ShellbagSummaryRule implements Rule {
    private static final int SHOWN = 10;

    @Override public String name() { return "shellbag-summary"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELLBAG_ENTRY) continue;
            String hive = e.attr("hive_path").isEmpty() ? e.source() : e.attr("hive_path");
            groups.computeIfAbsent(e.user() + "|" + hive + "|" + e.attr("plugin"), k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : groups.entrySet()) {
            String[] key = g.getKey().split("\\|", 3);
            List<LogEvent> l = new ArrayList<>(g.getValue());
            l.sort(Comparator.comparing(LogEvent::time));
            Map<String, Integer> types = new TreeMap<>();
            for (LogEvent e : l) types.merge(e.attr("shell_type").isEmpty() ? "unknown" : e.attr("shell_type"), 1, Integer::sum);
            StringBuilder d = new StringBuilder();
            d.append(l.size()).append(" shellbag record(s) from ").append(key[1]).append(" (").append(types).append("), key last-write times ")
             .append(l.get(0).time()).append(" to ").append(l.get(l.size() - 1).time()).append(". Most recent: ");
            for (int i = l.size() - 1, shown = 0; i >= 0 && shown < SHOWN; i--, shown++) {
                if (shown > 0) d.append("; ");
                d.append(l.get(i).time()).append(" ").append(l.get(i).attr("path"));
            }
            d.append(". Shellbags record Explorer folder navigation or namespace references; they do not by themselves show that a file was opened,"
                    + " copied, executed or exfiltrated. All records are in timeline/timeline.csv. Confidence: low as proof of file activity.");
            out.add(new Finding(Severity.INFO, name(), "Shellbag records for " + key[0] + ": " + l.size(), d.toString(), l));
        }
        return out;
    }
}
