package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** Documents with sensitive-sounding names that were opened or run (SmartScreen file activity). */
public class SensitiveFileAccessRule implements Rule {
    private static final List<String> KEYWORDS = List.of("confidential", "secret", "audit", "budget", "payroll",
            "salary", "password", "credential", "passport", "contract", "merger", "board of directors");
    private static final Set<String> DOC_EXT = Set.of("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "kdbx");

    @Override public String name() { return "sensitive-file-access"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<LogEvent> hits = new ArrayList<>();
        for (LogEvent e : FileEvents.earliestPerPath(events, Type.FILE_ACTIVITY)) {
            String p = FileEvents.path(e).toLowerCase();
            if (DOC_EXT.contains(FileEvents.ext(p)) && KEYWORDS.stream().anyMatch(p::contains)) hits.add(e);
        }
        if (hits.isEmpty()) return List.of();
        StringBuilder d = new StringBuilder("In order of first access: ");
        for (int i = 0; i < Math.min(hits.size(), 5); i++) {
            if (i > 0) d.append("; ");
            d.append(hits.get(i).time()).append(" ").append(FileEvents.path(hits.get(i)));
        }
        if (hits.size() > 5) d.append("; and ").append(hits.size() - 5).append(" more");
        return List.of(new Finding(Severity.MEDIUM, name(), hits.size() + " sensitive-looking document(s) opened", d.toString(), hits));
    }
}
