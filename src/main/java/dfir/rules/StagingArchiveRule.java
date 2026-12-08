package dfir.rules;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** A folder "X" and an archive "X.zip" side by side, created minutes apart: collect, then compress. */
public class StagingArchiveRule implements Rule {
    private static final List<String> ARCHIVE_EXT = List.of(".zip", ".rar", ".7z", ".tar", ".gz");
    private final long maxMinutesApart;

    public StagingArchiveRule() { this(30); }
    public StagingArchiveRule(long maxMinutesApart) { this.maxMinutesApart = maxMinutesApart; }

    @Override public String name() { return "staging-archive"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, LogEvent> byKey = new HashMap<>();
        for (LogEvent e : events)
            if (e.type() == Type.SHELLBAG_ENTRY)
                byKey.put(e.user() + "|" + e.attr("path").toLowerCase(), e);

        List<Finding> out = new ArrayList<>();
        for (LogEvent arch : events) {
            if (arch.type() != Type.SHELLBAG_ENTRY) continue;
            String path = arch.attr("path");
            String lower = path.toLowerCase();
            String ext = ARCHIVE_EXT.stream().filter(lower::endsWith).findFirst().orElse(null);
            if (ext == null) continue;
            String folderPath = path.substring(0, path.length() - ext.length());
            LogEvent folder = byKey.get(arch.user() + "|" + folderPath.toLowerCase());
            if (folder == null) continue;
            LocalDateTime fc = created(folder), ac = created(arch);
            if (Math.abs(Duration.between(fc, ac).toMinutes()) > maxMinutesApart) continue;
            out.add(new Finding(Severity.HIGH, name(), "Folder and same-named archive appear together in shellbags for " + arch.user(),
                    "Folder '" + folderPath + "' (created " + fc + ") and archive '" + path + "' (created " + ac
                            + ") sit side by side, created within " + maxMinutesApart
                            + " minutes. This is the pattern of collecting files and compressing them, but shellbags alone do not prove files were copied"
                            + " into it or sent anywhere. Confidence: low to medium.",
                    List.of(folder, arch)));
        }
        return out;
    }

    private static LocalDateTime created(LogEvent e) {
        LocalDateTime t = dfir.ShellbagTime.parse(e.attr("created"));
        return t != null ? t : e.time();
    }
}
