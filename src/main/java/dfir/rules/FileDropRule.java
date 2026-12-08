package dfir.rules;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Programs or shortcuts written to the Startup folder or straight into AppData\Local / Roaming. When they appear
 * together with a decoy document within seconds, and just after an archive was created, that is the pattern of an
 * archive exploit (for example WinRAR CVE-2025-8088, which abuses alternate data streams to write files outside
 * the extraction folder): the document is the decoy, the rest is the payload and its persistence.
 */
public class FileDropRule implements Rule {
    private static final Set<String> STARTUP_EXT = Set.of("lnk", "exe", "bat", "cmd", "vbs", "js", "jse", "ps1", "hta", "dll", "scr", "url");
    private static final Set<String> EXEC_EXT = Set.of("exe", "dll", "scr", "bat", "cmd", "vbs", "js", "jse", "ps1", "hta");
    private static final Set<String> DOC_EXT = Set.of("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx");
    private static final Set<String> ARCHIVE_EXT = Set.of("rar", "zip", "7z");
    private static final long CLUSTER_SECONDS = 10;
    private static final long ARCHIVE_WINDOW_MINUTES = 30;

    @Override public String name() { return "file-drops"; }

    private static boolean isStartup(String lowerPath) {
        return lowerPath.contains("\\start menu\\programs\\startup\\") && STARTUP_EXT.contains(FileEvents.ext(lowerPath));
    }

    private static boolean isProfileRootProgram(String lowerPath) {
        String parent = FileEvents.parent(lowerPath);
        return (parent.endsWith("\\appdata\\local") || parent.endsWith("\\appdata\\roaming"))
                && EXEC_EXT.contains(FileEvents.ext(lowerPath));
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<LogEvent> created = FileEvents.earliestPerPath(events, Type.FILE_CREATED);
        List<LogEvent> anchors = new ArrayList<>();
        for (LogEvent e : created) {
            String p = FileEvents.path(e).toLowerCase();
            if (isStartup(p) || isProfileRootProgram(p)) anchors.add(e);
        }
        List<Finding> out = new ArrayList<>();
        int i = 0;
        while (i < anchors.size()) {
            int j = i;
            LogEvent start = anchors.get(i);
            while (j + 1 < anchors.size()
                    && Duration.between(start.time(), anchors.get(j + 1).time()).getSeconds() <= CLUSTER_SECONDS) j++;
            List<LogEvent> cluster = new ArrayList<>(anchors.subList(i, j + 1));
            LocalDateTime from = start.time().minusSeconds(CLUSTER_SECONDS);
            LocalDateTime to = cluster.get(cluster.size() - 1).time().plusSeconds(CLUSTER_SECONDS);

            List<LogEvent> decoys = new ArrayList<>();
            LogEvent archive = null;
            for (LogEvent e : created) {
                String p = FileEvents.path(e).toLowerCase();
                String ext = FileEvents.ext(p);
                if (DOC_EXT.contains(ext) && !e.time().isBefore(from) && !e.time().isAfter(to)) decoys.add(e);
                if (ARCHIVE_EXT.contains(ext) && !e.time().isAfter(start.time())
                        && Duration.between(e.time(), start.time()).toMinutes() <= ARCHIVE_WINDOW_MINUTES
                        && (archive == null || e.time().isAfter(archive.time()))
                        && (e.user().isEmpty() || start.user().isEmpty() || e.user().equalsIgnoreCase(start.user())))
                    archive = e;
            }

            if (!decoys.isEmpty()) {
                StringBuilder d = new StringBuilder();
                if (archive != null) d.append("Archive ").append(FileEvents.path(archive)).append(" was created at ")
                        .append(archive.time()).append(". ");
                d.append("Around ").append(start.time()).append(" these were written within seconds of each other: decoy document(s) ");
                d.append(joinNames(decoys)).append("; dropped program(s)/shortcut(s) ").append(joinPaths(cluster)).append(". ");
                d.append("A document plus a program in AppData and a Startup shortcut, all created at once, matches an archive "
                        + "exploit such as WinRAR CVE-2025-8088: the document is the decoy, the rest is the payload and its persistence.");
                List<LogEvent> ev = new ArrayList<>();
                if (archive != null) ev.add(archive);
                ev.addAll(decoys);
                ev.addAll(cluster);
                out.add(new Finding(Severity.HIGH, name(), "Archive-style dropper: decoy document, program and Startup shortcut written together",
                        d.toString(), ev));
            } else {
                for (LogEvent a : cluster) {
                    boolean startup = isStartup(FileEvents.path(a).toLowerCase());
                    out.add(new Finding(startup ? Severity.HIGH : Severity.MEDIUM, name(),
                            (startup ? "File written to the Startup folder: " : "Program written straight into AppData: ")
                                    + FileEvents.name(FileEvents.path(a)),
                            FileEvents.path(a) + " was created at " + a.time() + "."
                                    + (startup ? " Startup-folder items run at every logon (MITRE T1547.001, T1547.009 for shortcuts)." : ""),
                            List.of(a)));
                }
            }
            i = j + 1;
        }
        return out;
    }

    private static String joinNames(List<LogEvent> l) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(l.size(), 3); i++) { if (i > 0) sb.append(", "); sb.append(FileEvents.name(FileEvents.path(l.get(i)))); }
        if (l.size() > 3) sb.append(" and ").append(l.size() - 3).append(" more");
        return sb.toString();
    }

    private static String joinPaths(List<LogEvent> l) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(l.size(), 4); i++) { if (i > 0) sb.append(", "); sb.append(FileEvents.path(l.get(i))); }
        return sb.toString();
    }
}
