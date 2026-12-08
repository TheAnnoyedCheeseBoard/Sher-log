package dfir.rules;

import java.util.*;
import java.util.regex.Pattern;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Known dual-use or attacker tools seen in file activity (SmartScreen, $MFT, $J): file search, cloud sync,
 * secure delete, remote access, credential and network tools. Separates the setup file from the tool itself.
 */
public class ToolUsageRule implements Rule {

    private enum Tool {
        SEARCH("File-search tool (finds files to steal quickly)", Severity.MEDIUM, "(^|\\\\)everything(\\.x64|\\.x86)?\\.exe$"),
        CLOUD("Cloud sync / exfiltration tool", Severity.HIGH, "mega ?sync|megacmd|rclone"),
        SHREDDER("Secure-delete tool (makes data unrecoverable)", Severity.HIGH, "file[ _]?shredder|(^|\\\\)shredder\\.exe$|sdelete|bleachbit|(^|\\\\)eraser\\.exe$"),
        REMOTE("Remote-access tool", Severity.MEDIUM, "anydesk|teamviewer|rustdesk|ultraviewer|screenconnect|splashtop|ngrok"),
        OFFENSIVE("Credential / network attack tool", Severity.HIGH, "mimikatz|psexec|lazagne|rubeus|sharphound|bloodhound|procdump|masscan|(^|\\\\)nmap\\.exe$"),
        ARCHIVER("Archiver", Severity.INFO, "(^|\\\\)winrar[^\\\\]*\\.exe$|winrar-x\\d+|(^|\\\\)7z[^\\\\]*\\.exe$");

        final String label;
        final Severity severity;
        final Pattern pattern;

        Tool(String label, Severity severity, String regex) {
            this.label = label;
            this.severity = severity;
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        }
    }

    private static final Pattern SETUP = Pattern.compile("(?i)setup|install|winrar-x\\d+");

    @Override public String name() { return "tool-usage"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        // key = tool category + product keyword, so "MEGAsyncSetup64.exe" and "MEGAsync.exe" land together
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        Map<String, Tool> toolOf = new HashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.FILE_ACTIVITY && e.type() != Type.FILE_CREATED && e.type() != Type.PROGRAM_RUN) continue;
            String path = FileEvents.path(e);
            if (path.isEmpty() || !FileEvents.ext(path).equals("exe")) continue;
            for (Tool t : Tool.values()) {
                if (!t.pattern.matcher(path).find()) continue;
                String key = t.name() + "|" + family(FileEvents.name(path));
                groups.computeIfAbsent(key, k -> new ArrayList<>()).add(e);
                toolOf.put(key, t);
                break;
            }
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : groups.entrySet()) {
            Tool t = toolOf.get(g.getKey());
            List<LogEvent> l = g.getValue();
            LogEvent first = l.get(0);
            LogEvent firstRun = null;
            Set<String> paths = new LinkedHashSet<>();
            for (LogEvent e : l) {
                String p = FileEvents.path(e);
                paths.add(p);
                if (firstRun == null && !SETUP.matcher(FileEvents.name(p)).find()) firstRun = e;
            }
            StringBuilder d = new StringBuilder("First seen " + first.time() + " (" + FileEvents.path(first) + ").");
            if (firstRun != null) d.append(" First run of the tool itself: ").append(firstRun.time())
                    .append(" (").append(FileEvents.path(firstRun)).append(").");
            else d.append(" Only a setup/installer file was seen, not the tool running.");
            if (paths.size() > 1) d.append(" ").append(paths.size()).append(" different paths seen.");
            String product = g.getKey().substring(g.getKey().indexOf('|') + 1);
            out.add(new Finding(t.severity, name(), t.label + ": " + product, d.toString(),
                    new ArrayList<>(l.subList(0, Math.min(l.size(), 20)))));
        }
        return out;
    }

    /** "MEGAsyncSetup64.exe" -> "megasync", "winrar-x64-701.exe" -> "winrar", "Everything.exe" -> "everything". */
    private static String family(String file) {
        String f = file.toLowerCase().replaceAll("\\.exe$", "");
        if (f.matches("file[-_ ]?shredder.*")) f = "shredder";
        f = f.replaceAll("(setup|installer|install).*$", "").replaceAll("[-_ .]*x?\\d+.*$", "").replaceAll("[-_ .]+$", "");
        return f.isEmpty() ? file.toLowerCase() : f;
    }
}
