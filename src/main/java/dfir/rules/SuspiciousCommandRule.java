package dfir.rules;

import java.util.*;
import java.util.regex.Pattern;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** Flags risky commands from shell history and sudo logs: scanning, remote script execution, exfiltration, cover-up. */
public class SuspiciousCommandRule implements Rule {

    private enum Category {
        NETWORK_SCAN("Network scanning", Severity.MEDIUM,
                "\\b(nmap|masscan|zmap)\\b|\\bnc(at)?\\b[^|;]*\\s-[a-z]*z"),
        REMOTE_SCRIPT_EXEC("Remote script downloaded and run", Severity.HIGH,
                "\\b(ba|z|da)?sh\\s+<\\(\\s*(wget|curl)\\b|\\b(wget|curl)\\b[^|;]*\\|\\s*(sudo\\s+)?(ba|z|da)?sh\\b"),
        EXFILTRATION("Data upload / exfiltration", Severity.HIGH,
                "--post-file|--post-data|\\bcurl\\b[^|;]*(\\s-d\\s*@|--data(-binary|-raw)?[ =]@|\\s-F\\s*\\S*=@|--upload-file|\\s-T\\s)"
                        + "|\\bscp\\b[^|;]*\\s\\S+@\\S+:"),
        ANTI_FORENSICS("Evidence removal / cover-up", Severity.HIGH,
                "\\bshred\\b|history\\s+-c|unset\\s+HISTFILE|HISTFILE=/dev/null|\\brm\\b[^|;]*(/var/log|_history)"
                        + "|>\\s*\\S*_history|\\bchattr\\b|\\btruncate\\b[^|;]*/var/log"),
        CREDENTIAL_ACCESS("Credential files read", Severity.MEDIUM,
                "/etc/shadow|id_rsa|\\.aws/credentials|\\.kube/config|\\.git-credentials"),
        POWERSHELL_ABUSE("Suspicious PowerShell", Severity.HIGH,
                "\\s-(enc|encodedcommand|e)\\s+[A-Za-z0-9+/=]{20,}|frombase64string|\\b(iex|invoke-expression)\\b|downloadstring|downloadfile"
                        + "|invoke-webrequest|\\biwr\\b|net\\.webclient|start-bitstransfer|amsiutils|amsiinitfailed"
                        + "|-nop\\b.*-w(indowstyle)?\\s+hidden|invoke-mimikatz|reflection\\.assembly"),
        WINDOWS_CREDENTIAL_THEFT("Credential or directory-database tooling", Severity.HIGH,
                "ntdsutil|ntds\\.dit|vssadmin(\\.exe)?\\s+(create|list)\\s+shadows?|reg(\\.exe)?\\s+save\\s+hklm\\\\(sam|system|security)|secretsdump|mimikatz|sekurlsa"
                        + "|procdump[^|;]*lsass|comsvcs\\.dll[^|;]*minidump|diskshadow|esentutl[^|;]*ntds|wmic[^|;]*shadowcopy"),
        LOLBIN_DOWNLOAD("Download through built-in Windows tools", Severity.HIGH,
                "certutil(\\.exe)?[^|;]*-urlcache|bitsadmin[^|;]*/transfer|mshta(\\.exe)?\\s+(https?:|vbscript|javascript)|regsvr32[^|;]*/i:https?"),
        DISCOVERY("System or domain discovery commands", Severity.INFO,
                "\\bwhoami(\\.exe)?\\b|\\bnet1?(\\.exe)?\\s+(user|group|localgroup|accounts|view|share)\\b|\\bnltest\\b|\\bdsquery\\b|ipconfig(\\.exe)?\\s+/all|\\bsysteminfo\\b|\\bquser\\b"),
        DOWNLOAD("File downloaded from the internet", Severity.INFO,
                "\\b(wget|curl)\\b[^|;]*https?://");

        final String label;
        final Severity severity;
        final Pattern pattern;

        Category(String label, Severity severity, String regex) {
            this.label = label;
            this.severity = severity;
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        }
    }

    @Override public String name() { return "suspicious-commands"; }

    /** Labels of the non-informational categories a command line matches (used by the correlation rule). */
    public static List<String> riskyLabels(String command) {
        List<String> labels = new ArrayList<>();
        if (command == null || command.isBlank()) return labels;
        for (Category c : Category.values())
            if (c.severity != Severity.INFO && c != Category.DOWNLOAD && c.pattern.matcher(command).find()) labels.add(c.label);
        return labels;
    }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELL_COMMAND && e.type() != Type.SUDO_COMMAND && e.type() != Type.SCRIPT_BLOCK && e.type() != Type.PROCESS_CREATED) continue;
            String cmd = commandOf(e);
            if (cmd.isEmpty()) continue;
            boolean matched = false;
            for (Category c : Category.values()) {
                if (c == Category.DOWNLOAD) continue;
                if (c.pattern.matcher(cmd).find()) {
                    groups.computeIfAbsent(c.ordinal() + "|" + e.user(), k -> new ArrayList<>()).add(e);
                    matched = true;
                }
            }
            if (!matched && Category.DOWNLOAD.pattern.matcher(cmd).find())
                groups.computeIfAbsent(Category.DOWNLOAD.ordinal() + "|" + e.user(), k -> new ArrayList<>()).add(e);
        }

        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : groups.entrySet()) {
            String[] key = g.getKey().split("\\|", 2);
            Category c = Category.values()[Integer.parseInt(key[0])];
            List<LogEvent> list = g.getValue();
            StringBuilder d = new StringBuilder(list.size() + " command(s): ");
            for (int i = 0; i < Math.min(3, list.size()); i++) {
                if (i > 0) d.append("  |  ");
                d.append(commandOf(list.get(i)));
            }
            if (list.size() > 3) d.append("  |  and ").append(list.size() - 3).append(" more");
            boolean noStamps = list.stream().anyMatch(e -> "file modified time".equals(e.attr("time_basis")));
            if (noStamps) d.append(". Note: this shell history has no timestamps, so the time shown is the history"
                    + " file's last-modified time; command order is preserved.");
            boolean discovery = c == Category.DISCOVERY;
            out.add(new Finding(c.severity, name(), c.label + " by " + (key[1].isEmpty() ? "(unknown account)" : key[1]),
                    d + (discovery ? ". These commands are routine for administrators; seen together with other findings they can indicate reconnaissance." : ""),
                    list, discovery ? Finding.Confidence.LOW : Finding.Confidence.MEDIUM,
                    "The command line matches the pattern for: " + c.label.toLowerCase() + "."));
        }
        return out;
    }

    private static String commandOf(LogEvent e) {
        String c = e.attr("command");
        if (c.isEmpty() && e.detail() != null && e.detail().startsWith("command="))
            c = e.detail().substring("command=".length());
        return c.trim();
    }
}
