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

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.SHELL_COMMAND && e.type() != Type.SUDO_COMMAND && e.type() != Type.SCRIPT_BLOCK) continue;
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
            out.add(new Finding(c.severity, name(), c.label + " by " + key[1], d.toString(), list));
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
