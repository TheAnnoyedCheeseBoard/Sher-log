package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** Web access-log attacks: attack-pattern requests, forced browsing (floods of 404/403), login hammering. */
public class WebRequestRule implements Rule {
    private final int scanThreshold, highScanThreshold, loginThreshold;

    public WebRequestRule() { this(50, 200, 20); }

    public WebRequestRule(int scanThreshold, int highScanThreshold, int loginThreshold) {
        this.scanThreshold = scanThreshold;
        this.highScanThreshold = highScanThreshold;
        this.loginThreshold = loginThreshold;
    }

    @Override public String name() { return "web-requests"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> attacks = new TreeMap<>(), errors = new TreeMap<>(), logins = new TreeMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.WEB_REQUEST || e.ip() == null) continue;
            if (!e.attr("attack").isEmpty()) attacks.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
            int status = parseStatus(e.attr("status"));
            if (status == 404 || status == 403 || status == 401 || status == 400)
                errors.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
            if (!e.attr("loginpost").isEmpty()) logins.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();

        for (Map.Entry<String, List<LogEvent>> g : attacks.entrySet()) {
            List<LogEvent> l = g.getValue();
            Map<String, Integer> kinds = new TreeMap<>();
            int answered = 0;
            for (LogEvent e : l) {
                kinds.merge(e.attr("attack"), 1, Integer::sum);
                if (parseStatus(e.attr("status")) == 200) answered++;
            }
            String ex = l.get(0).attr("method") + " " + l.get(0).attr("path");
            out.add(new Finding(Severity.HIGH, name(), "Web attack patterns from " + g.getKey(),
                    l.size() + " request(s): " + kinds + ". First at " + l.get(0).time() + ": " + ex + "."
                            + (answered > 0 ? " " + answered + " were answered with HTTP 200, so check whether any succeeded." : ""),
                    cap(l)));
        }
        for (Map.Entry<String, List<LogEvent>> g : errors.entrySet()) {
            List<LogEvent> l = g.getValue();
            if (l.size() < scanThreshold) continue;
            Set<String> paths = new HashSet<>();
            for (LogEvent e : l) paths.add(e.attr("path"));
            out.add(new Finding(l.size() >= highScanThreshold ? Severity.HIGH : Severity.MEDIUM, name(),
                    "Forced browsing / scanning from " + g.getKey(),
                    l.size() + " error responses (400/401/403/404) for " + paths.size() + " different paths between "
                            + l.get(0).time() + " and " + l.get(l.size() - 1).time() + ".", cap(l)));
        }
        for (Map.Entry<String, List<LogEvent>> g : logins.entrySet()) {
            List<LogEvent> l = g.getValue();
            if (l.size() < loginThreshold) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Possible login brute force against the website from " + g.getKey(),
                    l.size() + " POST requests to login-style paths between " + l.get(0).time() + " and "
                            + l.get(l.size() - 1).time() + ".", cap(l)));
        }
        return out;
    }

    private static int parseStatus(String s) {
        try { return Integer.parseInt(s); } catch (NumberFormatException e) { return 0; }
    }

    private static List<LogEvent> cap(List<LogEvent> l) { return new ArrayList<>(l.subList(0, Math.min(l.size(), 50))); }
}
