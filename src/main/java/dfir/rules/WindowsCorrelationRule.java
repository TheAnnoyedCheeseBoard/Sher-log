package dfir.rules;

import java.time.Duration;
import java.util.*;
import model.Finding;
import model.Finding.Confidence;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Links events that belong together: a network or remote-desktop logon (4624 type 3 or 10) followed within
 * {@value #WINDOW_MINUTES} minutes by unusual activity from the same account name (risky command line, risky task or service,
 * share creation, new account, log clearing). The link is "same account name, close in time"; it does not prove the same session.
 */
public class WindowsCorrelationRule implements Rule {
    private static final long WINDOW_MINUTES = 30;

    @Override public String name() { return "windows-correlation"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<LogEvent> logons = new ArrayList<>(), activity = new ArrayList<>();
        for (LogEvent e : events) {
            if (e.type() == Type.LOGIN_SUCCESS && e.attr("evtx_event_id").equals("4624") && e.ip() != null
                    && (e.attr("logon_type").equals("3") || e.attr("logon_type").equals("10"))) logons.add(e);
            String why = unusual(e);
            if (!why.isEmpty()) { activity.add(e); }
        }
        if (logons.isEmpty() || activity.isEmpty()) return List.of();

        Map<String, List<LogEvent>> related = new LinkedHashMap<>();       // logon event key -> activities
        Map<String, LogEvent> logonByKey = new LinkedHashMap<>();
        for (LogEvent a : activity) {
            String actor = actorOf(a);
            if (actor.isEmpty()) continue;
            LogEvent best = null;
            for (LogEvent l : logons) {
                if (!l.user().equalsIgnoreCase(actor) || l.time().isAfter(a.time())) continue;
                if (Duration.between(l.time(), a.time()).toMinutes() > WINDOW_MINUTES) continue;
                if (best == null || l.time().isAfter(best.time())) best = l;
            }
            if (best == null) continue;
            String key = best.user().toLowerCase() + "|" + best.ip();
            related.computeIfAbsent(key, k -> new ArrayList<>()).add(a);
            logonByKey.putIfAbsent(key, best);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : related.entrySet()) {
            LogEvent logon = logonByKey.get(g.getKey());
            List<LogEvent> acts = g.getValue();
            Set<String> kinds = new LinkedHashSet<>();
            StringBuilder what = new StringBuilder();
            for (LogEvent a : acts) {
                kinds.add(a.type().name());
                if (kinds.size() <= 6 && what.length() < 600) what.append("\n    ").append(a.time()).append(" ").append(a.type()).append(": ").append(unusual(a));
            }
            Severity sev = kinds.size() >= 3 || acts.stream().anyMatch(a -> a.type() == Type.LOG_CLEARED) && acts.size() > 1 ? Severity.HIGH : Severity.MEDIUM;
            List<LogEvent> ev = new ArrayList<>();
            ev.add(logon);
            ev.addAll(acts.subList(0, Math.min(acts.size(), 50)));
            out.add(new Finding(sev, name(), "Remote logon followed by unusual activity: " + logon.user() + " from " + logon.ip(),
                    "A type " + logon.attr("logon_type") + " logon for '" + logon.user() + "' from " + logon.ip() + " at " + logon.time() + " was followed within "
                            + WINDOW_MINUTES + " minutes by " + acts.size() + " unusual event(s) from the same account name:" + what
                            + "\n  The link is the same account name and close timing; it does not prove the activity happened in the same session.",
                    ev, Confidence.MEDIUM, "Same account name, " + WINDOW_MINUTES + "-minute window after a network/remote logon, and each later event matched an unusual-activity check."));
        }
        return out;
    }

    /** Who did it: for an account creation that is the creator, otherwise the event's account. */
    private static String actorOf(LogEvent e) {
        if (e.type() == Type.USER_CREATED && !e.attr("created_by").isEmpty()) return e.attr("created_by");
        return e.user() == null ? "" : e.user();
    }

    /** Why an event counts as unusual activity, or "" if it does not. */
    private static String unusual(LogEvent e) {
        switch (e.type()) {
            case PROCESS_CREATED: {
                List<String> labels = SuspiciousCommandRule.riskyLabels(e.attr("command"));
                return labels.isEmpty() ? "" : "command line: " + String.join(", ", labels);
            }
            case SCHEDULED_TASK: {
                String r = Risky.reasons(e.attr("task_action") + " " + e.attr("task_xml"));
                return r.isEmpty() || e.attr("task_event").equals("deleted") ? "" : "task '" + e.attr("task_name") + "' " + r;
            }
            case SERVICE_INSTALLED: {
                String r = Risky.reasons(e.attr("service_image"));
                return r.isEmpty() ? "" : "service '" + e.attr("service_name") + "' " + r;
            }
            case SCRIPT_BLOCK: {
                List<String> labels = SuspiciousCommandRule.riskyLabels(e.attr("command"));
                return labels.isEmpty() ? "" : "PowerShell: " + String.join(", ", labels);
            }
            case NETWORK_SHARE: return e.attr("evtx_event_id").equals("5142") ? "share '" + e.attr("share_name") + "' created" : "";
            case USER_CREATED: return e.attr("evtx_event_id").equals("4720") ? "account '" + e.user() + "' created" : "";
            case LOG_CLEARED: return "event log cleared";
            default: return "";
        }
    }
}
