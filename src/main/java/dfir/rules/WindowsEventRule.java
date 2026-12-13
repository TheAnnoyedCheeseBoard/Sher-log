package dfir.rules;

import java.time.Duration;
import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** Windows event-log signals: logs cleared, RDP logons, new services. */
public class WindowsEventRule implements Rule {
    @Override public String name() { return "windows-event-signals"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> out = new ArrayList<>();

        for (LogEvent cleared : events) {
            if (cleared.type() != Type.LOG_CLEARED) continue;
            LogEvent rdp = null;
            for (LogEvent e : events)
                if (e.type() == Type.RDP_CONNECTION && !e.time().isAfter(cleared.time())
                        && Duration.between(e.time(), cleared.time()).toMinutes() <= 30) rdp = e;
            List<LogEvent> ev = new ArrayList<>();
            if (rdp != null) ev.add(rdp);
            ev.add(cleared);
            out.add(new Finding(Severity.HIGH, name(), "Event log cleared at " + cleared.time(),
                    cleared.detail() + (cleared.user() == null || cleared.user().isEmpty() ? "" : " by " + cleared.user())
                            + ". Clearing logs is a common way to hide activity."
                            + (rdp == null ? "" : " An RDP network connection (event 1149)" + (rdp.ip() == null ? "" : " from " + rdp.ip())
                            + " was recorded at " + rdp.time() + ", shortly before."), ev));
        }

        Map<String, List<LogEvent>> rdpByWho = new LinkedHashMap<>();
        for (LogEvent e : events)
            if (e.type() == Type.RDP_CONNECTION) rdpByWho.computeIfAbsent(e.user() + "|" + e.ip(), k -> new ArrayList<>()).add(e);
        for (Map.Entry<String, List<LogEvent>> g : rdpByWho.entrySet()) {
            List<LogEvent> l = g.getValue();
            LogEvent first = l.get(0);
            out.add(new Finding(Severity.MEDIUM, name(),
                    "RDP network connection (event 1149) as '" + first.user() + "'" + (first.ip() == null ? "" : " from " + first.ip()),
                    l.size() + " RDP connection event(s), first at " + first.time() + ", last at " + l.get(l.size() - 1).time()
                            + ". Event 1149 means the RDP service accepted a network connection; it does not prove an interactive session."
                            + " Confirm with logon events (4624 type 10) or session events. Confidence: low-medium.", l));
        }

        List<LogEvent> services = new ArrayList<>();
        for (LogEvent e : events) if (e.type() == Type.SERVICE_INSTALLED) services.add(e);
        if (!services.isEmpty())
        {
            List<LogEvent> unusual = new ArrayList<>();
            for (LogEvent e : services) if (!Risky.reasons(e.attr("service_image")).isEmpty()) unusual.add(e);
            for (LogEvent e : unusual)
                out.add(new Finding(Severity.MEDIUM, name(), "Service installed with an unusual image: " + e.attr("service_name"),
                        "Service '" + e.attr("service_name") + "' was installed at " + e.time() + " with image " + e.attr("service_image") + ". Flagged because it "
                                + Risky.reasons(e.attr("service_image")) + ". New services are a common persistence method but are also normal software installs.",
                        List.of(e), model.Finding.Confidence.MEDIUM, "Service image " + Risky.reasons(e.attr("service_image")) + "."));
            out.add(new Finding(Severity.INFO, name(), services.size() + " service(s) installed",
                    "First at " + services.get(0).time() + ": " + services.get(0).detail() + ". Check that new services are expected.", services,
                    model.Finding.Confidence.HIGH, "Service installation events (7045) were recorded."));
        }
        return out;
    }
}
