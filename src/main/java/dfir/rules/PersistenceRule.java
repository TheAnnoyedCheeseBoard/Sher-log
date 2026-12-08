package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** A new account that is given admin rights and/or runs sudo commands. */
public class PersistenceRule implements Rule {
    private static final Set<String> ADMIN_GROUPS = Set.of("sudo", "root", "wheel", "admin", "administrators");

    @Override public String name() { return "persistence"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> out = new ArrayList<>();
        for (LogEvent created : events) {
            if (created.type() != Type.USER_CREATED) continue;
            String user = created.user();
            List<LogEvent> evidence = new ArrayList<>(List.of(created));

            List<LogEvent> adminAdds = new ArrayList<>();
            List<LogEvent> sudos = new ArrayList<>();
            for (LogEvent e : events) {
                if (e.time().isBefore(created.time()) || !user.equals(e.user())) continue;
                if (e.type() == Type.GROUP_ADDED && ADMIN_GROUPS.contains(e.detail().replace("group=", "")))
                    adminAdds.add(e);
                if (e.type() == Type.SUDO_COMMAND) sudos.add(e);
            }
            evidence.addAll(adminAdds);
            evidence.addAll(sudos);

            // Heuristic: the most recent successful login before the account was created.
            LogEvent session = null;
            for (LogEvent e : events)
                if (e.type() == Type.LOGIN_SUCCESS && e.ip() != null && !e.time().isAfter(created.time()))
                    session = e;

            StringBuilder d = new StringBuilder("Account '" + user + "' created at " + created.time());
            if (session != null)
                d.append(" (most recent login before that: ").append(session.user()).append(" from ")
                 .append(session.ip()).append(" at ").append(session.time()).append(")");
            d.append(". ");
            d.append(adminAdds.isEmpty() ? "Not added to an admin group. "
                    : "Added to admin group at " + adminAdds.get(0).time() + ". ");
            if (!sudos.isEmpty()) d.append(sudos.size()).append(" sudo command(s) run; first: ")
                    .append(sudos.get(0).detail().replace("command=", "")).append(".");

            Severity sev = adminAdds.isEmpty() && sudos.isEmpty() ? Severity.MEDIUM : Severity.HIGH;
            out.add(new Finding(sev, name(), "New account created: " + user, d.toString(), evidence));
        }
        return out;
    }
}
