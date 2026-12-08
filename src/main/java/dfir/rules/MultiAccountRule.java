package dfir.rules;

import java.util.*;
import java.util.stream.Collectors;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** One IP touching two or more different accounts (guessing, spraying, or reuse of stolen credentials). */
public class MultiAccountRule implements Rule {
    @Override public String name() { return "multi-account-ip"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> byIp = new TreeMap<>();
        for (LogEvent e : events) {
            boolean relevant = e.type() == Type.FAILED_PASSWORD || e.type() == Type.INVALID_USER
                    || e.type() == Type.LOGIN_SUCCESS;
            if (relevant && e.ip() != null && e.user() != null && !e.user().isEmpty())
                byIp.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();
        for (var entry : byIp.entrySet()) {
            Set<String> users = entry.getValue().stream().map(LogEvent::user)
                    .collect(Collectors.toCollection(TreeSet::new));
            if (users.size() < 2) continue;
            out.add(new Finding(Severity.MEDIUM, name(), entry.getKey() + " used " + users.size() + " different accounts",
                    "Accounts: " + String.join(", ", users) + ".", entry.getValue()));
        }
        return out;
    }
}
