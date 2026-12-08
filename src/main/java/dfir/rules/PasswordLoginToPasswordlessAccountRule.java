package dfir.rules;

import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * If /etc/shadow says an account has no password ('*') or is locked ('!'), no password login can succeed.
 * An "Accepted password" for it means authentication was bypassed. The SSHole flaw (musl crypt() returns '*'
 * for over-long passwords, which matches the '*' entry) looks exactly like this in the logs.
 */
public class PasswordLoginToPasswordlessAccountRule implements Rule {
    @Override public String name() { return "password-login-to-passwordless-account"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, LogEvent> state = new HashMap<>();
        for (LogEvent e : events)
            if (e.type() == Type.ACCOUNT_STATE) state.put(e.user(), e);
        if (state.isEmpty()) return List.of();

        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : events) {
            if (e.type() != Type.LOGIN_SUCCESS || e.user() == null || !state.containsKey(e.user())) continue;
            String method = e.detail() == null ? "" : e.detail().toLowerCase();
            if (!method.equals("password") && !method.equals("keyboard-interactive")) continue;
            groups.computeIfAbsent(e.user() + "|" + e.ip(), k -> new ArrayList<>()).add(e);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> g : groups.entrySet()) {
            List<LogEvent> logins = g.getValue();
            LogEvent first = logins.get(0);
            LogEvent acct = state.get(first.user());
            List<LogEvent> fails = new ArrayList<>();
            for (LogEvent e : events)
                if (e.type() == Type.FAILED_PASSWORD && first.user().equals(e.user())
                        && Objects.equals(first.ip(), e.ip()) && !e.time().isAfter(first.time())) fails.add(e);

            boolean noPassword = "no-password".equals(acct.attr("state"));
            StringBuilder d = new StringBuilder();
            d.append("/etc/shadow marks '").append(first.user()).append("' as ")
             .append(noPassword ? "having no password ('*', key-only)" : "locked")
             .append(", so no password should be able to log in, yet sshd accepted a password from ")
             .append(first.ip()).append(" at ").append(first.time()).append(".");
            if (!fails.isEmpty()) d.append(" It was preceded by ").append(fails.size())
             .append(" failed password(s), first at ").append(fails.get(0).time()).append(".");
            if (noPassword) d.append(" This is the signature of an authentication bypass such as SSHole,"
                    + " where an over-long password makes crypt() return '*', which matches the '*' shadow entry.");

            List<LogEvent> evidence = new ArrayList<>();
            evidence.add(acct);
            evidence.addAll(fails);
            evidence.addAll(logins);
            out.add(new Finding(Severity.HIGH, name(),
                    "Password login to passwordless account '" + first.user() + "' from " + first.ip(),
                    d.toString(), evidence));
        }
        return out;
    }
}
