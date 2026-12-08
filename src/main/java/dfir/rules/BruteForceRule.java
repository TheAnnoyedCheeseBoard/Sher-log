package dfir.rules;

import java.util.*;
import java.util.stream.Collectors;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/** More than `threshold` failed passwords from one IP; escalates if that IP later logs in. */
public class BruteForceRule implements Rule {
    private final int threshold;

    public BruteForceRule(int threshold) { this.threshold = threshold; }

    @Override public String name() { return "brute-force"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        // The same failures can appear in several files (auth.log and btmp); count each IP from one source only.
        Map<String, Map<String, List<LogEvent>>> bySource = new TreeMap<>();
        for (LogEvent e : events)
            if (e.type() == Type.FAILED_PASSWORD && e.ip() != null)
                bySource.computeIfAbsent(e.ip(), k -> new LinkedHashMap<>())
                        .computeIfAbsent(e.source(), k -> new ArrayList<>()).add(e);
        Map<String, List<LogEvent>> failsByIp = new TreeMap<>();
        for (Map.Entry<String, Map<String, List<LogEvent>>> g : bySource.entrySet()) {
            List<LogEvent> best = null;
            for (List<LogEvent> l : g.getValue().values()) if (best == null || l.size() > best.size()) best = l;
            failsByIp.put(g.getKey(), best);
        }

        List<Finding> out = new ArrayList<>();
        for (var entry : failsByIp.entrySet()) {
            List<LogEvent> fails = entry.getValue();
            if (fails.size() <= threshold) continue;
            String ip = entry.getKey();
            LogEvent first = fails.get(0), last = fails.get(fails.size() - 1);
            String accounts = fails.stream().map(LogEvent::user).distinct().sorted().collect(Collectors.joining(", "));
            out.add(new Finding(Severity.HIGH, name(), "Brute force from " + ip,
                    fails.size() + " failed passwords between " + first.time() + " and " + last.time()
                            + ". Accounts targeted: " + accounts + ".", fails));

            // Successful login from the same IP after it started failing = likely compromise.
            Map<String, LogEvent> firstSuccessPerUser = new LinkedHashMap<>();
            List<LogEvent> successes = new ArrayList<>();
            for (LogEvent e : events) {
                if (e.type() == Type.LOGIN_SUCCESS && ip.equals(e.ip()) && !e.time().isBefore(first.time())) {
                    successes.add(e);
                    firstSuccessPerUser.putIfAbsent(e.user(), e);
                }
            }
            if (!successes.isEmpty()) {
                String who = firstSuccessPerUser.entrySet().stream()
                        .map(x -> x.getKey() + " at " + x.getValue().time()).collect(Collectors.joining("; "));
                out.add(new Finding(Severity.HIGH, name(), "Successful login after failures from " + ip,
                        "Earliest successful login per account: " + who
                                + ". Likely credential compromise (weak or guessed password).", successes));
            }
        }
        return out;
    }
}
