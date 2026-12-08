package dfir.rules;

import java.time.Duration;
import java.util.*;
import model.Finding;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Generic rule: one source (IP) produces many `primary` events, but very few of them are
 * accompanied by the `companion` event that normal clients always produce.
 * Examples: connections with no handshake/metadata, requests with no login, downloads with no referer.
 * HIGH if the rate per minute is also very high, MEDIUM otherwise.
 */
public class SourceAnomalyRule implements Rule {
    private final String name, title, advice;
    private final Type primary, companion;
    private final int minEvents;
    private final double maxCompanionRate, highPerMinute;

    public SourceAnomalyRule(String name, String title, Type primary, Type companion,
                             int minEvents, double maxCompanionRate, double highPerMinute, String advice) {
        this.name = name;
        this.title = title;
        this.primary = primary;
        this.companion = companion;
        this.minEvents = minEvents;
        this.maxCompanionRate = maxCompanionRate;
        this.highPerMinute = highPerMinute;
        this.advice = advice;
    }

    /** Preset: many connections without client metadata. This is the MongoBleed (CVE-2025-14847) pattern. */
    public static SourceAnomalyRule connectionsWithoutMetadata() {
        return new SourceAnomalyRule("connections-without-metadata",
                "Many connections with no client metadata",
                Type.CONNECTION_ACCEPTED, Type.CLIENT_METADATA, 100, 0.10, 1000,
                "Real database drivers always send metadata after connecting. This matches the MongoBleed "
                        + "(CVE-2025-14847) exploit pattern; check the server version and compression settings.");
    }

    @Override public String name() { return name; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        Map<String, List<LogEvent>> primaries = new TreeMap<>();
        Map<String, Integer> companions = new HashMap<>();
        for (LogEvent e : events) {
            if (e.ip() == null) continue;
            if (e.type() == primary) primaries.computeIfAbsent(e.ip(), k -> new ArrayList<>()).add(e);
            else if (e.type() == companion) companions.merge(e.ip(), 1, Integer::sum);
        }
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> entry : primaries.entrySet()) {
            List<LogEvent> list = entry.getValue();
            int n = list.size();
            if (n < minEvents) continue;
            int withCompanion = companions.getOrDefault(entry.getKey(), 0);
            double rate = (double) withCompanion / n;
            if (rate >= maxCompanionRate) continue;

            LogEvent first = list.get(0), last = list.get(n - 1);
            double minutes = Math.max(Duration.between(first.time(), last.time()).getSeconds() / 60.0, 0.1);
            double perMinute = n / minutes;
            Severity sev = perMinute >= highPerMinute ? Severity.HIGH : Severity.MEDIUM;
            out.add(new Finding(sev, name, title + " from " + entry.getKey(),
                    n + " " + primary + " events between " + first.time() + " and " + last.time()
                            + " (about " + Math.round(perMinute) + " per minute), but only " + withCompanion
                            + " " + companion + " events (" + Math.round(rate * 100) + "%). " + advice,
                    new ArrayList<>(list.subList(0, Math.min(n, 50)))));
        }
        return out;
    }
}
