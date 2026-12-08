package model;

import java.util.List;

/** The output of a rule: what was seen, how serious it is, and the events that prove it. */
public record Finding(Severity severity, String rule, String title, String description, List<LogEvent> evidence) {
    public enum Severity { INFO, MEDIUM, HIGH }
}
