package model;

import java.util.List;

/**
 * The output of a rule: what was seen, how serious it is, how sure the rule is, why it was flagged, and the events that prove it.
 * Severity (how bad it would be if true) and confidence (how well the evidence supports it) are separate on purpose:
 * a suspicious indicator is not proof of compromise.
 */
public record Finding(Severity severity, String rule, String title, String description, List<LogEvent> evidence,
                      Confidence confidence, String why) {

    public enum Severity { INFO, MEDIUM, HIGH }

    /** How well the evidence supports the finding. UNSET means the rule did not say; {@code FindingEnricher} supplies a default. */
    public enum Confidence { UNSET, LOW, MEDIUM, HIGH }

    /** Constructor used by the original rules: confidence and reason are filled in later by FindingEnricher. */
    public Finding(Severity severity, String rule, String title, String description, List<LogEvent> evidence) {
        this(severity, rule, title, description, evidence, Confidence.UNSET, "");
    }

    public Finding withConfidence(Confidence c, String reason) {
        return new Finding(severity, rule, title, description, evidence, c, reason);
    }
}
