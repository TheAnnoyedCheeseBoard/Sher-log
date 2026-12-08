package dfir.triage;

import dfir.EvidenceClassifier.Kind;
import java.util.List;
import java.util.Set;

/** One kind of evidence: what it is called, which files it is, whether Sherlock reads it, and exactly what is checked. */
public record ArtifactType(Kind kind, String name, String files, Status status, Set<Question> answers,
                           List<String> checks, String howToGetReady) {

    public enum Status {
        /** Sherlock reads this file type directly. */
        READ("READ"),
        /** Recognised, but must be converted or extracted first. */
        CONVERT("CONVERT FIRST"),
        /** Recognised, but Sherlock cannot use it yet. */
        NOT_YET("NOT YET");

        public final String label;

        Status(String label) { this.label = label; }
    }

    public boolean readable() { return status == Status.READ; }
}
