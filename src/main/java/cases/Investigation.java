package cases;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** The state of a single case. Persisted as case.json. */
public class Investigation {
    private final String caseId;
    private final String name;
    private final Instant created;
    private Instant lastUpdated;
    private String status = "Active";
    private final List<Evidence> evidence = new ArrayList<>();
    private final List<String> modules = new ArrayList<>();
    private int findings = 0;
    private final List<DerivedEvidence> derived = new ArrayList<>();

    public Investigation(String caseId, String name, Instant created) {
        this.caseId = caseId;
        this.name = name;
        this.created = created;
        this.lastUpdated = created;
    }

    public String caseId() { return caseId; }
    public String name() { return name; }
    public Instant created() { return created; }
    public Instant lastUpdated() { return lastUpdated; }
    public String status() { return status; }
    public List<Evidence> evidence() { return evidence; }
    public List<String> modules() { return modules; }
    public int findings() { return findings; }
    public List<DerivedEvidence> derived() { return derived; }

    public void setStatus(String status) { this.status = status; touch(); }
    public void setFindings(int findings) { this.findings = findings; touch(); }
    public void setLastUpdated(Instant t) { this.lastUpdated = t; }

    // Used when loading from disk, so loading does not change last_updated.
    void setStatusQuiet(String status) { this.status = status; }
    void setFindingsQuiet(int findings) { this.findings = findings; }

    /** Call whenever evidence, findings or actions change. */
    public void touch() { lastUpdated = Instant.now(); }

    public long analysedCount() {
        return evidence.stream().filter(Evidence::analysed).count();
    }
}