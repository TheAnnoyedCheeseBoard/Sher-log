package cases;

/**
 * Something Sherlock produced from an original evidence file (a CSV from an .evtx, JSON from a registry hive).
 * The original is never modified; this record ties the output back to it and says how it was made.
 */
public record DerivedEvidence(String sourcePath, String sourceSha256, String kind, String derivedPath,
                              String derivedSha256, String tool, String toolVersion, String processedAt,
                              Status status, String note) {

    public enum Status {
        /** Produced and contains data. */
        SUCCESS,
        /** Produced, but incomplete or empty (see note). */
        PARTIAL,
        /** The tool ran (or should have) and failed. */
        FAILED,
        /** Could not be attempted here, for example the tool is not installed or configured. */
        UNSUPPORTED
    }

    /** Usable output exists. */
    public boolean usable() { return status == Status.SUCCESS || status == Status.PARTIAL; }
}
