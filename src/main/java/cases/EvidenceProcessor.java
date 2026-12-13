package cases;

import dfir.EvidenceClassifier;
import dfir.EvidenceClassifier.Classification;
import dfir.EvidenceClassifier.Kind;
import dfir.EvtxRunner;
import dfir.Outcome;
import dfir.RegipyRunner;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Produces derived evidence (CSV from .evtx, JSON from registry hives) for the evidence in a case and records
 * which original produced each file. Originals are only read. Work already done (same original SHA-256, derived
 * file still present and unchanged) is never repeated.
 */
public final class EvidenceProcessor {
    public static final String EVTX_KIND = "evtx-csv";
    public static final String SHELLBAGS_KIND = "shellbags-json";
    public static final String NTUSER_KIND = "ntuser-json";

    private EvidenceProcessor() {}

    /** What a processing pass did. */
    public static final class Summary {
        public int evtxDiscovered, evtxConverted, evtxAlready, evtxPartial, evtxFailed, evtxUnsupported;
        public int hivesDiscovered, hivesExtracted, hivesAlready, hivesEmpty, hivesPartial, hivesFailed, hivesUnsupported;
        public final List<String> messages = new ArrayList<>();
        /** status + reason -> file names, so one cause shared by many files is shown once. */
        final java.util.Map<String, List<String>> grouped = new java.util.LinkedHashMap<>();

        public boolean anythingToReport() {
            return evtxDiscovered + hivesDiscovered > 0;
        }
    }

    /** The recorded derived output for an original (by SHA-256 and kind), or null. */
    public static DerivedEvidence find(Investigation inv, String sourceSha256, String kind) {
        for (DerivedEvidence d : inv.derived())
            if (d.sourceSha256().equals(sourceSha256) && d.kind().equals(kind)) return d;
        return null;
    }

    private static String kindFor(Classification c) {
        if (c == null) return null;
        if (c.kind() == Kind.EVTX_RAW) return EVTX_KIND;
        if (c.kind() == Kind.USRCLASS) return SHELLBAGS_KIND;
        if (c.kind() == Kind.NTUSER) return NTUSER_KIND;
        return null;
    }

    /** Scan: processes everything that has no usable derived output yet, retrying earlier failures. */
    public static Summary process(InvestigationManager mgr, Investigation inv) throws IOException {
        return process(mgr, inv, true);
    }

    /**
     * Processes every piece of evidence that needs a conversion or extraction and does not have one yet.
     * @param retryFailed false = leave originals whose tool already ran and failed alone (a retry would fail the same way);
     *                    unsupported ones (tool not configured) and never-processed ones are always tried
     */
    public static Summary process(InvestigationManager mgr, Investigation inv, boolean retryFailed) throws IOException {
        Summary s = new Summary();
        boolean changed = false;
        for (Evidence ev : new ArrayList<>(inv.evidence())) {
            Path original = Paths.get(ev.path());
            String kind = kindFor(EvidenceClassifier.classify(original));
            if (kind == null) continue;
            boolean evtx = kind.equals(EVTX_KIND);
            if (evtx) s.evtxDiscovered++; else s.hivesDiscovered++;

            DerivedEvidence existing = find(inv, ev.sha256(), kind);
            if (existing != null && existing.usable() && Files.isRegularFile(Paths.get(existing.derivedPath()))
                    && InvestigationManager.sha256(Paths.get(existing.derivedPath())).equals(existing.derivedSha256())) {
                if (evtx) s.evtxAlready++; else s.hivesAlready++;
                continue;
            }

            if (existing != null && !retryFailed && existing.status() == DerivedEvidence.Status.FAILED) {
                count(s, evtx, existing);   // still failed; reported in the summary counts, not retried
                continue;
            }
            DerivedEvidence made = produce(mgr, inv, ev, original, kind);
            inv.derived().removeIf(d -> d.sourceSha256().equals(ev.sha256()) && d.kind().equals(kind));
            inv.derived().add(made);
            changed = true;
            count(s, evtx, made);
            String tail = made.derivedPath().isEmpty() ? "" : " -> " + Paths.get(made.derivedPath()).getFileName();
            s.grouped.computeIfAbsent(made.status() + (made.note().isEmpty() ? "" : " - " + made.note()) + tail, k -> new ArrayList<>())
                    .add(original.getFileName().toString());
            mgr.audit(inv, "Derived " + kind + " from " + original + ": " + made.status() + " " + made.note());
        }
        for (java.util.Map.Entry<String, List<String>> g : s.grouped.entrySet()) {
            List<String> names = g.getValue();
            java.util.Map<String, Integer> counts = new java.util.LinkedHashMap<>();
            for (String n : names) counts.merge(n, 1, Integer::sum);
            StringBuilder who = new StringBuilder();
            for (java.util.Map.Entry<String, Integer> c : counts.entrySet())
                who.append(who.length() > 0 ? ", " : "").append(c.getKey()).append(c.getValue() > 1 ? " x" + c.getValue() : "");
            s.messages.add(who + ": " + g.getKey());
        }
        if (changed) {
            inv.touch();
            mgr.autosave(inv);
        }
        return s;
    }

    private static DerivedEvidence produce(InvestigationManager mgr, Investigation inv, Evidence ev, Path original, String kind) {
        String now = Instant.now().toString();
        try {
            if (!InvestigationManager.sha256(original).equals(ev.sha256()))
                return new DerivedEvidence(ev.path(), ev.sha256(), kind, "", "", "", "", now, DerivedEvidence.Status.FAILED,
                        "the original file changed since it was scanned (SHA-256 mismatch); nothing was processed");
        } catch (IOException e) {
            return new DerivedEvidence(ev.path(), ev.sha256(), kind, "", "", "", "", now, DerivedEvidence.Status.FAILED,
                    "cannot read the original: " + e.getMessage());
        }
        Path caseDir = mgr.caseDir(inv.caseId());
        if (kind.equals(EVTX_KIND)) {
            EvtxRunner.Result r = EvtxRunner.convertWithResult(original, caseDir.resolve("derived").resolve("evtx"), ev.sha256());
            return record(ev, kind, "EvtxECmd", r.status(), r.csv(), r.toolVersion(), r.message(), now);
        }
        String rk = kind.equals(NTUSER_KIND) ? RegipyRunner.NTUSER : RegipyRunner.SHELLBAGS;
        RegipyRunner.Result r = RegipyRunner.extract(original, caseDir.resolve("derived").resolve("registry"), rk, ev.sha256());
        return record(ev, kind, "regipy", r.outcome(), r.json(), r.version(), r.message(), now);
    }

    private static DerivedEvidence record(Evidence ev, String kind, String tool, Outcome outcome, Path out, String version,
                                          String message, String now) {
        String derivedSha = "";
        if (out != null) {
            try { derivedSha = InvestigationManager.sha256(out); } catch (IOException ignored) { /* reported via status */ }
        }
        return new DerivedEvidence(ev.path(), ev.sha256(), kind, out == null ? "" : out.toAbsolutePath().toString(), derivedSha,
                tool, version == null ? "" : version, now, DerivedEvidence.Status.valueOf(outcome.name()), message == null ? "" : message);
    }

    private static void count(Summary s, boolean evtx, DerivedEvidence d) {
        boolean empty = d.status() == DerivedEvidence.Status.SUCCESS && d.note().startsWith("extraction succeeded but found 0 records");
        switch (d.status()) {
            case SUCCESS:
                if (evtx) s.evtxConverted++; else if (empty) s.hivesEmpty++; else s.hivesExtracted++;
                break;
            case PARTIAL:
                if (evtx) s.evtxPartial++; else s.hivesPartial++;
                break;
            case FAILED:
                if (evtx) s.evtxFailed++; else s.hivesFailed++;
                break;
            default:
                if (evtx) s.evtxUnsupported++; else s.hivesUnsupported++;
                break;
        }
    }
}
