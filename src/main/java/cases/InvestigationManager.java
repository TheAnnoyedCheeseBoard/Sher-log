package cases;

import dfir.EvidenceClassifier;
import java.io.IOException;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.Year;
import java.util.*;
import java.util.stream.Stream;

/** Names, saves and reopens cases. Original evidence is never modified. */
public class InvestigationManager {
    private static final String[] SUBDIRS =
            {"evidence", "hashes", "findings", "timeline", "reports", "audit", "derived"};

    private final Path root;

    public InvestigationManager(Path root) throws IOException {
        this.root = root;
        Files.createDirectories(root);
    }

    public Path caseDir(String caseId) { return root.resolve(caseId); }
    private Path caseFile(String id) { return caseDir(id).resolve("case.json"); }
    private Path autosaveFile(String id) { return caseDir(id).resolve("case.autosave.json"); }

    /** Next free ID of the form DFIR-<year>-NNN. */
    private String nextCaseId() throws IOException {
        String prefix = "DFIR-" + Year.now() + "-";
        int max = 0;
        try (Stream<Path> dirs = Files.list(root)) {
            for (Path d : (Iterable<Path>) dirs::iterator) {
                String n = d.getFileName().toString();
                if (n.startsWith(prefix)) {
                    try { max = Math.max(max, Integer.parseInt(n.substring(prefix.length()))); }
                    catch (NumberFormatException ignored) {}
                }
            }
        }
        return String.format("%s%03d", prefix, max + 1);
    }

    public Investigation create(String name) throws IOException {
        String id = nextCaseId();
        Files.createDirectories(caseDir(id));
        for (String s : SUBDIRS) Files.createDirectories(caseDir(id).resolve(s));
        Investigation inv = new Investigation(id, name, Instant.now());
        save(inv);
        audit(inv, "Investigation created");
        return inv;
    }

    public List<String> listCases() throws IOException {
        List<String> ids = new ArrayList<>();
        try (Stream<Path> dirs = Files.list(root)) {
            dirs.filter(d -> Files.exists(d.resolve("case.json")))
                .forEach(d -> ids.add(d.getFileName().toString()));
        }
        Collections.sort(ids);
        return ids;
    }

    /** Opens a case. If an autosave is newer than the last explicit save, it is recovered. */
    public Investigation open(String caseId) throws IOException {
        Path saved = caseFile(caseId);
        if (!Files.exists(saved)) throw new NoSuchFileException("No such case: " + caseId);
        Path auto = autosaveFile(caseId);
        if (Files.exists(auto)
                && Files.getLastModifiedTime(auto).compareTo(Files.getLastModifiedTime(saved)) > 0) {
            Investigation inv = CaseStore.read(auto);
            audit(inv, "Recovered from autosave");
            return inv;
        }
        Investigation inv = CaseStore.read(saved);
        audit(inv, "Investigation opened");
        return inv;
    }

    /** Explicit save: writes case.json and clears the autosave. */
    public void save(Investigation inv) throws IOException {
        CaseStore.write(caseFile(inv.caseId()), inv);
        Files.deleteIfExists(autosaveFile(inv.caseId()));
    }

    /** Autosave: never touches case.json, so choosing "No" cannot destroy the last good save. */
    public void autosave(Investigation inv) {
        try { CaseStore.write(autosaveFile(inv.caseId()), inv); }
        catch (IOException e) { System.err.println("Autosave failed: " + e.getMessage()); }
    }

    /** What a scan found. */
    public static class ScanResult {
        public int added = 0;
        public int ignored = 0;
        public final Map<String, Integer> byLabel = new TreeMap<>();
        public final Set<String> notes = new LinkedHashSet<>();
        public EvidenceProcessor.Summary processing = new EvidenceProcessor.Summary();
    }

    /**
     * Records evidence under a directory (read-only) with its SHA-256. By default only files Sherlock recognises
     * are recorded; with all=true every file is recorded.
     */
    public ScanResult scan(Investigation inv, Path dir, boolean all) throws IOException {
        Set<String> known = new HashSet<>();
        inv.evidence().forEach(e -> known.add(e.path()));
        ScanResult result = new ScanResult();
        // Never treat Sherlock's own output (case folders, derived CSV/JSON) as new original evidence.
        Path ownFolder = root.toAbsolutePath().normalize();
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path f : (Iterable<Path>) files.filter(Files::isRegularFile)::iterator) {
                String abs = f.toAbsolutePath().normalize().toString();
                if (known.contains(abs)) continue;
                if (f.toAbsolutePath().normalize().startsWith(ownFolder)) { result.ignored++; continue; }
                EvidenceClassifier.Classification c = EvidenceClassifier.classify(f);
                if (c == null && !all) { result.ignored++; continue; }
                inv.evidence().add(new Evidence(abs, sha256(f), Files.size(f), false));
                result.added++;
                result.byLabel.merge(c == null ? "Other file" : c.label(), 1, Integer::sum);
                if (c != null && !c.supported()) result.notes.add(c.label() + ": " + c.hint());
            }
        }
        inv.touch();
        audit(inv, "Scanned " + dir + " (" + result.added + " recorded, " + result.ignored + " ignored)");
        autosave(inv);
        result.processing = EvidenceProcessor.process(this, inv);   // convert .evtx, extract registry hives
        return result;
    }

    public static String sha256(Path file) throws IOException {
        try (var in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return HexFormat.of().formatHex(md.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Append-only action log inside the case folder. */
    public void audit(Investigation inv, String message) {
        try {
            Path log = caseDir(inv.caseId()).resolve("audit").resolve("audit.log");
            Files.writeString(log, Instant.now() + "  " + message + System.lineSeparator(),
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {}
    }
}