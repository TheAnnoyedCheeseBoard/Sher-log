package dfir.triage;

import dfir.EvidenceClassifier;
import dfir.EvidenceClassifier.Classification;
import dfir.EvidenceClassifier.Kind;
import dfir.triage.ArtifactType.Status;
import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Read-only look at a folder: which files are evidence Sherlock knows, what it will check in them, what questions
 * the evidence can and cannot answer, and which unrecognised files still look like logs. It records nothing in a case.
 */
public final class Triage {
    private Triage() {}

    private static final Set<String> LOG_EXT = Set.of("log", "txt", "json", "xml", "db", "sqlite", "sqlite3", "journal",
            "conf", "cfg", "ini", "evt", "etl", "out", "err");
    private static final List<String> LOG_WORDS = List.of("log", "history", "audit", "journal", "secure", "syslog", "messages");
    private static final int MAX_SKIPPED_SHOWN = 25;
    private static final int MAX_PATHS_SHOWN = 3;

    public record Skipped(Path path, long size, String note) {}

    public static final class Report {
        public final Path root;
        public int totalFiles = 0;
        public long totalBytes = 0;
        public int unreadable = 0;
        public final Map<Kind, List<Path>> found = new EnumMap<>(Kind.class);
        public final List<Skipped> skippedLogLike = new ArrayList<>();
        public final Map<String, Integer> otherByExtension = new TreeMap<>();

        Report(Path root) { this.root = root; }

        public int foundCount(Status s) {
            int n = 0;
            for (Map.Entry<Kind, List<Path>> e : found.entrySet())
                if (EvidenceCatalog.get(e.getKey()).status() == s) n += e.getValue().size();
            return n;
        }

        /** Printable report: the five sections described in docs/EXAMPLE.md. */
        public String render() {
            StringBuilder sb = new StringBuilder();
            sb.append("================================\n");
            sb.append("         TRIAGE REPORT\n");
            sb.append("================================\n");
            sb.append("Folder:  ").append(root).append("\n");
            sb.append("Looked at ").append(totalFiles).append(" file(s), ").append(size(totalBytes))
              .append(". Nothing was modified or recorded.\n");
            if (unreadable > 0) sb.append(unreadable).append(" item(s) could not be read (permissions).\n");

            // 1. readable
            sb.append("\n[1] EVIDENCE SHERLOCK CAN READ NOW (").append(foundCount(Status.READ)).append(" file(s))\n");
            boolean any = false;
            for (ArtifactType t : EvidenceCatalog.all()) {
                if (t.status() != Status.READ || !found.containsKey(t.kind())) continue;
                any = true;
                List<Path> files = found.get(t.kind());
                sb.append("  ").append(t.name()).append(" - ").append(files.size()).append(" file(s)\n");
                appendPaths(sb, files);
                sb.append("     helps: ").append(questionList(t)).append("\n");
                for (String c : t.checks()) sb.append("     - ").append(c).append("\n");
            }
            if (!any) sb.append("  none found\n");

            // 2. convert first
            int convert = foundCount(Status.CONVERT) + foundCount(Status.NOT_YET);
            sb.append("\n[2] RECOGNISED, BUT NOT READABLE YET (").append(convert).append(" file(s))\n");
            any = false;
            for (ArtifactType t : EvidenceCatalog.all()) {
                if (t.status() == Status.READ || !found.containsKey(t.kind())) continue;
                any = true;
                List<Path> files = found.get(t.kind());
                sb.append("  ").append(t.name()).append(" - ").append(files.size()).append(" file(s)\n");
                appendPaths(sb, files);
                sb.append("     ").append(t.status() == Status.CONVERT ? "prepare: " + t.howToGetReady() : "Sherlock cannot use this yet").append("\n");
            }
            if (!any) sb.append("  none\n");

            // 3. what the evidence can answer
            sb.append("\n[3] WHAT THE EVIDENCE CAN AND CANNOT ANSWER\n");
            for (Question q : Question.values()) {
                List<String> covered = new ArrayList<>(), pending = new ArrayList<>();
                for (ArtifactType t : EvidenceCatalog.all()) {
                    if (!found.containsKey(t.kind()) || !t.answers().contains(q)) continue;
                    (t.readable() ? covered : pending).add(t.name());
                }
                if (!covered.isEmpty()) {
                    sb.append("  [OK] ").append(q.text).append("\n       from: ").append(String.join(", ", covered)).append("\n");
                } else if (!pending.isEmpty()) {
                    sb.append("  [..] ").append(q.text).append("\n       after preparing: ").append(String.join(", ", pending)).append("\n");
                } else {
                    List<String> look = new ArrayList<>();
                    for (ArtifactType t : EvidenceCatalog.readableFor(q)) if (look.size() < 3) look.add(t.name());
                    sb.append("  [--] ").append(q.text).append("\n       no evidence for this. Look for: ").append(String.join(", ", look)).append("\n");
                }
            }

            // 4. skipped but log-like
            sb.append("\n[4] NOT RECOGNISED, BUT LOOK LIKE LOGS (").append(skippedLogLike.size()).append(")\n");
            if (skippedLogLike.isEmpty()) sb.append("  none\n");
            for (int i = 0; i < Math.min(skippedLogLike.size(), MAX_SKIPPED_SHOWN); i++) {
                Skipped s = skippedLogLike.get(i);
                sb.append("  ").append(rel(s.path())).append(" (").append(size(s.size())).append(")")
                  .append(s.note().isEmpty() ? "" : " - " + s.note()).append("\n");
            }
            if (skippedLogLike.size() > MAX_SKIPPED_SHOWN)
                sb.append("  ... and ").append(skippedLogLike.size() - MAX_SKIPPED_SHOWN).append(" more\n");

            // 5. everything else
            int other = 0;
            for (int n : otherByExtension.values()) other += n;
            sb.append("\n[5] OTHER FILES IGNORED (").append(other).append(")\n");
            if (other > 0) {
                List<Map.Entry<String, Integer>> es = new ArrayList<>(otherByExtension.entrySet());
                es.sort((a, b) -> b.getValue() - a.getValue());
                StringBuilder line = new StringBuilder("  ");
                for (int i = 0; i < Math.min(es.size(), 8); i++) {
                    if (i > 0) line.append(", ");
                    line.append(es.get(i).getKey().isEmpty() ? "(no extension)" : "." + es.get(i).getKey()).append(" x").append(es.get(i).getValue());
                }
                sb.append(line).append("\n");
            }
            sb.append("\nNext: scan <folder>  then  analyze\n");
            return sb.toString();
        }

        private String rel(Path p) {
            try { return root.relativize(p).toString(); } catch (IllegalArgumentException e) { return p.toString(); }
        }

        private void appendPaths(StringBuilder sb, List<Path> files) {
            for (int i = 0; i < Math.min(files.size(), MAX_PATHS_SHOWN); i++) sb.append("     ").append(rel(files.get(i))).append("\n");
            if (files.size() > MAX_PATHS_SHOWN) sb.append("     ... and ").append(files.size() - MAX_PATHS_SHOWN).append(" more\n");
        }

        private static String questionList(ArtifactType t) {
            List<String> qs = new ArrayList<>();
            for (Question q : Question.values()) if (t.answers().contains(q)) qs.add(q.text);
            return String.join("; ", qs);
        }
    }

    /** Walks the folder read-only and classifies every file. */
    public static Report run(Path dir) throws IOException {
        Report r = new Report(dir.toAbsolutePath().normalize());
        Files.walkFileTree(r.root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) {
                if (!a.isRegularFile()) return FileVisitResult.CONTINUE;
                r.totalFiles++;
                r.totalBytes += a.size();
                Classification c = EvidenceClassifier.classify(f);
                if (c != null) {
                    r.found.computeIfAbsent(c.kind(), k -> new ArrayList<>()).add(f);
                } else {
                    String name = f.getFileName().toString().toLowerCase();
                    String ext = ext(name);
                    if (looksLikeLog(name, ext)) r.skippedLogLike.add(new Skipped(f, a.size(), noteFor(ext)));
                    else r.otherByExtension.merge(ext, 1, Integer::sum);
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path f, IOException e) {
                r.unreadable++;
                return FileVisitResult.CONTINUE;
            }
        });
        r.skippedLogLike.sort(Comparator.comparingLong(Skipped::size).reversed());
        return r;
    }

    private static String ext(String name) {
        int i = name.lastIndexOf('.');
        return i <= 0 ? "" : name.substring(i + 1);
    }

    private static boolean looksLikeLog(String name, String ext) {
        if (LOG_EXT.contains(ext)) return true;
        for (String w : LOG_WORDS) if (name.contains(w)) return true;
        return false;
    }

    private static String noteFor(String ext) {
        switch (ext) {
            case "journal": return "systemd journal (binary), not supported yet";
            case "db": case "sqlite": case "sqlite3": return "database, not supported yet";
            case "etl": return "Windows trace log, not supported yet";
            case "evt": return "old Windows event log (.evt), not supported yet";
            default: return "";
        }
    }

    static String size(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double v = bytes / 1024.0;
        String[] units = {"KB", "MB", "GB", "TB"};
        int i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        return String.format("%.1f %s", v, units[i]);
    }
}
