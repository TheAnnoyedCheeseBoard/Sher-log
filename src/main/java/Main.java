import cases.DerivedEvidence;
import cases.Evidence;
import cases.EvidenceProcessor;
import cases.Investigation;
import cases.InvestigationManager;
import dfir.AuthLogParser;
import dfir.BtmpParser;
import dfir.PrefetchCsvParser;
import dfir.WebAccessLogParser;
import dfir.EvidenceClassifier;
import dfir.triage.EvidenceCatalog;
import dfir.triage.Triage;
import dfir.EvtxCsvParser;
import dfir.NtfsCsvParser;
import dfir.NtuserParser;
import dfir.PathResolver;
import dfir.MongoLogParser;
import dfir.RegipyRunner;
import dfir.ShadowParser;
import dfir.ShellHistoryParser;
import dfir.ShellbagParser;
import dfir.WtmpParser;
import dfir.rules.BruteForceRule;
import dfir.rules.MultiAccountRule;
import dfir.rules.PersistenceRule;
import dfir.rules.ArchiveBrowsingRule;
import dfir.rules.NetworkShareRule;
import dfir.rules.PasswordLoginToPasswordlessAccountRule;
import dfir.rules.FileDropRule;
import dfir.rules.RegistryArtifactRule;
import dfir.rules.ShellbagSummaryRule;
import dfir.rules.SensitiveFileAccessRule;
import dfir.rules.SuspiciousCommandRule;
import dfir.rules.ToolUsageRule;
import dfir.rules.WebRequestRule;
import dfir.rules.WindowsEventRule;
import dfir.rules.Rule;
import dfir.rules.SensitiveFolderRule;
import dfir.rules.StagingArchiveRule;
import dfir.rules.SourceAnomalyRule;
import java.io.IOException;
import java.time.Year;
import java.util.ArrayList;
import java.util.Comparator;
import model.Finding;
import model.LogEvent;
import java.nio.file.*;
import java.util.LinkedHashSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.Scanner;

public class Main {
    private static final Scanner in = new Scanner(System.in);

    public static void main(String[] args) throws IOException {
        Path root = Paths.get(args.length > 0 ? args[0] : "investigations");
        InvestigationManager mgr = new InvestigationManager(root);

        banner();
        while (true) {
            System.out.println("\n1. Start new investigation\n2. Open existing investigation\n3. Exit\n");
            String choice = prompt("Select: ");
            if (choice == null || choice.equals("3")) return;
            Investigation inv = null;
            if (choice.equals("1")) inv = startNew(mgr);
            else if (choice.equals("2")) inv = openExisting(mgr);
            else System.out.println("Please choose 1, 2 or 3.");
            if (inv != null && shell(mgr, inv)) return;
        }
    }

    private static void banner() {
        System.out.println("================================");
        System.out.println("       DFIR ANALYZER v0.1");
        System.out.println("================================");
        System.out.println("Tool settings: " + dfir.ToolConfig.describe());
    }

    private static Investigation startNew(InvestigationManager mgr) throws IOException {
        String name = prompt("Investigation name: ");
        if (name == null || name.isBlank()) { System.out.println("Name cannot be empty."); return null; }
        Investigation inv = mgr.create(name.trim());
        System.out.println("\nInvestigation created.\n");
        printHeader(inv);
        return inv;
    }

    private static Investigation openExisting(InvestigationManager mgr) throws IOException {
        List<String> cases = mgr.listCases();
        if (cases.isEmpty()) { System.out.println("No saved investigations yet."); return null; }
        System.out.println();
        for (int i = 0; i < cases.size(); i++) System.out.println((i + 1) + ". " + cases.get(i));
        String sel = prompt("\nCase number or ID: ");
        if (sel == null) return null;
        String id = sel.trim();
        try { id = cases.get(Integer.parseInt(id) - 1); } catch (RuntimeException ignored) {}
        try {
            Investigation inv = mgr.open(id);
            System.out.println();
            printHeader(inv);
            return inv;
        } catch (IOException e) {
            System.out.println("Could not open case: " + e.getMessage());
            return null;
        }
    }

    private static void printHeader(Investigation inv) {
        System.out.println("Case ID: " + inv.caseId());
        System.out.println("Case name: " + inv.name());
        System.out.println("Status: " + inv.status());
        System.out.println("Last updated: " + inv.lastUpdated());
    }

    /** Returns true if the whole application should exit. */
    private static boolean shell(InvestigationManager mgr, Investigation inv) throws IOException {
        System.out.println("\nCommands: triage <dir> | catalog | scan <dir> | info <n> | analyze | save | quit\n");
        while (true) {
            String line = prompt("dfir> ");
            if (line == null) line = "quit";
            String[] p = line.trim().split("\\s+", 2);
            String arg = p.length > 1 ? p[1].trim() : "";
            switch (p[0].toLowerCase()) {
                case "" -> {}
                case "start", "open" -> System.out.println("Quit this investigation first (use 'quit').");
                case "scan" -> scan(mgr, inv, arg);
                case "triage" -> triage(arg);
                case "catalog" -> System.out.print(EvidenceCatalog.render());
                case "info" -> info(inv, arg);
                case "analyze" -> analyze(mgr, inv, arg);
                case "save" -> { mgr.save(inv); System.out.println("Saved."); }
                case "quit", "exit" -> {
                    char c = confirmExit(mgr, inv);
                    if (c == 'C') continue;
                    return true;
                }
                default -> System.out.println("Unknown command: " + p[0]);
            }
        }
    }

    private static void scan(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        if (arg.isEmpty()) { System.out.println("Usage: scan <directory> [all]"); return; }
        boolean all = false;
        if (arg.toLowerCase().endsWith(" all") && !Files.isDirectory(Paths.get(arg))) {
            all = true;
            arg = arg.substring(0, arg.length() - 4).trim();
        }
        Path dir = Paths.get(arg);
        if (!Files.isDirectory(dir)) { System.out.println("Not a directory: " + dir); return; }
        InvestigationManager.ScanResult r = mgr.scan(inv, dir, all);
        System.out.println(r.added + " new file(s) recorded, " + r.ignored + " non-evidence file(s) ignored"
                + (all ? "." : " (use \"scan <dir> all\" to record everything)."));
        for (Map.Entry<String, Integer> e : r.byLabel.entrySet())
            System.out.println("  " + e.getValue() + " x " + e.getKey());
        if (!r.notes.isEmpty()) {
            System.out.println("Recognised but not readable directly yet:");
            for (String n : r.notes) System.out.println("  - " + n);
        }
        printProcessing(r.processing);
        System.out.println("Total evidence: " + inv.evidence().size());
    }

    /** One short block: what was converted or extracted, what failed, and why. */
    private static void printProcessing(EvidenceProcessor.Summary p) {
        if (!p.anythingToReport()) return;
        if (p.evtxDiscovered > 0)
            System.out.println("EVTX: " + p.evtxDiscovered + " discovered, " + p.evtxConverted + " converted, " + p.evtxAlready
                    + " already converted, " + p.evtxPartial + " partial, " + p.evtxFailed + " failed, " + p.evtxUnsupported + " unsupported");
        if (p.hivesDiscovered > 0)
            System.out.println("Registry hives: " + p.hivesDiscovered + " discovered, " + p.hivesExtracted + " extracted, " + p.hivesEmpty
                    + " empty, " + p.hivesAlready + " already extracted, " + p.hivesPartial + " partial, " + p.hivesFailed + " failed, "
                    + p.hivesUnsupported + " unsupported");
        for (String m : p.messages) System.out.println("  - " + m);
    }

    private static void triage(String arg) throws IOException {
        if (arg.isEmpty()) { System.out.println("Usage: triage <directory>"); return; }
        Path dir = Paths.get(arg);
        if (!Files.isDirectory(dir)) { System.out.println("Not a directory: " + dir); return; }
        System.out.print(Triage.run(dir).render());
    }

    private static String labelOf(Evidence e) {
        EvidenceClassifier.Classification c = EvidenceClassifier.classify(Paths.get(e.path()));
        if (c == null) return "other file";
        return c.supported() ? c.label() : c.label() + " - not readable directly yet";
    }

    private static void info(Investigation inv, String arg) {
        if (inv.evidence().isEmpty()) { System.out.println("No evidence yet. Use: scan <directory>"); return; }
        if (arg.isEmpty()) {
            for (int i = 0; i < inv.evidence().size(); i++)
                System.out.printf("%3d. %s  [%s]%n", i + 1, inv.evidence().get(i).path(), labelOf(inv.evidence().get(i)));
            return;
        }
        try {
            Evidence e = inv.evidence().get(Integer.parseInt(arg) - 1);
            System.out.println("Path:     " + e.path());
            System.out.println("Type:     " + labelOf(e));
            System.out.println("Size:     " + e.size() + " bytes");
            System.out.println("SHA-256:  " + e.sha256());
            System.out.println("Analysed: " + (e.analysed() ? "yes" : "no"));
            for (DerivedEvidence d : inv.derived()) {
                if (!d.sourceSha256().equals(e.sha256())) continue;
                System.out.println("Derived:  " + d.kind() + " [" + d.status() + "] by " + d.tool() + " " + d.toolVersion() + " at " + d.processedAt());
                if (!d.derivedPath().isEmpty()) System.out.println("          " + d.derivedPath() + "  (SHA-256 " + d.derivedSha256() + ")");
                if (!d.note().isEmpty()) System.out.println("          " + d.note());
            }
        } catch (RuntimeException ex) {
            System.out.println("Usage: info <number from the list>");
        }
    }

    /** Reads supported evidence (converting or extracting first where needed), runs every rule, saves the report and a timeline. */
    private static void analyze(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        if (inv.evidence().isEmpty()) { System.out.println("No evidence yet. Use: scan <directory>"); return; }
        int year = Year.now().getValue();
        String first = arg.trim().split("\\s+")[0];
        if (first.matches("\\d{4}")) year = Integer.parseInt(first);
        else if (!first.isEmpty())
            System.out.println("Note: analyze needs no path, it uses every scanned file. Ignoring \"" + arg.trim() + "\".");

        // Retry anything that was not converted/extracted yet (for example after fixing the tool paths); finished work is skipped.
        EvidenceProcessor.Summary processing = EvidenceProcessor.process(mgr, inv, false);
        if (!processing.messages.isEmpty()) printProcessing(processing);

        List<LogEvent> events = new ArrayList<>();
        List<Integer> used = new ArrayList<>();
        Set<String> modules = new LinkedHashSet<>();
        Set<String> notices = new LinkedHashSet<>();
        Set<String> parsedHashes = new HashSet<>();
        Map<String, Integer> eventsBySource = new LinkedHashMap<>();
        int csvParsed = 0, hivesParsed = 0, evtxSeen = 0, evtxUsable = 0, evtxNotUsable = 0;
        for (int i = 0; i < inv.evidence().size(); i++) {
            Evidence ev = inv.evidence().get(i);
            Path p = Paths.get(ev.path());
            EvidenceClassifier.Classification c = EvidenceClassifier.classify(p);
            if (c == null) continue;
            if (!c.supported()) {
                if (c.kind() != EvidenceClassifier.Kind.REGISTRY_LOG) notices.add(p.getFileName() + " (" + c.label() + "): " + c.hint());
                else notices.add("Registry transaction logs (.LOG1/.LOG2) are kept as evidence only; replaying them into hives is not implemented");
                continue;
            }
            // Identical content under two paths is skipped for logs (accidental copies would double-count), but never for
            // registry hives: two hive files with the same bytes at different user paths are separate evidence.
            boolean hive = c.parser() == EvidenceClassifier.Parser.USRCLASS || c.parser() == EvidenceClassifier.Parser.NTUSER;
            if (!hive && !parsedHashes.add(c.parser() + ":" + ev.sha256())) {
                notices.add(p.getFileName() + " has the same content as a file already analysed; skipped to avoid duplicate events");
                continue;
            }
            String module;
            int before = events.size();
            try {
                if (!InvestigationManager.sha256(p).equals(ev.sha256()))
                    System.out.println("WARNING: " + p.getFileName() + " has changed since it was scanned (hash mismatch).");
                switch (c.parser()) {
                    case WTMP: events.addAll(new WtmpParser().parse(p)); module = "linux-auth"; break;
                    case AUTH_LOG: events.addAll(new AuthLogParser().parse(p, year)); module = "linux-auth"; break;
                    case MONGOD: events.addAll(new MongoLogParser().parse(p)); module = "mongodb"; break;
                    case SHADOW: events.addAll(new ShadowParser().parse(p)); module = "linux-accounts"; break;
                    case SHELL_HISTORY: events.addAll(new ShellHistoryParser().parse(p)); module = "shell-history"; break;
                    case USRCLASS: {
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.SHELLBAGS_KIND);
                        if (d == null || !d.usable()) { notices.add(notUsable(p, d)); continue; }
                        events.addAll(new ShellbagParser().parse(Paths.get(d.derivedPath()), RegipyRunner.userOf(p), provenance(p, ev, d)));
                        hivesParsed++; module = "windows-shellbags"; break;
                    }
                    case NTUSER: {
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.NTUSER_KIND);
                        if (d == null || !d.usable()) { notices.add(notUsable(p, d)); continue; }
                        NtuserParser np = new NtuserParser();
                        events.addAll(np.parse(Paths.get(d.derivedPath()), RegipyRunner.userOf(p), provenance(p, ev, d)));
                        for (String w : np.warnings()) notices.add(p.getFileName() + ": " + w);
                        hivesParsed++; module = "windows-registry"; break;
                    }
                    case SHELLBAG_JSON: events.addAll(new ShellbagParser().parse(p)); module = "windows-shellbags"; break;
                    case EVTX_RAW: {
                        evtxSeen++;
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.EVTX_KIND);
                        if (d == null || !d.usable()) { evtxNotUsable++; notices.add(notUsable(p, d)); continue; }
                        EvtxCsvParser ep = new EvtxCsvParser();
                        events.addAll(ep.parse(Paths.get(d.derivedPath()), p.getFileName().toString(), p.toAbsolutePath().toString()));
                        for (String w : ep.warnings()) notices.add(w);
                        evtxUsable++; csvParsed++; module = "windows-eventlogs"; break;
                    }
                    case EVTX_CSV: {
                        EvtxCsvParser ep = new EvtxCsvParser();
                        events.addAll(ep.parse(p));
                        for (String w : ep.warnings()) notices.add(w);
                        csvParsed++; module = "windows-eventlogs"; break;
                    }
                    case NTFS_CSV: events.addAll(new NtfsCsvParser().parse(p)); module = "ntfs"; break;
                    case BTMP: events.addAll(new BtmpParser().parse(p)); module = "linux-auth"; break;
                    case WEB_ACCESS: events.addAll(new WebAccessLogParser().parse(p)); module = "web-logs"; break;
                    case PREFETCH_CSV: events.addAll(new PrefetchCsvParser().parse(p)); module = "prefetch"; break;
                    default: continue;
                }
            } catch (IOException ex) {
                System.out.println("Could not analyse " + p.getFileName() + ": " + ex.getMessage());
                continue;
            }
            eventsBySource.put(p.getFileName().toString(), events.size() - before);
            used.add(i);
            modules.add(module);
        }
        for (String n : notices) System.out.println("Note: " + n);
        if (used.isEmpty()) {
            System.out.println("No readable evidence found. Use 'info' to see what each file is.");
            return;
        }
        events = PathResolver.resolve(events);
        events.sort(Comparator.comparing(LogEvent::time));

        System.out.println("Processing summary: " + (evtxSeen > 0 ? "EVTX files " + evtxSeen + " (" + evtxUsable + " parsed, " + evtxNotUsable + " not usable); " : "")
                + "CSV files parsed " + csvParsed + "; registry hives parsed " + hivesParsed + "; events generated " + events.size() + ".");

        List<Rule> rules = List.of(new BruteForceRule(4), new MultiAccountRule(), new PersistenceRule(),
                SourceAnomalyRule.connectionsWithoutMetadata(),
                new NetworkShareRule(), new ArchiveBrowsingRule(), new SensitiveFolderRule(), new StagingArchiveRule(),
                new PasswordLoginToPasswordlessAccountRule(), new SuspiciousCommandRule(),
                new WindowsEventRule(), new ToolUsageRule(), new SensitiveFileAccessRule(), new FileDropRule(), new WebRequestRule(),
                new ShellbagSummaryRule(), new RegistryArtifactRule());
        List<Finding> findings = new ArrayList<>();
        for (Rule r : rules) findings.addAll(r.evaluate(events));

        StringBuilder report = new StringBuilder();
        report.append("Case ").append(inv.caseId()).append(" - ").append(inv.name()).append("\n");
        report.append("Events parsed: ").append(events.size()).append(", findings: ").append(findings.size()).append("\n\n");
        for (Finding f : findings) {
            report.append("[").append(f.severity()).append("] ").append(f.title()).append("\n  ")
                  .append(f.description()).append("\n  Evidence:\n");
            int shown = Math.min(5, f.evidence().size());
            for (int i = 0; i < shown; i++) report.append("    ").append(f.evidence().get(i)).append("\n");
            if (f.evidence().size() > shown) report.append("    ... ").append(f.evidence().size() - shown).append(" more\n");
            report.append("\n");
        }
        System.out.println();
        System.out.print(report);
        Path caseDir = mgr.caseDir(inv.caseId());
        Files.createDirectories(caseDir.resolve("findings"));
        Files.createDirectories(caseDir.resolve("timeline"));
        Files.writeString(caseDir.resolve("findings").resolve("findings.txt"), report.toString());

        // The timeline is rebuilt from scratch on every run, so running analyze twice never duplicates events.
        StringBuilder csv = new StringBuilder("time,type,user,ip,detail,source\n");
        for (LogEvent e : events)
            csv.append(e.time()).append(',').append(e.type()).append(',').append(q(e.user())).append(',')
               .append(q(e.ip())).append(',').append(q(e.detail())).append(',').append(q(e.source())).append('\n');
        Files.writeString(caseDir.resolve("timeline").resolve("timeline.csv"), csv.toString());

        for (int i : used) inv.evidence().set(i, inv.evidence().get(i).withAnalysed(true));
        for (String m : modules) if (!inv.modules().contains(m)) inv.modules().add(m);
        inv.setFindings(findings.size());
        mgr.audit(inv, "Analysed " + used.size() + " file(s): " + events.size() + " events, " + findings.size() + " findings");
        mgr.autosave(inv);
        System.out.println("Report saved to findings/findings.txt, full timeline to timeline/timeline.csv in the case folder.");
    }

    private static String notUsable(Path p, DerivedEvidence d) {
        return p.getFileName() + " was not analysed: " + (d == null ? "it has not been converted or extracted yet" : d.status() + " - " + d.note());
    }

    /** Where a registry event came from: the original hive, its hash, and how the JSON was made. */
    private static Map<String, String> provenance(Path hive, Evidence ev, DerivedEvidence d) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("hive_path", hive.toAbsolutePath().toString());
        m.put("hive_sha256", ev.sha256());
        m.put("extractor", d.tool() + " " + d.toolVersion());
        m.put("derived_file", d.derivedPath());
        m.put("derived_sha256", d.derivedSha256());
        return m;
    }

    private static String q(String s) {
        return s == null ? "" : "\"" + s.replace("\"", "\"\"") + "\"";
    }

    /** Y = save, N = leave case.json as last saved, C = cancel. Returns the choice. */
    private static char confirmExit(InvestigationManager mgr, Investigation inv) throws IOException {
        System.out.println("\n================================");
        System.out.println("      INVESTIGATION SUMMARY");
        System.out.println("================================\n");
        System.out.println("Investigation: " + inv.name());
        System.out.println("Case ID: " + inv.caseId());
        System.out.println("Files discovered: " + inv.evidence().size());
        System.out.println("Files analysed: " + inv.analysedCount());
        System.out.println("Findings: " + inv.findings());
        System.out.println("\nSave investigation before exiting?\n\n[Y] Yes\n[N] No\n[C] Cancel exit\n");
        while (true) {
            String s = prompt("Select: ");
            char c = (s == null || s.isBlank()) ? 'Y' : Character.toUpperCase(s.trim().charAt(0));
            if (c == 'Y') { mgr.save(inv); mgr.audit(inv, "Saved and closed"); System.out.println("Saved."); return c; }
            if (c == 'N') { mgr.audit(inv, "Closed without saving (autosave kept)"); return c; }
            if (c == 'C') return c;
            System.out.println("Please choose Y, N or C.");
        }
    }

    private static String prompt(String text) {
        System.out.print(text);
        System.out.flush();
        return in.hasNextLine() ? in.nextLine() : null;
    }
}