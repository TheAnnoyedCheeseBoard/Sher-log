

import cases.AnalysisEngine;
import cases.DerivedEvidence;
import cases.InvestigationResults;
import cases.ResultsView;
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
        results = null;
        System.out.println("\nCommands: triage <dir> | catalog | scan <dir> | events | event <n> | timeline | findings | info <n> | analyze | save | quit\n");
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
                case "events" -> events(mgr, inv, arg);
                case "event" -> event(mgr, inv, arg);
                case "timeline" -> timeline(mgr, inv, arg);
                case "findings" -> findings(mgr, inv, arg);
                case "save" -> save(mgr, inv);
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
        if (!inv.evidence().isEmpty()) {
            // scan does the whole investigation: parse, timeline, rules, findings, report
            results = AnalysisEngine.run(mgr, inv, Year.now().getValue());
            System.out.print(ResultsView.screen(results));
        }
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

    /** Latest analysis of the open case; the events/event/timeline/findings commands read from it. */
    private static InvestigationResults results;

    /** Runs the full investigation (convert, parse, correlate, report) and shows the results. */
    private static void analyze(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        if (inv.evidence().isEmpty()) { System.out.println("No evidence yet. Use: scan <directory>"); return; }
        int year = Year.now().getValue();
        String first = arg.trim().split("\\s+")[0];
        if (first.matches("\\d{4}")) year = Integer.parseInt(first);
        else if (!first.isEmpty())
            System.out.println("Note: analyze needs no path, it uses every scanned file. Ignoring \"" + arg.trim() + "\".");
        results = AnalysisEngine.run(mgr, inv, year);
        System.out.print(ResultsView.screen(results));
    }

    /** The latest results, running the analysis first if this case has none yet. */
    private static InvestigationResults current(InvestigationManager mgr, Investigation inv) throws IOException {
        if (results != null && results.caseId.equals(inv.caseId())) return results;
        if (inv.evidence().isEmpty()) { System.out.println("No evidence yet. Use: scan <directory>"); return null; }
        results = AnalysisEngine.run(mgr, inv, Year.now().getValue());
        return results;
    }

    /**
     * events [word] [page]   or   events page <n>
     * A word filters by event id, type, account, address, process, command or file. A lone number is an event id if the log
     * has that event id (events 4688), otherwise a page number (events 2). Use "events page 2" to be explicit.
     */
    private static void events(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        InvestigationResults r = current(mgr, inv);
        if (r == null) return;
        String[] t = arg.trim().isEmpty() ? new String[0] : arg.trim().split("\\s+");
        int page = 1;
        int end = t.length, start = 0;
        if (t.length >= 2 && t[0].equalsIgnoreCase("page") && t[1].matches("\\d{1,6}")) {
            page = Integer.parseInt(t[1]);
            start = 2;
        } else if (end > 0 && t[end - 1].matches("\\d{1,6}") && (end > 1 || !ResultsView.hasEventId(r, t[0]))) {
            page = Integer.parseInt(t[end - 1]);
            end--;
        }
        String filter = String.join(" ", java.util.Arrays.copyOfRange(t, start, Math.max(start, end)));
        System.out.print(ResultsView.eventsPage(r, filter, page));
    }

    private static void event(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        InvestigationResults r = current(mgr, inv);
        if (r == null) return;
        try { System.out.print(ResultsView.eventDetail(r, Integer.parseInt(arg.trim()))); }
        catch (NumberFormatException e) { System.out.println("Usage: event <number from the events or timeline list>"); }
    }

    private static void timeline(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        InvestigationResults r = current(mgr, inv);
        if (r == null) return;
        int page = 1;
        if (arg.trim().matches("\\d{1,6}")) page = Integer.parseInt(arg.trim());
        System.out.print(ResultsView.timelinePage(r, page));
    }

    private static void findings(InvestigationManager mgr, Investigation inv, String arg) throws IOException {
        InvestigationResults r = current(mgr, inv);
        if (r == null) return;
        if (arg.trim().matches("\\d{1,6}")) System.out.print(ResultsView.findingDetail(r, Integer.parseInt(arg.trim())));
        else System.out.print(ResultsView.allFindings(r, 10));
    }

    /** save: stores the case, and refreshes the report and exports of the latest analysis. */
    private static void save(InvestigationManager mgr, Investigation inv) throws IOException {
        mgr.save(inv);
        if (results != null && results.caseId.equals(inv.caseId())) {
            ResultsView.writeFiles(mgr, inv, results);
            System.out.println("Saved. Report: " + results.reportPath);
        } else {
            System.out.println("Saved. (No analysis has been run for this case yet; run 'analyze' to create the report.)");
        }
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