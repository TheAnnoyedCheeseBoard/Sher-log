package cases;

import dfir.AuthLogParser;
import dfir.BtmpParser;
import dfir.EvidenceClassifier;
import dfir.EvtxCsvParser;
import dfir.MongoLogParser;
import dfir.NtfsCsvParser;
import dfir.NtuserParser;
import dfir.PathResolver;
import dfir.PrefetchCsvParser;
import dfir.RegipyRunner;
import dfir.ShadowParser;
import dfir.ShellHistoryParser;
import dfir.ShellbagParser;
import dfir.WebAccessLogParser;
import dfir.WtmpParser;
import dfir.rules.ArchiveBrowsingRule;
import dfir.rules.BruteForceRule;
import dfir.rules.FileDropRule;
import dfir.rules.FindingEnricher;
import dfir.rules.MultiAccountRule;
import dfir.rules.NetworkShareRule;
import dfir.rules.PasswordLoginToPasswordlessAccountRule;
import dfir.rules.PersistenceRule;
import dfir.rules.RegistryArtifactRule;
import dfir.rules.Rule;
import dfir.rules.SensitiveFileAccessRule;
import dfir.rules.SensitiveFolderRule;
import dfir.rules.ShellbagSummaryRule;
import dfir.rules.SourceAnomalyRule;
import dfir.rules.StagingArchiveRule;
import dfir.rules.SuspiciousCommandRule;
import dfir.rules.ToolUsageRule;
import dfir.rules.WebRequestRule;
import dfir.rules.WindowsActivityRule;
import dfir.rules.WindowsCorrelationRule;
import dfir.rules.WindowsEventRule;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import model.Finding;
import model.LogEvent;

/**
 * The whole investigation pipeline in one place:
 * evidence -> (convert / extract) -> parse -> events -> timeline -> rules -> findings -> results -> saved report.
 * Nothing is printed here; the CLI and the report read {@link InvestigationResults}.
 * The timeline and findings are rebuilt from scratch on every run, so running it twice never duplicates anything.
 */
public final class AnalysisEngine {
    private AnalysisEngine() {}

    /** @param year only used for auth.log style files that carry no year */
    public static InvestigationResults run(InvestigationManager mgr, Investigation inv, int year) throws IOException {
        InvestigationResults res = new InvestigationResults();
        res.caseId = inv.caseId();
        res.caseName = inv.name();
        res.caseStatus = inv.status();
        res.created = inv.created();
        res.lastUpdated = inv.lastUpdated();

        // Retry anything not converted/extracted yet (for example after fixing a tool path); finished work is skipped.
        res.processing = EvidenceProcessor.process(mgr, inv, false);

        List<LogEvent> events = new ArrayList<>();
        List<Integer> analysedIdx = new ArrayList<>();
        Set<String> modules = new LinkedHashSet<>();
        Set<String> parsedHashes = new HashSet<>();
        Map<String, String> firstSeenBy = new LinkedHashMap<>();
        boolean logsNoted = false;

        for (int i = 0; i < inv.evidence().size(); i++) {
            Evidence ev = inv.evidence().get(i);
            Path p = Paths.get(ev.path());
            String name = p.getFileName().toString();
            EvidenceClassifier.Classification c = EvidenceClassifier.classify(p);
            if (c == null) {
                res.files.add(new InvestigationResults.FileResult(ev.path(), "Other file", ev.size(), ev.sha256(), false,
                        "NOT ANALYSED - not a recognised evidence type", 0));
                continue;
            }
            if (!c.supported()) {
                res.files.add(new InvestigationResults.FileResult(ev.path(), c.label(), ev.size(), ev.sha256(), false,
                        "NOT ANALYSED - recognised only: " + c.hint(), 0));
                if (c.kind() == EvidenceClassifier.Kind.REGISTRY_LOG) {
                    if (!logsNoted) res.notes.add("Registry transaction logs (.LOG1/.LOG2) are kept as evidence only; replaying them into hives is not implemented.");
                    logsNoted = true;
                } else {
                    res.notes.add(name + " (" + c.label() + "): " + c.hint());
                }
                continue;
            }
            boolean hive = c.parser() == EvidenceClassifier.Parser.USRCLASS || c.parser() == EvidenceClassifier.Parser.NTUSER;
            String key = c.parser() + ":" + ev.sha256();
            if (!hive && firstSeenBy.containsKey(key)) {
                res.files.add(new InvestigationResults.FileResult(ev.path(), c.label(), ev.size(), ev.sha256(), false,
                        "NOT ANALYSED - same content as " + firstSeenBy.get(key) + " (skipped to avoid duplicate events)", 0));
                continue;
            }
            firstSeenBy.put(key, name);

            int before = events.size();
            String module, status = "ANALYSED";
            try {
                if (!InvestigationManager.sha256(p).equals(ev.sha256()))
                    res.notes.add("WARNING: " + name + " has changed since it was scanned (SHA-256 mismatch).");
                switch (c.parser()) {
                    case WTMP: events.addAll(new WtmpParser().parse(p)); module = "linux-auth"; break;
                    case AUTH_LOG: events.addAll(new AuthLogParser().parse(p, year)); module = "linux-auth"; break;
                    case MONGOD: events.addAll(new MongoLogParser().parse(p)); module = "mongodb"; break;
                    case SHADOW: events.addAll(new ShadowParser().parse(p)); module = "linux-accounts"; break;
                    case SHELL_HISTORY: events.addAll(new ShellHistoryParser().parse(p)); module = "shell-history"; break;
                    case USRCLASS: {
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.SHELLBAGS_KIND);
                        if (d == null || !d.usable()) { res.files.add(notUsable(ev, c, d)); res.notes.add(notUsableNote(name, d)); continue; }
                        events.addAll(new ShellbagParser().parse(Paths.get(d.derivedPath()), RegipyRunner.userOf(p), provenance(p, ev, d)));
                        res.hivesParsed++; module = "windows-shellbags"; status = "ANALYSED (regipy " + d.toolVersion() + ")"; break;
                    }
                    case NTUSER: {
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.NTUSER_KIND);
                        if (d == null || !d.usable()) { res.files.add(notUsable(ev, c, d)); res.notes.add(notUsableNote(name, d)); continue; }
                        NtuserParser np = new NtuserParser();
                        events.addAll(np.parse(Paths.get(d.derivedPath()), RegipyRunner.userOf(p), provenance(p, ev, d)));
                        for (String w : np.warnings()) res.notes.add(name + ": " + w);
                        res.hivesParsed++; module = "windows-registry"; status = "ANALYSED (regipy " + d.toolVersion() + ")"; break;
                    }
                    case SHELLBAG_JSON: events.addAll(new ShellbagParser().parse(p)); module = "windows-shellbags"; break;
                    case EVTX_RAW: {
                        res.evtxSeen++;
                        DerivedEvidence d = EvidenceProcessor.find(inv, ev.sha256(), EvidenceProcessor.EVTX_KIND);
                        if (d == null || !d.usable()) { res.evtxNotUsable++; res.files.add(notUsable(ev, c, d)); res.notes.add(notUsableNote(name, d)); continue; }
                        EvtxCsvParser ep = new EvtxCsvParser();
                        events.addAll(ep.parse(Paths.get(d.derivedPath()), name, p.toAbsolutePath().toString()));
                        absorbEvtx(res, ep, name, events.size() - before);
                        res.evtxUsable++; res.csvParsed++; module = "windows-eventlogs";
                        status = "ANALYSED (converted by EvtxECmd " + d.toolVersion() + "; " + ep.rowCount() + " rows, " + (events.size() - before) + " on the timeline)";
                        break;
                    }
                    case EVTX_CSV: {
                        EvtxCsvParser ep = new EvtxCsvParser();
                        events.addAll(ep.parse(p));
                        absorbEvtx(res, ep, name, events.size() - before);
                        res.csvParsed++; module = "windows-eventlogs";
                        status = "ANALYSED (" + ep.rowCount() + " rows, " + (events.size() - before) + " on the timeline)";
                        break;
                    }
                    case NTFS_CSV: events.addAll(new NtfsCsvParser().parse(p)); module = "ntfs"; break;
                    case BTMP: events.addAll(new BtmpParser().parse(p)); module = "linux-auth"; break;
                    case WEB_ACCESS: events.addAll(new WebAccessLogParser().parse(p)); module = "web-logs"; break;
                    case PREFETCH_CSV: events.addAll(new PrefetchCsvParser().parse(p)); module = "prefetch"; break;
                    default: continue;
                }
            } catch (IOException ex) {
                res.files.add(new InvestigationResults.FileResult(ev.path(), c.label(), ev.size(), ev.sha256(), false, "FAILED - " + ex.getMessage(), 0));
                res.notes.add("Could not analyse " + name + ": " + ex.getMessage());
                continue;
            }
            int kept = events.size() - before;
            res.files.add(new InvestigationResults.FileResult(ev.path(), c.label(), ev.size(), ev.sha256(), true,
                    status.equals("ANALYSED") ? "ANALYSED (" + kept + " event(s))" : status, kept));
            analysedIdx.add(i);
            modules.add(module);
        }
        for (DerivedEvidence d : inv.derived()) res.derived.add(d);

        events = PathResolver.resolve(events);
        events.sort(Comparator.comparing(LogEvent::time));
        res.events = events;

        List<Rule> rules = List.of(new BruteForceRule(4), new MultiAccountRule(), new PersistenceRule(),
                SourceAnomalyRule.connectionsWithoutMetadata(),
                new NetworkShareRule(), new ArchiveBrowsingRule(), new SensitiveFolderRule(), new StagingArchiveRule(),
                new PasswordLoginToPasswordlessAccountRule(), new SuspiciousCommandRule(),
                new WindowsEventRule(), new WindowsActivityRule(), new WindowsCorrelationRule(),
                new ToolUsageRule(), new SensitiveFileAccessRule(), new FileDropRule(), new WebRequestRule(),
                new ShellbagSummaryRule(), new RegistryArtifactRule());
        List<Finding> findings = new ArrayList<>();
        for (Rule r : rules) findings.addAll(r.evaluate(events));
        findings = FindingEnricher.enrich(findings);
        findings.sort(Comparator.comparingInt((Finding f) -> -f.severity().ordinal()).thenComparing(f -> firstTime(f)));
        res.findings = findings;
        res.index();

        // Only files whose content was actually parsed are marked analysed.
        for (int i : analysedIdx) inv.evidence().set(i, inv.evidence().get(i).withAnalysed(true));
        for (String m : modules) if (!inv.modules().contains(m)) inv.modules().add(m);
        inv.setFindings(findings.size());
        mgr.audit(inv, "Analysed " + analysedIdx.size() + " file(s): " + events.size() + " events, " + res.unplaced.size() + " unplaced, " + findings.size() + " findings");

        ResultsView.writeFiles(mgr, inv, res);
        mgr.autosave(inv);
        return res;
    }

    private static void absorbEvtx(InvestigationResults res, EvtxCsvParser ep, String name, int kept) {
        for (String w : ep.warnings()) res.notes.add(w);
        res.unplaced.addAll(ep.unplaced());
        for (Map.Entry<EvtxCsvParser.Status, Integer> e : ep.statusCounts().entrySet()) res.statusTotals.merge(e.getKey(), e.getValue(), Integer::sum);
        List<Map.Entry<String, Integer>> es = new ArrayList<>(ep.eventInventory().entrySet());
        es.sort((a, b) -> b.getValue() - a.getValue());
        StringBuilder sb = new StringBuilder(ep.rowCount() + " rows, " + kept + " on the timeline");
        if (!ep.unplaced().isEmpty()) sb.append(", ").append(ep.unplaced().size()).append(" unplaced");
        sb.append("; most common: ");
        for (int i = 0; i < Math.min(es.size(), 12); i++) sb.append(i > 0 ? "; " : "").append(es.get(i).getKey()).append(" x").append(es.get(i).getValue());
        if (es.size() > 12) sb.append("; and ").append(es.size() - 12).append(" more event ids");
        res.inventory.put(name, sb.toString());
    }

    private static InvestigationResults.FileResult notUsable(Evidence ev, EvidenceClassifier.Classification c, DerivedEvidence d) {
        return new InvestigationResults.FileResult(ev.path(), c.label(), ev.size(), ev.sha256(), false,
                "NOT ANALYSED - " + (d == null ? "not converted or extracted yet" : d.status() + ": " + d.note()), 0);
    }

    private static String notUsableNote(String name, DerivedEvidence d) {
        return name + " was not analysed: " + (d == null ? "it has not been converted or extracted yet" : d.status() + " - " + d.note());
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

    /** Earliest evidence time of a finding (used for ordering and display). */
    static java.time.LocalDateTime firstTime(Finding f) {
        java.time.LocalDateTime t = null;
        for (LogEvent e : f.evidence()) if (e.time() != null && (t == null || e.time().isBefore(t))) t = e.time();
        return t == null ? java.time.LocalDateTime.MAX : t;
    }
}
