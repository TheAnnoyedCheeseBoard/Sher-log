package cases;

import dfir.EvtxCsvParser;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.Finding;
import model.LogEvent;

/**
 * Everything one analysis run produced, in a form the CLI commands and the report can all read: the chronological events
 * (numbered 1..n, the same numbers everywhere), records that could not be placed on the timeline, findings (numbered F1..),
 * and an honest account of what happened to every evidence file.
 */
public final class InvestigationResults {
    /** What happened to one evidence file. analysed is true only if its content was actually parsed. */
    public record FileResult(String path, String label, long size, String sha256, boolean analysed, String status, int events) {}

    public String caseId = "", caseName = "", caseStatus = "";
    public Instant created, lastUpdated, generatedAt = Instant.now();
    public final List<FileResult> files = new ArrayList<>();
    public final List<DerivedEvidence> derived = new ArrayList<>();
    public List<LogEvent> events = new ArrayList<>();
    public final List<LogEvent> unplaced = new ArrayList<>();
    public List<Finding> findings = new ArrayList<>();
    public final List<String> notes = new ArrayList<>();
    public final Map<String, String> inventory = new LinkedHashMap<>();
    public final Map<EvtxCsvParser.Status, Integer> statusTotals = new EnumMap<>(EvtxCsvParser.Status.class);
    public EvidenceProcessor.Summary processing = new EvidenceProcessor.Summary();
    public int csvParsed, hivesParsed, evtxSeen, evtxUsable, evtxNotUsable;
    /** Where the saved report and CSV exports are, once written. */
    public String reportPath = "", eventsCsvPath = "", timelineCsvPath = "";

    private final Map<LogEvent, Integer> numbers = new IdentityHashMap<>();
    private final Map<LogEvent, List<Integer>> findingNumbers = new IdentityHashMap<>();

    /** Call after events and findings are final: assigns event numbers and links events to the findings they support. */
    public void index() {
        numbers.clear();
        findingNumbers.clear();
        for (int i = 0; i < events.size(); i++) numbers.put(events.get(i), i + 1);
        for (int f = 0; f < findings.size(); f++)
            for (LogEvent e : findings.get(f).evidence()) {
                List<Integer> l = findingNumbers.computeIfAbsent(e, k -> new ArrayList<>());
                if (!l.contains(f + 1)) l.add(f + 1);
            }
    }

    /** 1-based event number, or 0 if the event is not on the timeline. */
    public int numberOf(LogEvent e) { return numbers.getOrDefault(e, 0); }

    public List<Integer> findingsOf(LogEvent e) { return findingNumbers.getOrDefault(e, List.of()); }

    public int analysedFiles() {
        int n = 0;
        for (FileResult f : files) if (f.analysed()) n++;
        return n;
    }
}
