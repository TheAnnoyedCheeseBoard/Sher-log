package cases;

import dfir.EvtxCsvParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import model.Finding;
import model.LogEvent;

/**
 * Turns {@link InvestigationResults} into text: the screens the CLI prints (inventory, events, one event, timeline, findings,
 * summary) and the saved report. Every number shown for an event or finding is the same everywhere, so you can move between
 * "events", "timeline", "findings" and "event 12" without losing your place.
 */
public final class ResultsView {
    public static final int PAGE = 20;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
    private static final int REPORT_EVENT_LIMIT = 5000;
    private static final Duration RELATED = Duration.ofMinutes(10);

    private ResultsView() {}

    // ------------------------------------------------------------------ small helpers
    static String fmt(LocalDateTime t) { return t == null ? "(no timestamp)" : TIME.format(t); }

    static String clip(String s, int n) {
        if (s == null) return "";
        String t = s.replaceAll("\\s+", " ").trim();
        return t.length() <= n ? t : t.substring(0, Math.max(0, n - 3)) + "...";
    }

    static String eid(LogEvent e) { return e.attr("evtx_event_id"); }

    private static String who(LogEvent e) {
        String u = e.user() == null ? "" : e.user();
        return u + (e.ip() == null ? "" : (u.isEmpty() ? "" : "@") + e.ip());
    }

    /** One row of an event list. */
    static String row(InvestigationResults r, LogEvent e, boolean marks) {
        List<Integer> fs = marks ? r.findingsOf(e) : List.of();
        StringBuilder m = new StringBuilder();
        for (int f : fs) m.append(m.length() == 0 ? " [F" : ",F").append(f);
        if (m.length() > 0) m.append("]");
        return String.format("%5d  %-19s %-6s %-17s %-24s %s%s", r.numberOf(e), fmt(e.time()), eid(e), e.type(), clip(who(e), 24), clip(e.detail(), 72), m);
    }

    private static String header() {
        return String.format("%5s  %-19s %-6s %-17s %-24s %s", "#", "time (UTC)", "id", "type", "account / address", "detail");
    }

    // ------------------------------------------------------------------ A. evidence inventory
    public static String inventory(InvestigationResults r) {
        StringBuilder sb = new StringBuilder();
        sb.append("A. EVIDENCE INVENTORY (").append(r.files.size()).append(" file(s), ").append(r.analysedFiles()).append(" analysed)\n");
        int i = 0;
        for (InvestigationResults.FileResult f : r.files) {
            sb.append(String.format("%3d. %s%n     %s | %s | SHA-256 %s%n     %s%n", ++i, f.path(), f.label(), size(f.size()), f.sha256(), f.status()));
        }
        for (DerivedEvidence d : r.derived)
            sb.append("     derived: ").append(Path.of(d.sourcePath()).getFileName()).append(" -> ").append(d.derivedPath().isEmpty() ? "(none)" : Path.of(d.derivedPath()).getFileName())
              .append(" [").append(d.status()).append("] by ").append(d.tool()).append(" ").append(d.toolVersion()).append("\n");
        return sb.toString();
    }

    static String size(long b) {
        if (b < 1024) return b + " B";
        double v = b / 1024.0;
        String[] u = {"KB", "MB", "GB", "TB"};
        int k = 0;
        while (v >= 1024 && k < u.length - 1) { v /= 1024; k++; }
        return String.format(Locale.ROOT, "%.1f %s", v, u[k]);
    }

    // ------------------------------------------------------------------ B. events
    public static String eventsSummary(InvestigationResults r) {
        StringBuilder sb = new StringBuilder();
        sb.append("B. EXTRACTED EVENTS: ").append(r.events.size()).append(" on the timeline");
        if (!r.unplaced.isEmpty()) sb.append(", ").append(r.unplaced.size()).append(" unplaced (no usable timestamp or event id)");
        sb.append("\n");
        if (!r.statusTotals.isEmpty()) {
            sb.append("   Windows records understood: ");
            boolean first = true;
            for (EvtxCsvParser.Status s : EvtxCsvParser.Status.values()) {
                Integer n = r.statusTotals.get(s);
                if (n == null) continue;
                sb.append(first ? "" : ", ").append(n).append(" ").append(s.name().toLowerCase().replace('_', ' '));
                first = false;
            }
            sb.append("\n");
        }
        for (Map.Entry<String, String> e : r.inventory.entrySet()) sb.append("   ").append(e.getKey()).append(": ").append(e.getValue()).append("\n");
        return sb.toString();
    }

    /** One page of events, optionally filtered by a word (event id, type, account, address, process, command, file ...). */
    public static String eventsPage(InvestigationResults r, String filter, int page) {
        List<LogEvent> list = new ArrayList<>();
        String f = filter == null ? "" : filter.trim().toLowerCase();
        for (LogEvent e : r.events) if (f.isEmpty() || matches(e, f)) list.add(e);
        if (list.isEmpty()) return f.isEmpty() ? "No events.\n" : "No events match '" + filter + "'.\n";
        return pageOf(r, list, page, f.isEmpty() ? "events" : "events " + filter.trim(), false, "events");
    }

    public static String timelinePage(InvestigationResults r, int page) {
        if (r.events.isEmpty()) return "No events.\n";
        return pageOf(r, r.events, page, "timeline", true, "timeline");
    }

    private static String pageOf(InvestigationResults r, List<LogEvent> list, int page, String cmd, boolean marks, String title) {
        int pages = Math.max(1, (list.size() + PAGE - 1) / PAGE);
        int p = Math.min(Math.max(1, page), pages);
        StringBuilder sb = new StringBuilder();
        sb.append(title.equals("timeline") ? "CHRONOLOGICAL TIMELINE" : "EVENTS").append(" - page ").append(p).append(" of ").append(pages).append(" (").append(list.size()).append(" event(s))\n");
        sb.append(header()).append("\n");
        for (int i = (p - 1) * PAGE; i < Math.min(list.size(), p * PAGE); i++) sb.append(row(r, list.get(i), marks)).append("\n");
        sb.append(p < pages ? "Next: " + cmd + " " + (p + 1) + "   " : "").append("Details: event <number>\n");
        return sb.toString();
    }

    /** True if any event on the timeline has this Windows event id. */
    public static boolean hasEventId(InvestigationResults r, String id) {
        for (LogEvent e : r.events) if (eid(e).equals(id)) return true;
        return false;
    }

    private static boolean matches(LogEvent e, String f) {
        if (eid(e).equals(f) || e.type().name().toLowerCase().contains(f)) return true;
        if (e.detail() != null && e.detail().toLowerCase().contains(f)) return true;
        if (e.user() != null && e.user().toLowerCase().contains(f)) return true;
        if (e.ip() != null && e.ip().contains(f)) return true;
        if (e.source() != null && e.source().toLowerCase().contains(f)) return true;
        for (String k : new String[] {"process", "command", "task_name", "share_name", "service_name", "computer", "path"})
            if (e.attr(k).toLowerCase().contains(f)) return true;
        return false;
    }

    /** Everything known about one event, its evidence reference, and nearby related events. */
    public static String eventDetail(InvestigationResults r, int n) {
        if (n < 1 || n > r.events.size()) return "No event number " + n + ". Use 'events' to list them (1-" + r.events.size() + ").\n";
        LogEvent e = r.events.get(n - 1);
        StringBuilder sb = new StringBuilder();
        sb.append("EVENT #").append(n).append(" of ").append(r.events.size()).append("\n");
        sb.append("  Time:          ").append(fmt(e.time())).append(" (UTC unless the source has no time zone)\n");
        if (!eid(e).isEmpty())
            sb.append("  Event ID:      ").append(eid(e)).append(e.attr("provider").isEmpty() ? "" : "  (" + e.attr("provider") + ")")
              .append(e.attr("channel").isEmpty() ? "" : "  channel " + e.attr("channel")).append("\n");
        if (!e.attr("record_number").isEmpty() || !e.attr("event_record_id").isEmpty())
            sb.append("  Record IDs:    record number ").append(e.attr("record_number").isEmpty() ? "-" : e.attr("record_number"))
              .append(", event record id ").append(e.attr("event_record_id").isEmpty() ? "-" : e.attr("event_record_id")).append("\n");
        sb.append("  Type:          ").append(e.type()).append(e.attr("parse_status").isEmpty() ? "" : "   parse status: " + e.attr("parse_status")).append("\n");
        if (!e.attr("parse_note").isEmpty()) sb.append("  Parse note:    ").append(e.attr("parse_note")).append("\n");
        if (!e.attr("computer").isEmpty()) sb.append("  Computer:      ").append(e.attr("computer")).append("\n");
        sb.append("  Account:       ").append(e.user() == null || e.user().isEmpty() ? "-" : (e.attr("domain").isEmpty() ? "" : e.attr("domain") + "\\") + e.user()).append("\n");
        sb.append("  Address:       ").append(e.ip() == null ? "-" : e.ip()).append(e.attr("ip_raw").isEmpty() || e.attr("ip_raw").equals(e.ip()) ? "" : "   (as recorded: " + e.attr("ip_raw") + ")").append("\n");
        sb.append("  Detail:        ").append(e.detail()).append("\n");
        sb.append("  Source file:   ").append(e.source()).append("\n");
        if (!e.attr("raw_ref").isEmpty()) sb.append("  Raw reference: ").append(e.attr("raw_ref")).append("\n");
        if (!e.attr("original_evtx").isEmpty()) sb.append("  Original file: ").append(e.attr("original_evtx")).append("\n");
        StringBuilder extra = new StringBuilder(), fields = new StringBuilder();
        Set<String> skip = Set.of("evtx_event_id", "record_number", "event_record_id", "provider", "channel", "computer", "domain", "ip_raw", "raw_ref",
                "original_evtx", "parse_status", "parse_note", "payload", "csv_file", "remote_host", "payloaddata1", "payloaddata2", "payloaddata3", "payloaddata4", "payloaddata5", "payloaddata6");
        for (Map.Entry<String, String> a : e.attrs().entrySet()) {
            if (a.getKey().startsWith("field.")) fields.append("    ").append(a.getKey().substring(6)).append(" = ").append(clip(a.getValue(), 200)).append("\n");
            else if (!skip.contains(a.getKey())) extra.append("    ").append(a.getKey()).append(": ").append(clip(a.getValue(), 300)).append("\n");
        }
        if (extra.length() > 0) sb.append("  Extracted fields:\n").append(extra);
        if (fields.length() > 0) sb.append("  Named event data (from the original record):\n").append(fields);
        for (int i = 1; i <= 6; i++) if (!e.attr("payloaddata" + i).isEmpty()) sb.append("  PayloadData").append(i).append(": ").append(clip(e.attr("payloaddata" + i), 200)).append("\n");
        if (!e.attr("payload").isEmpty()) sb.append("  Original payload: ").append(clip(e.attr("payload"), 600)).append(e.attr("payload_truncated").isEmpty() ? "" : "  [shortened: " + e.attr("payload_truncated") + "]").append("\n");
        List<Integer> fs = r.findingsOf(e);
        if (!fs.isEmpty()) sb.append("  Supports findings: ").append(fs.stream().map(x -> "F" + x).toList()).append("  (use: findings <number>)\n");
        List<LogEvent> rel = related(r, e, 10);
        if (!rel.isEmpty()) {
            sb.append("  Related events (same account or address within ").append(RELATED.toMinutes()).append(" minutes):\n");
            for (LogEvent x : rel) sb.append("  ").append(row(r, x, false)).append("\n");
        }
        return sb.toString();
    }

    private static List<LogEvent> related(InvestigationResults r, LogEvent e, int max) {
        List<LogEvent> out = new ArrayList<>();
        boolean hasUser = e.user() != null && !e.user().isEmpty();
        if (!hasUser && e.ip() == null) return out;
        for (LogEvent x : r.events) {
            if (x == e || out.size() >= max) continue;
            if (Duration.between(e.time(), x.time()).abs().compareTo(RELATED) > 0) continue;
            boolean sameUser = hasUser && e.user().equalsIgnoreCase(x.user());
            boolean sameIp = e.ip() != null && e.ip().equals(x.ip());
            if (sameUser || sameIp) out.add(x);
        }
        return out;
    }

    // ------------------------------------------------------------------ C. timeline of key events
    public static String keyTimeline(InvestigationResults r, int max) {
        List<LogEvent> key = new ArrayList<>();
        for (Finding f : r.findings) {
            if (f.severity() == Finding.Severity.INFO) continue;
            for (LogEvent e : f.evidence()) if (r.numberOf(e) > 0 && !key.contains(e)) key.add(e);
        }
        key.sort(Comparator.comparingInt(r::numberOf));
        StringBuilder sb = new StringBuilder("C. TIMELINE OF KEY EVENTS (events that support a flagged finding, in time order)\n");
        if (key.isEmpty()) return sb.append("   No event supports a finding above INFORMATION level. Use 'timeline' for the full chronological list.\n").toString();
        sb.append(header()).append("\n");
        for (int i = 0; i < Math.min(key.size(), max); i++) sb.append(row(r, key.get(i), true)).append("\n");
        if (key.size() > max) sb.append("   ... ").append(key.size() - max).append(" more. ");
        sb.append("Use 'timeline' for every event in order.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ D. findings
    public static String findingsList(InvestigationResults r) {
        if (r.findings.isEmpty()) return "No findings.\n";
        StringBuilder sb = new StringBuilder("FINDINGS (" + r.findings.size() + ")\n");
        for (int i = 0; i < r.findings.size(); i++) {
            Finding f = r.findings.get(i);
            sb.append(String.format("  F%-3d %-6s severity | %-6s confidence | %s%n", i + 1, f.severity(), conf(f), clip(f.title(), 90)));
        }
        sb.append("Details: findings <number>\n");
        return sb.toString();
    }

    private static String conf(Finding f) { return f.confidence() == Finding.Confidence.UNSET ? "-" : f.confidence().name(); }

    public static String findingDetail(InvestigationResults r, int n) {
        if (n < 1 || n > r.findings.size()) return "No finding number " + n + ". Use 'findings' to list them (1-" + r.findings.size() + ").\n";
        Finding f = r.findings.get(n - 1);
        List<LogEvent> ev = f.evidence();
        StringBuilder sb = new StringBuilder();
        sb.append("F").append(n).append("  ").append(f.title()).append("\n");
        sb.append("  Severity:      ").append(f.severity()).append("   (how serious it would be if true)\n");
        sb.append("  Confidence:    ").append(conf(f)).append("   (how well the evidence supports it)\n");
        LocalDateTime first = AnalysisEngine.firstTime(f), last = null;
        for (LogEvent e : ev) if (e.time() != null && (last == null || e.time().isAfter(last))) last = e.time();
        sb.append("  Time:          ").append(first.equals(LocalDateTime.MAX) ? "-" : fmt(first)).append(last != null && !last.equals(first) ? "  to  " + fmt(last) : "").append("\n");
        sb.append("  Explanation:   ").append(f.description().replace("\n", "\n                 ")).append("\n");
        sb.append("  Why flagged:   ").append(f.why().isEmpty() ? "Matched rule '" + f.rule() + "'." : f.why()).append("\n");
        Set<String> ids = new LinkedHashSet<>(), files = new LinkedHashSet<>(), recs = new LinkedHashSet<>();
        for (LogEvent e : ev) {
            ids.add(eid(e).isEmpty() ? e.type().name() : eid(e));
            files.add(e.attr("original_evtx").isEmpty() ? e.source() : Path.of(e.attr("original_evtx")).getFileName().toString());
            String rec = e.attr("record_number").isEmpty() ? e.attr("event_record_id") : e.attr("record_number");
            if (!rec.isEmpty()) recs.add(e.source() + "#" + rec);
        }
        sb.append("  Event IDs:     ").append(String.join(", ", ids.stream().limit(12).toList())).append("\n");
        sb.append("  Evidence file: ").append(String.join(", ", files.stream().limit(6).toList())).append("\n");
        if (!recs.isEmpty()) sb.append("  Record IDs:    ").append(String.join(", ", recs.stream().limit(12).toList())).append(recs.size() > 12 ? ", ..." : "").append("\n");
        if (!ev.isEmpty()) {
            LogEvent e = ev.get(0);
            StringBuilder k = new StringBuilder();
            for (String key : new String[] {"user", "ip", "process", "command", "task_name", "task_action", "share_name", "service_name", "service_image", "credential_target", "group_name", "encryption_type_name", "auth_status", "logon_type"}) {
                String v = key.equals("user") ? (e.user() == null ? "" : e.user()) : key.equals("ip") ? (e.ip() == null ? "" : e.ip()) : e.attr(key);
                if (!v.isEmpty()) k.append(k.length() == 0 ? "" : "; ").append(key).append("=").append(clip(v, 100));
            }
            if (k.length() > 0) sb.append("  Key fields:    ").append(k).append("  (first supporting event)\n");
        }
        sb.append("  Supporting events (").append(Math.min(ev.size(), 8)).append(" of ").append(ev.size()).append("):\n");
        for (int i = 0; i < Math.min(ev.size(), 8); i++) {
            LogEvent e = ev.get(i);
            sb.append(r.numberOf(e) > 0 ? row(r, e, false) : "    -  " + fmt(e.time()) + " " + e.type() + " " + clip(e.detail(), 80)).append("\n");
        }
        if (ev.size() > 8) sb.append("    ... ").append(ev.size() - 8).append(" more (see the report or 'events')\n");
        if (!ev.isEmpty() && !first.equals(LocalDateTime.MAX)) {
            LogEvent anchor = ev.get(0);
            List<LogEvent> rel = new ArrayList<>();
            for (LogEvent x : related(r, anchor, 12)) if (!ev.contains(x) && rel.size() < 5) rel.add(x);
            if (!rel.isEmpty()) {
                sb.append("  Related events (same account or address nearby, not part of the evidence):\n");
                for (LogEvent x : rel) sb.append(row(r, x, false)).append("\n");
            }
        }
        return sb.toString();
    }

    public static String allFindings(InvestigationResults r, int detailMax) {
        StringBuilder sb = new StringBuilder("D. FINDINGS (" + r.findings.size() + ")\n");
        if (r.findings.isEmpty()) return sb.append("   None.\n").toString();
        int shown = 0;
        for (int i = 0; i < r.findings.size(); i++) {
            Finding f = r.findings.get(i);
            if (f.severity() == Finding.Severity.INFO || shown >= detailMax) continue;
            sb.append(findingDetail(r, i + 1)).append("\n");
            shown++;
        }
        sb.append(findingsList(r));
        return sb.toString();
    }

    // ------------------------------------------------------------------ E. summary
    public static String summary(InvestigationResults r) {
        StringBuilder sb = new StringBuilder("E. INVESTIGATION SUMMARY\n");
        sb.append("What was observed:\n");
        if (r.events.isEmpty()) sb.append("  - No events were extracted. ");
        else {
            sb.append("  - ").append(r.events.size()).append(" event(s) from ").append(r.analysedFiles()).append(" analysed file(s), between ")
              .append(fmt(r.events.get(0).time())).append(" and ").append(fmt(r.events.get(r.events.size() - 1).time())).append(".\n");
            Map<String, Integer> types = new TreeMap<>();
            for (LogEvent e : r.events) types.merge(e.type().name(), 1, Integer::sum);
            List<Map.Entry<String, Integer>> es = new ArrayList<>(types.entrySet());
            es.sort((a, b) -> b.getValue() - a.getValue());
            sb.append("  - Most common event types: ");
            for (int i = 0; i < Math.min(8, es.size()); i++) sb.append(i > 0 ? ", " : "").append(es.get(i).getKey()).append(" x").append(es.get(i).getValue());
            sb.append(".\n");
        }
        sb.append("What may be suspicious:\n");
        int flagged = 0;
        for (int i = 0; i < r.findings.size() && flagged < 10; i++) {
            Finding f = r.findings.get(i);
            if (f.severity() == Finding.Severity.INFO) continue;
            sb.append("  - F").append(i + 1).append(" [").append(f.severity()).append(" severity, ").append(conf(f)).append(" confidence] ").append(clip(f.title(), 100)).append("\n");
            flagged++;
        }
        if (flagged == 0) sb.append("  - Nothing above INFORMATION level was flagged. That does not mean nothing happened: only the checks Sherlock has were run.\n");
        sb.append("What supports it:\n  - Each finding lists the events behind it, with evidence file and record ids ('findings <number>', 'event <number>'). The raw records are in timeline/events.csv.\n");
        sb.append("What is unknown or limited:\n");
        int generic = 0;
        Map<String, Integer> ids = new TreeMap<>();
        for (LogEvent e : r.events) if (e.type() == LogEvent.Type.WINDOWS_EVENT) { generic++; ids.merge(eid(e), 1, Integer::sum); }
        if (generic > 0) {
            List<Map.Entry<String, Integer>> es = new ArrayList<>(ids.entrySet());
            es.sort((a, b) -> b.getValue() - a.getValue());
            sb.append("  - ").append(generic).append(" Windows event(s) have no dedicated analysis yet and are kept as generic events (most common ids: ");
            for (int i = 0; i < Math.min(5, es.size()); i++) sb.append(i > 0 ? ", " : "").append(es.get(i).getKey()).append(" x").append(es.get(i).getValue());
            sb.append("). Browse them with 'events <id>'.\n");
        }
        if (!r.unplaced.isEmpty()) sb.append("  - ").append(r.unplaced.size()).append(" record(s) had no usable timestamp or event id and are not on the timeline (listed in the report).\n");
        int notAnalysed = r.files.size() - r.analysedFiles();
        if (notAnalysed > 0) sb.append("  - ").append(notAnalysed).append(" evidence file(s) were recognised or recorded but not analysed (see the inventory for each reason).\n");
        sb.append("  - Findings are leads, not conclusions. Severity says how serious something would be if true; confidence says how well the evidence supports it.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ whole screen shown after scan / analyze
    public static String screen(InvestigationResults r) {
        StringBuilder sb = new StringBuilder();
        sb.append("\n==================================================\n");
        sb.append(" INVESTIGATION RESULTS  ").append(r.caseId).append("  ").append(r.caseName).append("\n");
        sb.append("==================================================\n");
        sb.append(inventory(r)).append("\n");
        if (!r.notes.isEmpty()) {
            sb.append("Notes (").append(r.notes.size()).append("):\n");
            for (int i = 0; i < Math.min(8, r.notes.size()); i++) sb.append("  - ").append(clip(r.notes.get(i), 220)).append("\n");
            if (r.notes.size() > 8) sb.append("  ... ").append(r.notes.size() - 8).append(" more in the report\n");
            sb.append("\n");
        }
        sb.append(eventsSummary(r));
        if (!r.events.isEmpty()) {
            sb.append(header()).append("\n");
            for (int i = 0; i < Math.min(15, r.events.size()); i++) sb.append(row(r, r.events.get(i), true)).append("\n");
            if (r.events.size() > 15) sb.append("   ... ").append(r.events.size() - 15).append(" more. Use 'events' (paged), 'events <word>' to filter, 'event <number>' for full details.\n");
        }
        sb.append("\n").append(keyTimeline(r, 25)).append("\n");
        sb.append(allFindings(r, 10)).append("\n");
        sb.append(summary(r));
        if (!r.reportPath.isEmpty()) sb.append("\nReport saved: ").append(r.reportPath).append("\nEvents (all fields): ").append(r.eventsCsvPath).append("\n");
        sb.append("Commands: events | event <n> | timeline | findings | findings <n> | info <n> | analyze | save | quit\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ saved report and exports
    public static String report(InvestigationResults r) {
        StringBuilder sb = new StringBuilder();
        sb.append("SHERLOCK DFIR ANALYZER - INVESTIGATION REPORT\n=============================================\n\n");
        sb.append("1. CASE INFORMATION\n");
        sb.append("  Case ID:        ").append(r.caseId).append("\n  Case name:      ").append(r.caseName).append("\n  Status:         ").append(r.caseStatus).append("\n");
        sb.append("  Created:        ").append(r.created).append("\n  Last updated:   ").append(r.lastUpdated).append("\n  Report created: ").append(r.generatedAt).append("\n");
        sb.append("  Original evidence is only read; conversions and extractions are written to the case's derived/ folder.\n\n");

        sb.append("2. EVIDENCE INVENTORY\n");
        sb.append(inventory(r).replace("A. EVIDENCE INVENTORY", "   Files")).append("\n");

        sb.append("3. FILE HASHES\n");
        for (InvestigationResults.FileResult f : r.files) sb.append("  ").append(f.sha256()).append("  ").append(f.path()).append("\n");
        if (!r.derived.isEmpty()) {
            sb.append("  Derived files (made by Sherlock from the originals above):\n");
            for (DerivedEvidence d : r.derived)
                sb.append("  ").append(d.derivedSha256().isEmpty() ? "(none)" : d.derivedSha256()).append("  ").append(d.derivedPath().isEmpty() ? "(not produced)" : d.derivedPath())
                  .append("\n      from ").append(d.sourcePath()).append(" (").append(d.sourceSha256()).append(")\n      ").append(d.tool()).append(" ").append(d.toolVersion())
                  .append(", ").append(d.processedAt()).append(", ").append(d.status()).append(d.note().isEmpty() ? "" : " - " + d.note()).append("\n");
        }
        sb.append("\n4. PROCESSING SUMMARY\n");
        sb.append("  Evidence files: ").append(r.files.size()).append(", analysed: ").append(r.analysedFiles()).append(", not analysed: ").append(r.files.size() - r.analysedFiles()).append("\n");
        EvidenceProcessor.Summary p = r.processing;
        if (p.evtxDiscovered > 0) sb.append("  EVTX: ").append(p.evtxDiscovered).append(" discovered, ").append(p.evtxConverted).append(" converted, ").append(p.evtxAlready).append(" already converted, ")
                .append(p.evtxPartial).append(" partial, ").append(p.evtxFailed).append(" failed, ").append(p.evtxUnsupported).append(" unsupported\n");
        if (p.hivesDiscovered > 0) sb.append("  Registry hives: ").append(p.hivesDiscovered).append(" discovered, ").append(p.hivesExtracted).append(" extracted, ").append(p.hivesEmpty).append(" empty, ")
                .append(p.hivesAlready).append(" already extracted, ").append(p.hivesPartial).append(" partial, ").append(p.hivesFailed).append(" failed, ").append(p.hivesUnsupported).append(" unsupported\n");
        sb.append("  Events on the timeline: ").append(r.events.size()).append(", unplaced records: ").append(r.unplaced.size()).append(", findings: ").append(r.findings.size()).append("\n");
        sb.append(eventsSummary(r).replace("B. EXTRACTED EVENTS: ", "  Extracted events: "));
        if (!r.notes.isEmpty()) { sb.append("  Notes:\n"); for (String n : r.notes) sb.append("    - ").append(n).append("\n"); }

        sb.append("\n5. EXTRACTED EVENT RECORDS (chronological");
        if (r.events.size() > REPORT_EVENT_LIMIT) sb.append("; first ").append(REPORT_EVENT_LIMIT).append(" of ").append(r.events.size()).append(" - all of them are in timeline/events.csv");
        sb.append(")\n").append(header()).append("\n");
        for (int i = 0; i < Math.min(r.events.size(), REPORT_EVENT_LIMIT); i++) sb.append(row(r, r.events.get(i), true)).append("\n");
        if (!r.unplaced.isEmpty()) {
            sb.append("\n  Records without a usable timestamp or event id (kept, not on the timeline):\n");
            for (int i = 0; i < Math.min(r.unplaced.size(), 500); i++) {
                LogEvent e = r.unplaced.get(i);
                sb.append("    ").append(e.attr("parse_status")).append("  id ").append(eid(e).isEmpty() ? "-" : eid(e)).append("  ").append(e.attr("raw_ref")).append("  ").append(clip(e.detail(), 100)).append("\n");
            }
        }

        sb.append("\n6. CHRONOLOGICAL TIMELINE OF KEY EVENTS\n").append(keyTimeline(r, 500).replaceFirst("^C\\. [^\\n]*\\n", ""));

        sb.append("\n7. INVESTIGATION FINDINGS\n").append(findingsList(r).replaceFirst("^FINDINGS[^\\n]*\\n", ""));
        sb.append("\n8. EVIDENCE SUPPORTING EACH FINDING\n");
        for (int i = 0; i < r.findings.size(); i++) sb.append("\n").append(findingDetail(r, i + 1));

        sb.append("\n9. LIMITATIONS AND UNSUPPORTED ARTIFACTS\n");
        for (InvestigationResults.FileResult f : r.files)
            if (!f.analysed()) sb.append("  - ").append(Path.of(f.path()).getFileName()).append(" (").append(f.label()).append("): ").append(f.status()).append("\n");
        for (String l : LIMITATIONS) sb.append("  - ").append(l).append("\n");

        sb.append("\n10. FINAL INVESTIGATION SUMMARY\n").append(summary(r).replaceFirst("^E\\. [^\\n]*\\n", ""));
        return sb.toString();
    }

    private static final String[] LIMITATIONS = {
        "Windows events with no dedicated handling are preserved as generic events with their fields, but are not interpreted or analysed by any rule.",
        "Supported Windows event ids: 4688, 4698-4702, 4768, 4769, 5140-5145, 4799, 5379-5382, 4624, 4625, 4720, 7045, 1102, 104, 1149, 4104 and SmartScreen records.",
        "Event 1149 shows the RDP service accepted a connection; it does not prove an interactive session. Event 4688 command lines exist only if command-line auditing was enabled.",
        "Shellbags show Explorer folder navigation or namespace references; they do not prove a file was opened, copied, executed or exfiltrated.",
        "Run, RunOnce, TypedPaths and RecentDocs times are the registry key's last-write time, not the time an individual value was added. RecentDocs uses an unvalidated regipy plugin. OpenSavePidlMRU is not supported.",
        "Registry transaction logs (.LOG1/.LOG2) are not replayed; very recent registry changes may be missing from extracted hives.",
        "Raw $MFT, $J and Prefetch files are recognised but must be converted with MFTECmd / PECmd first; only the converted CSV is analysed.",
        "Findings are leads to check, not conclusions. Rules use fixed thresholds and patterns and can be wrong in both directions."
    };

    /** Writes findings.txt, timeline.csv, events.csv and the report into the case folder and records their paths. */
    public static void writeFiles(InvestigationManager mgr, Investigation inv, InvestigationResults r) throws IOException {
        Path dir = mgr.caseDir(inv.caseId());
        for (String sub : new String[] {"findings", "timeline", "reports"}) Files.createDirectories(dir.resolve(sub));

        StringBuilder f = new StringBuilder("Case " + inv.caseId() + " - " + inv.name() + "\nEvents parsed: " + r.events.size() + ", findings: " + r.findings.size() + "\n\n");
        for (int i = 0; i < r.findings.size(); i++) f.append(findingDetail(r, i + 1)).append("\n");
        Files.writeString(dir.resolve("findings").resolve("findings.txt"), f.toString());

        StringBuilder t = new StringBuilder("time,type,user,ip,detail,source\n");
        for (LogEvent e : r.events) t.append(fmt(e.time())).append(',').append(e.type()).append(',').append(q(e.user())).append(',').append(q(e.ip())).append(',').append(q(e.detail())).append(',').append(q(e.source())).append('\n');
        Path timeline = dir.resolve("timeline").resolve("timeline.csv");
        Files.writeString(timeline, t.toString());

        StringBuilder x = new StringBuilder("number,time,type,event_id,record_number,event_record_id,computer,domain,user,ip,process,command,detail,parse_status,source,raw_ref\n");
        List<LogEvent> all = new ArrayList<>(r.events);
        all.addAll(r.unplaced);
        for (LogEvent e : all)
            x.append(r.numberOf(e)).append(',').append(fmt(e.time())).append(',').append(e.type()).append(',').append(q(eid(e))).append(',').append(q(e.attr("record_number"))).append(',')
             .append(q(e.attr("event_record_id"))).append(',').append(q(e.attr("computer"))).append(',').append(q(e.attr("domain"))).append(',').append(q(e.user())).append(',').append(q(e.ip())).append(',')
             .append(q(e.attr("process"))).append(',').append(q(e.attr("command"))).append(',').append(q(e.detail())).append(',').append(q(e.attr("parse_status"))).append(',')
             .append(q(e.source())).append(',').append(q(e.attr("raw_ref"))).append('\n');
        Path eventsCsv = dir.resolve("timeline").resolve("events.csv");
        Files.writeString(eventsCsv, x.toString());

        r.timelineCsvPath = timeline.toString();
        r.eventsCsvPath = eventsCsv.toString();
        Path report = dir.resolve("reports").resolve("investigation-report.txt");
        r.reportPath = report.toString();
        Files.writeString(report, report(r));
    }

    private static String q(String s) { return s == null ? "" : "\"" + s.replace("\"", "\"\"") + "\""; }
}
