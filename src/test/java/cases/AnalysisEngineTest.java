package cases;

import static dfir.EvtxFixture.SEC;
import static dfir.EvtxFixture.data;

import dfir.EvtxFixture;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import junit.framework.TestCase;
import model.Finding;
import model.LogEvent;

/** The whole pipeline: evidence folder -> events -> timeline -> findings -> screens and the saved report. */
public class AnalysisEngineTest extends TestCase {
    private Path root, evidence;
    private InvestigationManager mgr;
    private Investigation inv;

    @Override
    protected void setUp() throws IOException {
        root = Files.createTempDirectory("engine");
        evidence = Files.createDirectories(root.resolve("evidence"));
        mgr = new InvestigationManager(root.resolve("investigations"));
        inv = mgr.create("test");
        System.setProperty("sherlock.evtxecmd", "");        // never try a real converter in tests
    }

    @Override
    protected void tearDown() { System.clearProperty("sherlock.evtxecmd"); }

    private InvestigationResults run(EvtxFixture f) throws IOException {
        f.write(evidence, "Security-fixture.csv");
        mgr.scan(inv, evidence, false);
        return AnalysisEngine.run(mgr, inv, 2026);
    }

    private static EvtxFixture intruder() {
        EvtxFixture f = new EvtxFixture();
        for (int i = 0; i < 6; i++)
            f.row("2026-03-10 10:00:" + String.format("%02d", i * 5), "4625", SEC, "Security", data("TargetUserName", "admin", "LogonType", "3", "IpAddress", "10.6.6.6", "Status", "0xc000006d"));
        return f.row("2026-03-10 10:05:00", "4624", SEC, "Security", data("TargetUserName", "svc", "LogonType", "3", "IpAddress", "10.6.6.6"))
                .row("2026-03-10 10:07:00", "4688", SEC, "Security", data("SubjectUserName", "svc", "NewProcessName", "C:\\Windows\\System32\\ntdsutil.exe", "CommandLine", "ntdsutil ifm create full c:\\t"))
                .row("2026-03-10 09:00:00", "4672", SEC, "Security", data("SubjectUserName", "svc", "PrivilegeList", "SeBackupPrivilege"))
                .row("bad", "4688", SEC, "Security", data("NewProcessName", "x.exe"));
    }

    public void testTimelineIsChronologicalAndEveryRowIsAccountedFor() throws IOException {
        InvestigationResults r = run(intruder());
        assertEquals(10, r.events.size() + r.unplaced.size());
        assertEquals(1, r.unplaced.size());
        for (int i = 1; i < r.events.size(); i++) assertFalse(r.events.get(i).time().isBefore(r.events.get(i - 1).time()));
        assertEquals(4672, Integer.parseInt(r.events.get(0).attr("evtx_event_id")));      // the 09:00 event sorts first although written last
        for (int i = 0; i < r.events.size(); i++) assertEquals(i + 1, r.numberOf(r.events.get(i)));
    }

    public void testFindingsCarryEvidenceReferencesAndSeparateSeverityAndConfidence() throws IOException {
        InvestigationResults r = run(intruder());
        Finding brute = null;
        for (Finding f : r.findings) if (f.title().startsWith("Brute force")) brute = f;
        assertNotNull(brute);
        assertEquals(Finding.Severity.HIGH, brute.severity());
        assertTrue(brute.confidence() != Finding.Confidence.UNSET);
        assertEquals(6, brute.evidence().size());
        for (LogEvent e : brute.evidence()) {
            assertTrue(r.numberOf(e) > 0);
            assertFalse(e.attr("record_number").isEmpty());
            assertFalse(e.attr("raw_ref").isEmpty());
            assertFalse(r.findingsOf(e).isEmpty());
        }
        String detail = ResultsView.findingDetail(r, r.findings.indexOf(brute) + 1);
        for (String needle : new String[] {"Severity:", "Confidence:", "Time:", "Explanation:", "Why flagged:", "Event IDs:", "Evidence file:", "Record IDs:", "Key fields:", "Supporting events"})
            assertTrue(needle, detail.contains(needle));
    }

    public void testRunningTwiceDoesNotDuplicateEvents() throws IOException {
        InvestigationResults a = run(intruder());
        InvestigationResults b = AnalysisEngine.run(mgr, inv, 2026);
        assertEquals(a.events.size(), b.events.size());
        assertEquals(a.findings.size(), b.findings.size());
        List<String> rows = Files.readAllLines(mgr.caseDir(inv.caseId()).resolve("timeline").resolve("events.csv"));
        assertEquals(1 + a.events.size() + a.unplaced.size(), rows.size());
    }

    public void testReportHasAllTenSectionsHashesAndEvidenceReferences() throws IOException {
        InvestigationResults r = run(intruder());
        String report = Files.readString(Path.of(r.reportPath));
        for (String h : new String[] {"1. CASE INFORMATION", "2. EVIDENCE INVENTORY", "3. FILE HASHES", "4. PROCESSING SUMMARY", "5. EXTRACTED EVENT RECORDS",
                "6. CHRONOLOGICAL TIMELINE OF KEY EVENTS", "7. INVESTIGATION FINDINGS", "8. EVIDENCE SUPPORTING EACH FINDING", "9. LIMITATIONS AND UNSUPPORTED ARTIFACTS",
                "10. FINAL INVESTIGATION SUMMARY"})
            assertTrue(h, report.contains(h));
        assertTrue(report.contains(r.files.get(0).sha256()));
        assertTrue(report.contains("Security-fixture.csv row"));
        assertTrue(report.contains("MISSING_TIMESTAMP"));                 // the unplaced record is listed, not lost
    }

    public void testOrdinaryActivityRaisesNothingAboveInformation() throws IOException {
        EvtxFixture f = new EvtxFixture()
                .row("2026-03-10 08:55:00", "4624", SEC, "Security", data("TargetUserName", "alice", "LogonType", "2", "IpAddress", "-"))
                .row("2026-03-10 08:56:00", "4688", SEC, "Security", data("SubjectUserName", "alice", "NewProcessName", "C:\\Windows\\System32\\notepad.exe", "CommandLine", "notepad.exe"))
                .row("2026-03-10 08:57:00", "4634", SEC, "Security", data("TargetUserName", "alice", "LogonType", "2"));
        InvestigationResults r = run(f);
        for (Finding x : r.findings) assertEquals(x.title(), Finding.Severity.INFO, x.severity());
        assertEquals(3, r.events.size());
        assertTrue(ResultsView.summary(r).contains("Nothing above INFORMATION level was flagged"));
    }

    public void testRecognisedButUnreadableFilesAreNeverReportedAsAnalysed() throws IOException {
        Files.write(evidence.resolve("$MFT"), "FILE0 raw mft bytes".getBytes(StandardCharsets.ISO_8859_1));
        Files.write(evidence.resolve("UsrClass.dat.LOG1"), "log".getBytes(StandardCharsets.ISO_8859_1));
        InvestigationResults r = run(intruder());
        int notAnalysed = 0;
        for (InvestigationResults.FileResult f : r.files) {
            String n = Path.of(f.path()).getFileName().toString();
            if (n.equals("$MFT") || n.equals("UsrClass.dat.LOG1")) {
                assertFalse(n, f.analysed());
                assertTrue(f.status(), f.status().startsWith("NOT ANALYSED"));
                notAnalysed++;
            }
        }
        assertEquals(2, notAnalysed);
        for (Evidence e : inv.evidence())
            if (e.path().endsWith("$MFT") || e.path().endsWith(".LOG1")) assertFalse(e.analysed());
        assertTrue(ResultsView.inventory(r).contains("NOT ANALYSED"));
    }

    public void testPagingFilteringAndSingleEventView() throws IOException {
        EvtxFixture f = new EvtxFixture();
        for (int i = 0; i < 45; i++) f.row("2026-03-10 10:" + String.format("%02d", i) + ":00", i % 2 == 0 ? "4672" : "4634", SEC, "Security", data("SubjectUserName", "u" + i));
        InvestigationResults r = run(f);
        assertEquals(45, r.events.size());
        String p1 = ResultsView.eventsPage(r, "", 1), p3 = ResultsView.eventsPage(r, "", 3);
        assertTrue(p1.contains("page 1 of 3"));
        assertTrue(p3.contains("page 3 of 3"));
        assertEquals("title + header + 20 rows + footer", 23, p1.split("\n").length);
        assertTrue(ResultsView.eventsPage(r, "4634", 1).contains("(22 event(s))"));
        String one = ResultsView.eventDetail(r, 1);
        assertTrue(one.contains("Raw reference:"));
        assertTrue(one.contains("Original payload:"));
        assertTrue(one.contains("Named event data"));
        assertTrue(ResultsView.eventDetail(r, 999).contains("No event number"));
    }
}
