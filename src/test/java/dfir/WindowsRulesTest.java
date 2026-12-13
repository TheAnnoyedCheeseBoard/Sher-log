package dfir;

import static dfir.EvtxFixture.SEC;
import static dfir.EvtxFixture.data;
import static dfir.EvtxFixture.userData;

import dfir.rules.BruteForceRule;
import dfir.rules.FindingEnricher;
import dfir.rules.SuspiciousCommandRule;
import dfir.rules.WindowsActivityRule;
import dfir.rules.WindowsCorrelationRule;
import dfir.rules.WindowsEventRule;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import junit.framework.TestCase;
import model.Finding;
import model.Finding.Confidence;
import model.Finding.Severity;
import model.LogEvent;

/** Detection and correlation on realistic Windows events: real indicators are flagged, ordinary activity is not. */
public class WindowsRulesTest extends TestCase {

    private static List<LogEvent> events(EvtxFixture f) throws IOException {
        List<LogEvent> ev = new ArrayList<>(new EvtxCsvParser().parse(f.write()));
        ev.sort(Comparator.comparing(LogEvent::time));
        return ev;
    }

    private static List<Finding> flagged(List<Finding> all) {
        List<Finding> out = new ArrayList<>();
        for (Finding f : all) if (f.severity() != Severity.INFO) out.add(f);
        return out;
    }

    private static List<Finding> all(List<LogEvent> ev) {
        List<Finding> f = new ArrayList<>();
        f.addAll(new WindowsActivityRule().evaluate(ev));
        f.addAll(new WindowsCorrelationRule().evaluate(ev));
        f.addAll(new WindowsEventRule().evaluate(ev));
        f.addAll(new SuspiciousCommandRule().evaluate(ev));
        f.addAll(new BruteForceRule(4).evaluate(ev));
        return FindingEnricher.enrich(f);
    }

    private static String task(String command, String args) {
        return "&lt;Task&gt;&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;" + command + "&lt;/Command&gt;&lt;Arguments&gt;" + args + "&lt;/Arguments&gt;&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;";
    }

    public void testRiskyScheduledTaskIsFlaggedButAVendorUpdaterOnlyListed() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 09:00:00", "4702", SEC, "Security", data("SubjectUserName", "SYSTEM", "TaskName", "\\Google\\Update",
                        "TaskContent", task("C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe", "/ua")))
                .row("2026-03-10 09:05:00", "4702", SEC, "Security", data("SubjectUserName", "bob", "TaskName", "\\Updater",
                        "TaskContent", task("powershell.exe", "-enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA"))));
        List<Finding> fl = flagged(new WindowsActivityRule().evaluate(ev));
        assertEquals(1, fl.size());
        assertTrue(fl.get(0).title().contains("\\Updater"));
        assertEquals(Severity.MEDIUM, fl.get(0).severity());
        assertEquals(Confidence.MEDIUM, fl.get(0).confidence());
        assertTrue(fl.get(0).description().contains("not proof of compromise"));
    }

    public void testOrdinaryActivityProducesNoFlaggedFindings() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 08:55:00", "4624", SEC, "Security", data("TargetUserName", "alice", "LogonType", "2", "IpAddress", "-"))
                .row("2026-03-10 08:56:00", "4688", SEC, "Security", data("SubjectUserName", "alice", "NewProcessName", "C:\\Windows\\System32\\notepad.exe", "CommandLine", "notepad.exe a.txt"))
                .row("2026-03-10 08:57:00", "4688", SEC, "Security", data("SubjectUserName", "alice", "NewProcessName", "C:\\Windows\\System32\\svchost.exe", "CommandLine", "svchost.exe -k netsvcs"))
                .row("2026-03-10 08:58:00", "4769", SEC, "Security", data("TargetUserName", "alice@F.LOCAL", "ServiceName", "DC01$", "TicketEncryptionType", "0x12", "Status", "0x0", "IpAddress", "10.0.0.5"))
                .row("2026-03-10 08:59:00", "5140", SEC, "Security", data("SubjectUserName", "alice", "IpAddress", "10.0.0.5", "ShareName", "\\\\*\\IPC$"))
                .row("2026-03-10 09:00:00", "4799", SEC, "Security", data("SubjectUserName", "alice", "TargetUserName", "Users", "CallerProcessName", "C:\\Windows\\System32\\svchost.exe"))
                .row("2026-03-10 09:01:00", "5379", SEC, "Security", data("SubjectUserName", "alice", "TargetName", "Microsoft_OC1:user=a"))
                .row("2026-03-10 09:02:00", "7045", "Service Control Manager", "System", data("ServiceName", "TrustedInstaller", "ImagePath", "C:\\Windows\\servicing\\TrustedInstaller.exe")));
        List<Finding> f = all(ev);
        assertTrue("nothing here should be flagged above INFO: " + flagged(f), flagged(f).isEmpty());
        assertFalse(f.isEmpty());                                  // but it is still summarised, so the records are visible
    }

    public void testCredentialDatabaseToolingIsHighSeverityWithMediumConfidence() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "4688", SEC, "Security", data("SubjectUserName", "svc", "NewProcessName", "C:\\Windows\\System32\\ntdsutil.exe",
                        "CommandLine", "ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\Temp\\x\" q q")));
        List<Finding> fl = flagged(all(ev));
        assertEquals(1, fl.size());
        assertEquals(Severity.HIGH, fl.get(0).severity());
        assertEquals(Confidence.MEDIUM, fl.get(0).confidence());   // severity and confidence are different things
        assertTrue(fl.get(0).why().length() > 0);
    }

    public void testDiscoveryCommandsAreInformationOnlyWithLowConfidence() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "4688", SEC, "Security", data("SubjectUserName", "bob", "NewProcessName", "C:\\Windows\\System32\\whoami.exe", "CommandLine", "whoami /all")));
        List<Finding> f = all(ev);
        assertEquals(1, f.size());
        assertEquals(Severity.INFO, f.get(0).severity());
        assertEquals(Confidence.LOW, f.get(0).confidence());
    }

    public void testRc4TicketBurstIsFlaggedLowConfidenceAndAesTicketsAreNot() throws IOException {
        EvtxFixture rc4 = new EvtxFixture(), aes = new EvtxFixture();
        for (int i = 0; i < 6; i++) {
            String t = "2026-03-10 10:11:" + String.format("%02d", i * 5);
            rc4.row(t, "4769", SEC, "Security", data("TargetUserName", "bob@F.LOCAL", "ServiceName", "MSSQLSvc/sql" + i, "TicketEncryptionType", "0x17", "Status", "0x0", "IpAddress", "10.1.1.1"));
            aes.row(t, "4769", SEC, "Security", data("TargetUserName", "bob@F.LOCAL", "ServiceName", "MSSQLSvc/sql" + i, "TicketEncryptionType", "0x12", "Status", "0x0", "IpAddress", "10.1.1.1"));
        }
        List<Finding> fl = flagged(new WindowsActivityRule().evaluate(events(rc4)));
        assertEquals(1, fl.size());
        assertEquals(Confidence.LOW, fl.get(0).confidence());
        assertTrue(fl.get(0).description().contains("legitimately use RC4"));
        // six AES tickets to different services are only listed (still below the "many different services" threshold of 10)
        assertTrue(flagged(new WindowsActivityRule().evaluate(events(aes))).isEmpty());
    }

    public void testRepeatedKerberosFailuresNeedFiveToBeFlagged() throws IOException {
        EvtxFixture four = new EvtxFixture(), five = new EvtxFixture();
        for (int i = 0; i < 5; i++) {
            String t = "2026-03-10 10:00:" + String.format("%02d", i * 10);
            EvtxFixture target = i < 4 ? four : null;
            five.row(t, "4768", SEC, "Security", data("TargetUserName", "bob", "ServiceName", "krbtgt", "Status", "0x18", "IpAddress", "10.2.2.2"));
            if (target != null) four.row(t, "4768", SEC, "Security", data("TargetUserName", "bob", "ServiceName", "krbtgt", "Status", "0x18", "IpAddress", "10.2.2.2"));
        }
        assertTrue(flagged(new WindowsActivityRule().evaluate(events(four))).isEmpty());
        List<Finding> fl = flagged(new WindowsActivityRule().evaluate(events(five)));
        assertEquals(1, fl.size());
        assertTrue(fl.get(0).description().contains("wrong password"));
    }

    public void testNetworkSharesAndCredentialBursts() throws IOException {
        EvtxFixture f = new EvtxFixture()
                .row("2026-03-10 10:00:00", "5142", SEC, "Security", data("SubjectUserName", "bob", "ShareName", "stage$", "SharePath", "C:\\Temp\\x"))
                .row("2026-03-10 10:01:00", "5140", SEC, "Security", data("SubjectUserName", "bob", "IpAddress", "10.3.3.3", "ShareName", "\\\\*\\C$"))
                .row("2026-03-10 10:02:00", "5140", SEC, "Security", data("SubjectUserName", "bob", "IpAddress", "10.3.3.3", "ShareName", "\\\\*\\IPC$"));
        for (int i = 0; i < 10; i++) f.row("2026-03-10 11:00:" + String.format("%02d", i * 3), "5379", SEC, "Security", data("SubjectUserName", "bob", "TargetName", "cred" + i));
        List<Finding> fl = flagged(new WindowsActivityRule().evaluate(events(f)));
        boolean created = false, admin = false, ipc = false, burst = false;
        for (Finding x : fl) {
            if (x.title().startsWith("Network share created")) created = true;
            if (x.title().contains("C$")) admin = true;
            if (x.title().contains("IPC$")) ipc = true;
            if (x.title().startsWith("Many Credential Manager reads")) { burst = true; assertEquals(Confidence.LOW, x.confidence()); }
        }
        assertTrue(created);
        assertTrue(admin);
        assertFalse("IPC$ is routine and must not be flagged", ipc);
        assertTrue(burst);
    }

    public void testGroupEnumerationIsFlaggedOnlyForUnusualCallers() throws IOException {
        List<LogEvent> normal = events(new EvtxFixture().row("2026-03-10 10:00:00", "4799", SEC, "Security",
                data("SubjectUserName", "bob", "TargetUserName", "Administrators", "CallerProcessName", "C:\\Windows\\System32\\svchost.exe")));
        assertTrue(flagged(new WindowsActivityRule().evaluate(normal)).isEmpty());
        List<LogEvent> odd = events(new EvtxFixture().row("2026-03-10 10:00:00", "4799", SEC, "Security",
                data("SubjectUserName", "bob", "TargetUserName", "Administrators", "CallerProcessName", "C:\\Users\\Public\\t.exe")));
        List<Finding> fl = flagged(new WindowsActivityRule().evaluate(odd));
        assertEquals(1, fl.size());
        assertEquals(Confidence.LOW, fl.get(0).confidence());
    }

    public void testServicesOnlyUnusualImagesAreFlagged() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "7045", "Service Control Manager", "System", data("ServiceName", "Good", "ImagePath", "C:\\Program Files\\App\\app.exe"))
                .row("2026-03-10 10:01:00", "7045", "Service Control Manager", "System", data("ServiceName", "Bad", "ImagePath", "%COMSPEC% /c C:\\Users\\Public\\r.bat")));
        List<Finding> fl = flagged(new WindowsEventRule().evaluate(ev));
        assertEquals(1, fl.size());
        assertTrue(fl.get(0).title().contains("Bad"));
    }

    public void testRemoteLogonFollowedByUnusualActivityIsCorrelated() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "4624", SEC, "Security", data("TargetUserName", "svc", "LogonType", "3", "IpAddress", "10.5.5.5"))
                .row("2026-03-10 10:10:00", "4688", SEC, "Security", data("SubjectUserName", "svc", "NewProcessName", "C:\\Windows\\System32\\vssadmin.exe", "CommandLine", "vssadmin create shadow /for=C:")));
        List<Finding> f = new WindowsCorrelationRule().evaluate(ev);
        assertEquals(1, f.size());
        assertEquals(2, f.get(0).evidence().size());
        assertEquals(Confidence.MEDIUM, f.get(0).confidence());
        assertTrue(f.get(0).description().contains("does not prove"));
    }

    public void testNoCorrelationWhenTooFarApartOrLogonIsLocal() throws IOException {
        String risky = "vssadmin create shadow /for=C:";
        List<LogEvent> late = events(new EvtxFixture()
                .row("2026-03-10 08:00:00", "4624", SEC, "Security", data("TargetUserName", "svc", "LogonType", "3", "IpAddress", "10.5.5.5"))
                .row("2026-03-10 10:10:00", "4688", SEC, "Security", data("SubjectUserName", "svc", "NewProcessName", "C:\\x\\vssadmin.exe", "CommandLine", risky)));
        assertTrue(new WindowsCorrelationRule().evaluate(late).isEmpty());
        List<LogEvent> local = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "4624", SEC, "Security", data("TargetUserName", "svc", "LogonType", "2", "IpAddress", "-"))
                .row("2026-03-10 10:10:00", "4688", SEC, "Security", data("SubjectUserName", "svc", "NewProcessName", "C:\\x\\vssadmin.exe", "CommandLine", risky)));
        assertTrue(new WindowsCorrelationRule().evaluate(local).isEmpty());
    }

    public void testWindowsFailedLogonsThenSuccessFromTheSameAddress() throws IOException {
        EvtxFixture f = new EvtxFixture();
        for (int i = 0; i < 6; i++)
            f.row("2026-03-10 10:00:" + String.format("%02d", i * 5), "4625", SEC, "Security", data("TargetUserName", "admin", "LogonType", "3", "IpAddress", "10.6.6.6"));
        f.row("2026-03-10 10:05:00", "4624", SEC, "Security", data("TargetUserName", "admin", "LogonType", "3", "IpAddress", "10.6.6.6"));
        List<Finding> fl = flagged(new BruteForceRule(4).evaluate(events(f)));
        assertEquals(2, fl.size());   // the brute force itself, and the successful login that followed
    }

    public void testSeverityAndConfidenceAreIndependentAndAlwaysSet() throws IOException {
        List<LogEvent> ev = events(new EvtxFixture()
                .row("2026-03-10 10:00:00", "1149", "Microsoft-Windows-TerminalServices-RemoteConnectionManager", "Operational", userData("Param1", "bob", "Param3", "10.7.7.7"))
                .row("2026-03-10 10:05:00", "1102", "Microsoft-Windows-Eventlog", "Security", "{\"UserData\":{\"LogFileCleared\":{\"SubjectUserName\":\"bob\"}}}"));
        boolean rdp = false, cleared = false;
        for (Finding f : all(ev)) {
            assertTrue("confidence must always be set: " + f.title(), f.confidence() != Confidence.UNSET);
            assertTrue(f.why().length() > 0);
            if (f.title().startsWith("RDP network connection")) { rdp = true; assertEquals(Severity.MEDIUM, f.severity()); assertEquals(Confidence.LOW, f.confidence()); }
            if (f.title().startsWith("Event log cleared")) { cleared = true; assertEquals(Severity.HIGH, f.severity()); assertEquals(Confidence.HIGH, f.confidence()); }
        }
        assertTrue(rdp);
        assertTrue(cleared);
    }
}
