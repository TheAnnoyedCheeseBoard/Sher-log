package dfir;

import static dfir.EvtxFixture.SEC;
import static dfir.EvtxFixture.data;
import static dfir.EvtxFixture.userData;

import java.io.IOException;
import java.util.List;
import junit.framework.TestCase;
import model.LogEvent;
import model.LogEvent.Type;

/** Event-by-event extraction from EvtxECmd CSV: named EventData, fallbacks, preservation, and parse status. */
public class EvtxEventExtractionTest extends TestCase {
    private static final String T = "2026-03-10 10:00:00.1234567";

    private LogEvent one(EvtxFixture f) throws IOException {
        List<LogEvent> ev = new EvtxCsvParser().parse(f.write());
        assertEquals(1, ev.size());
        return ev.get(0);
    }

    public void testProcessCreation4688() throws IOException {
        LogEvent e = one(new EvtxFixture().row(T, "4688", SEC, "Security", data("SubjectUserName", "bob", "SubjectDomainName", "FORELA",
                "NewProcessName", "C:\\Windows\\System32\\cmd.exe", "CommandLine", "cmd /c whoami", "ParentProcessName", "C:\\Windows\\explorer.exe",
                "NewProcessId", "0x1f4", "ProcessId", "0x2a0")));
        assertEquals(Type.PROCESS_CREATED, e.type());
        assertEquals("bob", e.user());
        assertEquals("FORELA", e.attr("domain"));
        assertEquals("C:\\Windows\\System32\\cmd.exe", e.attr("process"));
        assertEquals("cmd /c whoami", e.attr("command"));
        assertEquals("C:\\Windows\\explorer.exe", e.attr("parent_process"));
        assertEquals("0x1f4", e.attr("process_id"));
        assertEquals("PARSED", e.attr("parse_status"));
    }

    public void testCommandLineFallsBackToExecutableInfoWhenEventDataIsBroken() throws IOException {
        LogEvent e = one(new EvtxFixture().full(T, "4688", SEC, "Security", "{broken json", "", "", "", "", "C:\\Windows\\System32\\calc.exe", ""));
        assertEquals(Type.PROCESS_CREATED, e.type());
        assertEquals("C:\\Windows\\System32\\calc.exe", e.attr("command"));
        assertEquals("PARSED", e.attr("parse_status"));
    }

    public void testScheduledTaskUpdate4702ExtractsNameActionAndXml() throws IOException {
        String xml = "&lt;Task&gt;&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;C:\\Tools\\run.exe&lt;/Command&gt;&lt;Arguments&gt;-x 1&lt;/Arguments&gt;&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;";
        LogEvent e = one(new EvtxFixture().row(T, "4702", SEC, "Security", data("SubjectUserName", "bob", "TaskName", "\\Updater", "TaskContent", xml)));
        assertEquals(Type.SCHEDULED_TASK, e.type());
        assertEquals("\\Updater", e.attr("task_name"));
        assertEquals("C:\\Tools\\run.exe -x 1", e.attr("task_action"));
        assertTrue(e.attr("task_xml").contains("<Command>"));
        assertEquals("updated", e.attr("task_event"));
    }

    public void testKerberosTicketsExtractServiceEncryptionAndStatus() throws IOException {
        LogEvent tgs = one(new EvtxFixture().row(T, "4769", SEC, "Security", data("TargetUserName", "svc@FORELA.LOCAL", "ServiceName", "MSSQLSvc/sql1:1433",
                "TicketEncryptionType", "0x17", "Status", "0x0", "IpAddress", "::ffff:10.1.2.3")));
        assertEquals(Type.KERBEROS_TICKET, tgs.type());
        assertEquals("svc", tgs.user());                       // realm split off the account name
        assertEquals("FORELA.LOCAL", tgs.attr("domain"));
        assertEquals("MSSQLSvc/sql1:1433", tgs.attr("service_name"));
        assertEquals("0x17", tgs.attr("encryption_type"));
        assertEquals("RC4-HMAC", tgs.attr("encryption_type_name"));
        assertEquals("10.1.2.3", tgs.ip());
        LogEvent tgt = one(new EvtxFixture().row(T, "4768", SEC, "Security", data("TargetUserName", "bob", "TargetDomainName", "FORELA", "ServiceName", "krbtgt",
                "TicketEncryptionType", "0x12", "Status", "0x18", "IpAddress", "10.9.9.9")));
        assertEquals("0x18", tgt.attr("auth_status"));
        assertEquals("AES256", tgt.attr("encryption_type_name"));
    }

    public void testNetworkShareEvents5140And5142() throws IOException {
        LogEvent access = one(new EvtxFixture().row(T, "5140", SEC, "Security", data("SubjectUserName", "bob", "IpAddress", "10.0.0.7", "IpPort", "5000",
                "ShareName", "\\\\*\\C$", "ShareLocalPath", "\\??\\C:\\")));
        assertEquals(Type.NETWORK_SHARE, access.type());
        assertEquals("\\\\*\\C$", access.attr("share_name"));
        assertEquals("10.0.0.7", access.ip());
        LogEvent created = one(new EvtxFixture().row(T, "5142", SEC, "Security", data("SubjectUserName", "bob", "ShareName", "data$", "SharePath", "C:\\data")));
        assertEquals("data$", created.attr("share_name"));
        assertEquals("C:\\data", created.attr("share_path"));
    }

    public void testGroupEnumerationAndCredentialAccess() throws IOException {
        LogEvent g = one(new EvtxFixture().row(T, "4799", SEC, "Security", data("SubjectUserName", "bob", "TargetUserName", "Administrators", "TargetDomainName", "Builtin",
                "CallerProcessName", "C:\\Users\\Public\\x.exe", "CallerProcessId", "0x10")));
        assertEquals(Type.GROUP_ENUMERATION, g.type());
        assertEquals("Administrators", g.attr("group_name"));
        assertEquals("C:\\Users\\Public\\x.exe", g.attr("process"));
        LogEvent c = one(new EvtxFixture().row(T, "5379", SEC, "Security", data("SubjectUserName", "bob", "TargetName", "WindowsLive:target=x", "CountOfCredentialsReturned", "1")));
        assertEquals(Type.CREDENTIAL_ACCESS, c.type());
        assertEquals("WindowsLive:target=x", c.attr("credential_target"));
    }

    public void testLogonsKeepPrivateAndMissingAddresses() throws IOException {
        LogEvent ok = one(new EvtxFixture().row(T, "4624", SEC, "Security", data("TargetUserName", "bob", "TargetDomainName", "F", "LogonType", "3", "IpAddress", "192.168.1.5", "WorkstationName", "WS")));
        assertEquals(Type.LOGIN_SUCCESS, ok.type());
        assertEquals("192.168.1.5", ok.ip());
        assertEquals("3", ok.attr("logon_type"));
        LogEvent local = one(new EvtxFixture().row(T, "4624", SEC, "Security", data("TargetUserName", "bob", "LogonType", "2", "IpAddress", "-")));
        assertNull(local.ip());
        assertEquals("-", local.attr("ip_raw"));
        LogEvent bad = one(new EvtxFixture().row(T, "4625", SEC, "Security", data("TargetUserName", "bob", "LogonType", "3", "IpAddress", "::1", "Status", "0xc000006d")));
        assertEquals(Type.FAILED_PASSWORD, bad.type());
        assertEquals("0xc000006d", bad.attr("auth_status"));
    }

    public void testServiceAccountScriptRdpAndLogClear() throws IOException {
        LogEvent svc = one(new EvtxFixture().row(T, "7045", "Service Control Manager", "System", data("ServiceName", "Evil", "ImagePath", "C:\\Users\\Public\\e.exe", "StartType", "auto start")));
        assertEquals(Type.SERVICE_INSTALLED, svc.type());
        assertEquals("C:\\Users\\Public\\e.exe", svc.attr("service_image"));
        LogEvent user = one(new EvtxFixture().row(T, "4720", SEC, "Security", data("TargetUserName", "newbie", "SubjectUserName", "admin")));
        assertEquals(Type.USER_CREATED, user.type());
        assertEquals("newbie", user.user());
        assertEquals("admin", user.attr("created_by"));
        LogEvent ps = one(new EvtxFixture().row(T, "4104", "Microsoft-Windows-PowerShell", "Operational", data("ScriptBlockText", "Get-Process", "ScriptBlockId", "id1")));
        assertEquals(Type.SCRIPT_BLOCK, ps.type());
        assertEquals("Get-Process", ps.attr("command"));
        LogEvent rdp = one(new EvtxFixture().row(T, "1149", "Microsoft-Windows-TerminalServices-RemoteConnectionManager", "Operational", userData("Param1", "bob", "Param2", "F", "Param3", "10.5.5.5")));
        assertEquals(Type.RDP_CONNECTION, rdp.type());
        assertEquals("10.5.5.5", rdp.ip());
        assertTrue(rdp.detail().contains("does not prove an interactive session"));
        LogEvent clr = one(new EvtxFixture().row(T, "1102", "Microsoft-Windows-Eventlog", "Security", "{\"UserData\":{\"LogFileCleared\":{\"SubjectUserName\":\"bob\"}}}"));
        assertEquals(Type.LOG_CLEARED, clr.type());
        assertEquals("bob", clr.user());
    }

    public void testPayloadDataIsUsedWhenNamedFieldsAreMissing() throws IOException {
        // no Payload at all, only EvtxECmd's mapped PayloadData and RemoteHost
        LogEvent e = one(new EvtxFixture().full(T, "4624", SEC, "Security", "", "", "WIN10 (10.2.2.2)", "Target: FORELA\\carol", "LogonType 10", "", ""));
        assertEquals("carol", e.user());
        assertEquals("10.2.2.2", e.ip());
        assertEquals("10", e.attr("logon_type"));
    }

    public void testEveryReadableRecordIsPreservedAndTraceable() throws IOException {
        EvtxFixture f = new EvtxFixture()
                .row(T, "4688", SEC, "Security", data("NewProcessName", "a.exe"))
                .row(T, "4672", SEC, "Security", data("SubjectUserName", "x", "PrivilegeList", "SeDebugPrivilege"))   // no dedicated handling
                .row(T, "9999", "Some-Provider", "Operational", data("Foo", "bar"))
                .row("not-a-time", "4624", SEC, "Security", data("TargetUserName", "x", "LogonType", "2"))
                .row(T, "", SEC, "Security", "");
        EvtxCsvParser p = new EvtxCsvParser();
        List<LogEvent> ev = p.parse(f.write(), "SECURITY.evtx", "/evidence/SECURITY.evtx");
        assertEquals(5, p.rowCount());
        assertEquals("nothing may be silently dropped", 5, ev.size() + p.unplaced().size());
        assertEquals(3, ev.size());
        assertEquals(2, p.unplaced().size());
        assertEquals(1, p.statusCounts().get(EvtxCsvParser.Status.PARSED).intValue());
        assertEquals(2, p.statusCounts().get(EvtxCsvParser.Status.UNSUPPORTED).intValue());
        assertEquals(1, p.statusCounts().get(EvtxCsvParser.Status.MISSING_TIMESTAMP).intValue());
        assertEquals(1, p.statusCounts().get(EvtxCsvParser.Status.INVALID).intValue());

        LogEvent generic = ev.get(1);
        assertEquals(Type.WINDOWS_EVENT, generic.type());
        assertEquals("UNSUPPORTED", generic.attr("parse_status"));
        assertEquals("SeDebugPrivilege", generic.attr("field.PrivilegeList"));        // fields kept even without a rule
        assertEquals("4672", generic.attr("evtx_event_id"));

        LogEvent first = ev.get(0);
        assertEquals("SECURITY.evtx", first.source());
        assertEquals("/evidence/SECURITY.evtx", first.attr("original_evtx"));
        assertEquals("101", first.attr("record_number"));
        assertEquals("5101", first.attr("event_record_id"));
        assertTrue(first.attr("raw_ref").contains("SECURITY.evtx record 101"));
        assertTrue(first.attr("payload").contains("NewProcessName"));
        assertEquals("MISSING_TIMESTAMP", p.unplaced().get(0).attr("parse_status"));
    }

    public void testPartialWhenAnExpectedFieldIsMissing() throws IOException {
        LogEvent e = one(new EvtxFixture().row(T, "4702", SEC, "Security", data("SubjectUserName", "bob")));   // no task name
        assertEquals(Type.SCHEDULED_TASK, e.type());
        assertEquals("PARTIAL", e.attr("parse_status"));
        assertTrue(e.attr("parse_note").contains("task name"));
    }

    public void testGenericEventsBeyondTheLimitAreCountedAndReportedNotSilentlyLost() throws IOException {
        System.setProperty("sherlock.max.generic.events", "2");
        try {
            EvtxFixture f = new EvtxFixture();
            for (int i = 0; i < 5; i++) f.row(T, "9000", "P", "C", data("n", String.valueOf(i)));
            f.row(T, "4688", SEC, "Security", data("NewProcessName", "a.exe"));
            EvtxCsvParser p = new EvtxCsvParser();
            List<LogEvent> ev = p.parse(f.write());
            assertEquals(3, ev.size());                         // 2 generic kept + the typed event, which is never capped
            assertEquals(6, p.rowCount());
            boolean warned = false;
            for (String w : p.warnings()) if (w.contains("3 unrecognised event(s)")) warned = true;
            assertTrue("the limit must be reported", warned);
        } finally {
            System.clearProperty("sherlock.max.generic.events");
        }
    }
}
