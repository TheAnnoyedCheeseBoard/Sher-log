package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import junit.framework.TestCase;
import model.LogEvent;
import model.LogEvent.Type;

public class EvtxCsvParserTest extends TestCase {
    private static final String HEADER = "RecordNumber,TimeCreated,EventId,Provider,Channel,Computer,UserName,RemoteHost,PayloadData1,Payload\n";

    private Path csv(String rows) throws IOException {
        Path f = Files.createTempFile("evtx", ".csv");
        Files.write(f, (HEADER + rows).getBytes(StandardCharsets.UTF_8));
        f.toFile().deleteOnExit();
        return f;
    }

    private static LogEvent first(List<LogEvent> l, Type t) {
        for (LogEvent e : l) if (e.type() == t) return e;
        return null;
    }

    public void testPrivateIpLogonIsKeptWithItsIp() throws IOException {
        Path f = csv("1,2025-01-24 10:11:00.1234567,4624,Microsoft-Windows-Security-Auditing,Security,PC,x,WIN10 (10.1.2.3),Target: PC\\\\Dutch,\n");
        List<LogEvent> ev = new EvtxCsvParser().parse(f);
        LogEvent e = first(ev, Type.LOGIN_SUCCESS);
        assertNotNull("private-IP logon must not be discarded", e);
        assertEquals("10.1.2.3", e.ip());
        assertEquals("4624", e.attr("evtx_event_id"));
        assertEquals("WIN10 (10.1.2.3)", e.attr("remote_host"));
    }

    public void testLoopbackAndMissingIpAreKeptWithoutAnIp() throws IOException {
        Path f = csv("1,2025-01-24 10:11:00,4625,Microsoft-Windows-Security-Auditing,Security,PC,x,CTO-FILESVR (127.0.0.1),,\n"
                + "2,2025-01-24 10:12:00,4625,Microsoft-Windows-Security-Auditing,Security,PC,x,,,\n");
        List<LogEvent> ev = new EvtxCsvParser().parse(f);
        assertEquals(2, ev.size());
        assertNull(ev.get(0).ip());
        assertEquals("CTO-FILESVR (127.0.0.1)", ev.get(0).attr("remote_host"));
        assertEquals(Type.FAILED_PASSWORD, ev.get(1).type());
    }

    public void testEvent1149IsAConnectionNotAnInteractiveLogin() throws IOException {
        Path f = csv("1,2025-01-24 10:15:14,1149,Microsoft-Windows-TerminalServices-RemoteConnectionManager,Operational,PC,\\Dutch,,,\"{\"\"Param3\"\":\"\"203.0.113.77\"\"}\"\n");
        LogEvent e = first(new EvtxCsvParser().parse(f), Type.RDP_CONNECTION);
        assertNotNull(e);
        assertEquals("203.0.113.77", e.ip());
        assertTrue(e.detail().contains("does not prove an interactive session"));
        assertEquals("Dutch", e.user());
    }

    public void testSourceLabelOriginalPathAndTimestampArePreserved() throws IOException {
        Path f = csv("1,2025-01-24 10:28:41.5000000,1102,Microsoft-Windows-Eventlog,Security,PC,PC\\\\Dutch,,,\n");
        List<LogEvent> ev = new EvtxCsvParser().parse(f, "Security.evtx", "/evidence/Security.evtx");
        LogEvent e = ev.get(0);
        assertEquals(Type.LOG_CLEARED, e.type());
        assertEquals("Security.evtx", e.source());
        assertEquals("/evidence/Security.evtx", e.attr("original_evtx"));
        assertEquals(f.getFileName().toString(), e.attr("csv_file"));
        assertEquals(2025, e.time().getYear());
        assertEquals(28, e.time().getMinute());
    }

    public void testMissingColumnsProduceWarningsNotACrash() throws IOException {
        Path f = Files.createTempFile("evtx", ".csv");
        Files.write(f, "TimeCreated,EventId\n2025-01-24 10:11:00,4625\n".getBytes(StandardCharsets.UTF_8));
        f.toFile().deleteOnExit();
        EvtxCsvParser p = new EvtxCsvParser();
        List<LogEvent> ev = p.parse(f);
        assertEquals(1, ev.size());                   // the failed logon is still recorded
        assertTrue(p.warnings().size() >= 3);          // provider, username, remotehost, payload are missing
    }

    public void testNotAnEvtxCsvIsRejectedClearly() throws IOException {
        Path f = Files.createTempFile("x", ".csv");
        Files.write(f, "a,b,c\n1,2,3\n".getBytes(StandardCharsets.UTF_8));
        f.toFile().deleteOnExit();
        try {
            new EvtxCsvParser().parse(f);
            fail("expected IOException");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().contains("EvtxECmd"));
        }
    }

    public void testSmartScreenPathLayersOfBackslashesAreFlattened() {
        String payload = "{\"EventData\":{\"Data\":{\"#text\":\"{\\\"$type\\\":\\\"isFileSupported\\\",\\\"path\\\":\\\"C:\\\\\\\\Users\\\\\\\\Dutch\\\\\\\\Downloads\\\\\\\\Everything.exe\\\"}\"}}}";
        assertEquals("C:\\Users\\Dutch\\Downloads\\Everything.exe", EvtxCsvParser.smartScreenPath(payload));
    }

    public void testEventInventoryCountsEveryRowAndUnrecognisedEventsAreStillKept() throws IOException {
        Path f = csv("1,2025-01-24 10:11:00,4688,Microsoft-Windows-Security-Auditing,Security,PC,x,,,\n"
                + "2,2025-01-24 10:11:01,4688,Microsoft-Windows-Security-Auditing,Security,PC,x,,,\n"
                + "3,2025-01-24 10:11:02,7036,Service Control Manager,System,PC,x,,,\n");
        EvtxCsvParser p = new EvtxCsvParser();
        List<LogEvent> ev = p.parse(f);
        assertEquals("unrecognised events are kept as generic events, not dropped", 3, ev.size());
        assertEquals(Type.PROCESS_CREATED, ev.get(0).type());          // 4688 now has a dedicated type
        assertEquals(Type.WINDOWS_EVENT, ev.get(2).type());            // 7036 does not, and is kept as a generic event
        assertEquals(3, p.rowCount());
        assertEquals(Integer.valueOf(2), p.eventInventory().get("4688 (Security-Auditing)"));
        assertEquals(Integer.valueOf(1), p.eventInventory().get("7036 (Service Control Manager)"));
    }
}
