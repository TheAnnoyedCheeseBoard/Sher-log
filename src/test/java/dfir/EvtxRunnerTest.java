package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import junit.framework.TestCase;

/** Tests the runner against a small FAKE EvtxECmd shell script (the real tool needs .NET and is not available to the tests). */
public class EvtxRunnerTest extends TestCase {
    private Path dir;
    private Path tool;

    @Override
    protected void setUp() throws IOException {
        dir = Files.createTempDirectory("evtxrunner");
        tool = dir.resolve("EvtxECmd");
        // Mimics: EvtxECmd -f <file> --csv <dir> --csvf <name>. Behaviour depends on the input file name.
        String script = "#!/bin/sh\n"
                + "while [ $# -gt 0 ]; do case \"$1\" in -f) F=\"$2\"; shift 2;; --csv) D=\"$2\"; shift 2;; --csvf) N=\"$2\"; shift 2;; *) shift;; esac; done\n"
                + "echo \"EvtxECmd version 1.2.3.4\"\n"
                + "case \"$(basename \"$F\")\" in\n"
                + "  crash.evtx) echo boom >&2; exit 3;;\n"
                + "  zero.evtx) : > \"$D/$N\";;\n"
                + "  header.evtx) echo 'TimeCreated,EventId' > \"$D/$N\";;\n"
                + "  nocsv.evtx) ;;\n"
                + "  *) printf 'TimeCreated,EventId\\n2025-01-01 00:00:00,4624\\n2025-01-01 00:00:01,4625\\n' > \"$D/$N\";;\n"
                + "esac\nexit 0\n";
        Files.write(tool, script.getBytes(StandardCharsets.UTF_8));
        tool.toFile().setExecutable(true);
        System.setProperty("sherlock.evtxecmd", tool.toString());
    }

    @Override
    protected void tearDown() {
        System.clearProperty("sherlock.evtxecmd");
        System.clearProperty("sherlock.dotnet");
    }

    private boolean canRunShell() { return Files.isExecutable(Path.of("/bin/sh")); }

    private Path evtx(String name, boolean validHeader) throws IOException {
        Path f = dir.resolve(name);
        Files.write(f, (validHeader ? "ElfFile\0\0\0\0data" : "garbage").getBytes(StandardCharsets.ISO_8859_1));
        return f;
    }

    public void testSuccessRecordsVersionAndRecordCount() throws IOException {
        if (!canRunShell()) return;
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("ok.evtx", true), dir.resolve("out"), "abcdef0123456789");
        assertEquals(Outcome.SUCCESS, r.status());
        assertEquals("1.2.3.4", r.toolVersion());
        assertEquals(2L, r.records());
        assertTrue(r.csv().getFileName().toString().equals("ok-abcdef01.csv"));
    }

    public void testHeaderOnlyCsvIsPartial() throws IOException {
        if (!canRunShell()) return;
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("header.evtx", true), dir.resolve("out"), null);
        assertEquals(Outcome.PARTIAL, r.status());
        assertNotNull(r.csv());
    }

    public void testZeroByteCsvFails() throws IOException {
        if (!canRunShell()) return;
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("zero.evtx", true), dir.resolve("out"), null);
        assertEquals(Outcome.FAILED, r.status());
        assertNull(r.csv());
    }

    public void testMissingCsvAndToolCrashFail() throws IOException {
        if (!canRunShell()) return;
        assertEquals(Outcome.FAILED, EvtxRunner.convertWithResult(evtx("nocsv.evtx", true), dir.resolve("out"), null).status());
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("crash.evtx", true), dir.resolve("out"), null);
        assertEquals(Outcome.FAILED, r.status());
        assertTrue(r.message().contains("exit 3"));
    }

    public void testInvalidEvtxIsRejectedWithoutRunningTheTool() throws IOException {
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("bad.evtx", false), dir.resolve("out"), null);
        assertEquals(Outcome.FAILED, r.status());
        assertTrue(r.message().contains("ElfFile"));
    }

    public void testNotConfiguredAndMissingToolAreUnsupported() throws IOException {
        System.setProperty("sherlock.evtxecmd", "");
        assertEquals(Outcome.UNSUPPORTED, EvtxRunner.convertWithResult(evtx("a.evtx", true), dir.resolve("out"), null).status());
        System.setProperty("sherlock.evtxecmd", dir.resolve("nope.dll").toString());
        assertEquals(Outcome.UNSUPPORTED, EvtxRunner.convertWithResult(evtx("a.evtx", true), dir.resolve("out"), null).status());
    }

    public void testMissingDotnetRuntimeIsUnsupported() throws IOException {
        Path dll = dir.resolve("EvtxECmd.dll");
        Files.write(dll, "x".getBytes(StandardCharsets.UTF_8));
        System.setProperty("sherlock.evtxecmd", dll.toString());
        System.setProperty("sherlock.dotnet", dir.resolve("no-such-dotnet").toString());
        EvtxRunner.Result r = EvtxRunner.convertWithResult(evtx("a.evtx", true), dir.resolve("out"), null);
        assertEquals(Outcome.UNSUPPORTED, r.status());
        assertTrue(r.message().contains(".NET"));
    }

    public void testOriginalIsNeverModified() throws IOException {
        if (!canRunShell()) return;
        Path f = evtx("keep.evtx", true);
        byte[] before = Files.readAllBytes(f);
        EvtxRunner.convertWithResult(f, dir.resolve("out"), null);
        assertTrue(java.util.Arrays.equals(before, Files.readAllBytes(f)));
    }


    public void testConfigFileIsFoundThroughTheConfigFileProperty() throws IOException {
        Path cfg = dir.resolve("custom.properties");
        Files.write(cfg, "regipy=/opt/venv/bin/regipy-plugins-run\nevtxecmd=/opt/EvtxECmd/EvtxECmd.dll\n".getBytes(StandardCharsets.UTF_8));
        System.clearProperty("sherlock.evtxecmd");
        System.setProperty("sherlock.configfile", cfg.toString());
        try {
            ToolConfig.reload();
            // an environment variable would (correctly) override the file, so only check what the environment does not set
            if (System.getenv("SHERLOCK_REGIPY") == null) assertEquals("/opt/venv/bin/regipy-plugins-run", ToolConfig.regipy());
            if (System.getenv("SHERLOCK_EVTXECMD") == null) assertEquals("/opt/EvtxECmd/EvtxECmd.dll", ToolConfig.evtxecmd());
            assertTrue(ToolConfig.configSource().endsWith("custom.properties"));
        } finally {
            System.clearProperty("sherlock.configfile");
            ToolConfig.reload();
        }
    }

    public void testMissingConfigFileIsReportedWithWhereItLooked() {
        System.setProperty("sherlock.configfile", dir.resolve("does-not-exist.properties").toString());
        try {
            ToolConfig.reload();
            assertTrue(ToolConfig.configSource().startsWith("none found") || ToolConfig.configSource().endsWith("sherlock.properties"));
        } finally {
            System.clearProperty("sherlock.configfile");
            ToolConfig.reload();
        }
    }
}
