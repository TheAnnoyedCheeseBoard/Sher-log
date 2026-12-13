package dfir;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Converts one .evtx file to CSV with Eric Zimmerman's EvtxECmd (needs .NET). The original file is only read.
 * Tool locations come from {@link ToolConfig}, never from this class. A missing tool or runtime is reported as
 * UNSUPPORTED, a tool that ran and failed as FAILED; neither throws, so one bad file cannot stop an investigation.
 */
public final class EvtxRunner {
    private static final Pattern VERSION = Pattern.compile("(?i)EvtxECmd version\\s+([0-9][0-9.]*)");

    private EvtxRunner() {}

    /** What happened to one conversion. csv is null unless status is SUCCESS or PARTIAL. */
    public record Result(Outcome status, Path csv, String toolVersion, String message, long records) {}

    /**
     * Converts one EVTX file into CSV.
     * Original evidence is never modified.
     * @param sha256 the original's SHA-256; its first 8 characters go into the CSV name so equal file names never collide
     */
    public static Result convertWithResult(Path evtxFile, Path outputDir, String sha256) {
        if (!Files.isRegularFile(evtxFile))
            return new Result(Outcome.FAILED, null, "", "EVTX file does not exist: " + evtxFile, 0);

        try (InputStream in = Files.newInputStream(evtxFile)) {
            String magic = new String(in.readNBytes(8), StandardCharsets.ISO_8859_1);
            if (!magic.startsWith("ElfFile"))
                return new Result(Outcome.FAILED, null, "", "not a valid EVTX file (missing the ElfFile header): " + evtxFile.getFileName(), 0);
        } catch (IOException e) {
            return new Result(Outcome.FAILED, null, "", "cannot read " + evtxFile + ": " + e.getMessage(), 0);
        }

        String cfg = ToolConfig.evtxecmd();
        if (cfg.isEmpty())
            return new Result(Outcome.UNSUPPORTED, null, "", "EvtxECmd is not configured. Set 'evtxecmd' (path to EvtxECmd.dll) in a sherlock.properties file or SHERLOCK_EVTXECMD. Config file in use: " + ToolConfig.configSource(), 0);
        Path tool = Paths.get(cfg);
        if (!Files.isRegularFile(tool))
            return new Result(Outcome.UNSUPPORTED, null, "", "EvtxECmd not found at " + tool + " (check 'evtxecmd' in config/sherlock.properties).", 0);

        String originalName = evtxFile.getFileName().toString();
        String base = originalName.toLowerCase().endsWith(".evtx") ? originalName.substring(0, originalName.length() - 5) : originalName;
        String tag = sha256 == null || sha256.length() < 8 ? "" : "-" + sha256.substring(0, 8);
        String csvName = base + tag + ".csv";
        Path csv = outputDir.resolve(csvName);

        try {
            Files.createDirectories(outputDir);
            Files.deleteIfExists(csv);
        } catch (IOException e) {
            return new Result(Outcome.FAILED, null, "", "cannot prepare output folder " + outputDir + ": " + e.getMessage(), 0);
        }

        boolean viaDotnet = tool.getFileName().toString().toLowerCase().endsWith(".dll");
        List<String> cmd = new ArrayList<>();
        if (viaDotnet) cmd.add(ToolConfig.dotnet());
        cmd.add(tool.toString());
        cmd.add("-f");
        cmd.add(evtxFile.toAbsolutePath().toString());
        cmd.add("--csv");
        cmd.add(outputDir.toAbsolutePath().toString());
        cmd.add("--csvf");
        cmd.add(csvName);

        ProcessRunner.Result run;
        try {
            run = ProcessRunner.run(cmd, ToolConfig.timeoutSeconds());
        } catch (IOException e) {
            String what = viaDotnet ? "cannot start '" + ToolConfig.dotnet() + "' (the .NET runtime is missing or not on PATH; set 'dotnet' in config/sherlock.properties)"
                                    : "cannot start EvtxECmd (" + e.getMessage() + ")";
            return new Result(Outcome.UNSUPPORTED, null, "", what, 0);
        }
        Matcher vm = VERSION.matcher(run.output());
        String version = vm.find() ? vm.group(1) : "unknown";

        if (run.timedOut())
            return new Result(Outcome.FAILED, null, version, "EvtxECmd timed out after " + ToolConfig.timeoutSeconds() + " s on " + originalName, 0);
        String out = run.output();
        if (run.exitCode() != 0 && (out.contains("You must install") || out.contains("It was not possible to find any installed .NET")
                || (out.contains("Microsoft.NETCore.App") && out.contains("not found"))))
            return new Result(Outcome.UNSUPPORTED, null, version, "a compatible .NET runtime is not installed: " + ProcessRunner.tail(out, 300), 0);
        if (run.exitCode() != 0)
            return new Result(Outcome.FAILED, null, version, "EvtxECmd failed (exit " + run.exitCode() + "): " + ProcessRunner.tail(out, 400), 0);

        try {
            if (!Files.isRegularFile(csv))
                return new Result(Outcome.FAILED, null, version, "EvtxECmd reported success but wrote no CSV: " + ProcessRunner.tail(out, 300), 0);
            if (Files.size(csv) == 0)
                return new Result(Outcome.FAILED, null, version, "EvtxECmd wrote an empty CSV for " + originalName, 0);
            long rows = dataRows(csv);
            if (rows <= 0)
                return new Result(Outcome.PARTIAL, csv, version, "CSV has a header but no records (the log may be empty, or its events are unsupported)", 0);
            return new Result(Outcome.SUCCESS, csv, version, rows + " record(s)", rows);
        } catch (IOException e) {
            return new Result(Outcome.FAILED, null, version, "cannot read the generated CSV: " + e.getMessage(), 0);
        }
    }

    /** Compatibility wrapper: returns the CSV, or throws IOException with the reason if nothing usable was produced. */
    public static Path convert(Path evtxFile, Path outputDir) throws IOException {
        Result r = convertWithResult(evtxFile, outputDir, null);
        if (r.csv() == null) throw new IOException(r.message());
        return r.csv();
    }

    /** Lines after the header. Quoted fields with line breaks can make this a slight overcount; it is only reported. */
    private static long dataRows(Path csv) throws IOException {
        long n = 0;
        try (BufferedReader r = Files.newBufferedReader(csv, StandardCharsets.UTF_8)) {
            while (r.readLine() != null) n++;
        }
        return Math.max(0, n - 1);
    }
}
