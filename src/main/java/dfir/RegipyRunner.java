package dfir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs regipy on a registry hive. The hive is only read. The regipy location comes from {@link ToolConfig}
 * (an IDE does not necessarily share your terminal's PATH). Output is written next to the case, one file per hive.
 */
public final class RegipyRunner {
    private static final Pattern USER = Pattern.compile("(?i)[/\\\\]Users[/\\\\]([^/\\\\]+)[/\\\\]");
    private static final Map<String, String> VERSIONS = new ConcurrentHashMap<>();

    /** Shellbag extraction from UsrClass.dat. */
    public static final String SHELLBAGS = "shellbags";
    /** NTUSER.DAT artefacts: UserAssist, Run/RunOnce, TypedPaths, RecentDocs, shellbags. */
    public static final String NTUSER = "ntuser";

    private RegipyRunner() {}

    /** outcome, JSON file (null if none), regipy version, human message, records found, plugin keys that produced output. */
    public record Result(Outcome outcome, Path json, String version, String message, int records, List<String> plugins) {}

    public static String userOf(Path hive) {
        Matcher m = USER.matcher(hive.toString());
        return m.find() ? m.group(1) : "unknown";
    }

    /** Compatibility wrapper (shellbags): returns the JSON path, or throws IOException with the reason. */
    public static Path run(Path hive, Path outDir) throws IOException {
        Result r = extract(hive, outDir, SHELLBAGS, null);
        if (r.json() == null) throw new IOException(r.message());
        return r.json();
    }

    /**
     * Extracts the given kind of artefacts from a hive.
     * @param kind SHELLBAGS or NTUSER
     * @param sha256 the hive's SHA-256, used to make the output name unique
     */
    public static Result extract(Path hive, Path outDir, String kind, String sha256) {
        if (!Files.isRegularFile(hive)) return new Result(Outcome.FAILED, null, "", "hive does not exist: " + hive, 0, List.of());
        String tool = ToolConfig.regipy();
        Path toolPath = Paths.get(tool);
        if (toolPath.isAbsolute() && !Files.isRegularFile(toolPath))
            return new Result(Outcome.UNSUPPORTED, null, "", "regipy not found at " + tool + " (check 'regipy' in config/sherlock.properties)", 0, List.of());

        String tag = sha256 == null || sha256.length() < 8 ? "" : "-" + sha256.substring(0, 8);
        Path out = outDir.resolve(userOf(hive) + tag + "-" + kind + ".json");
        try {
            Files.createDirectories(outDir);
            Files.deleteIfExists(out);
        } catch (IOException e) {
            return new Result(Outcome.FAILED, null, "", "cannot prepare output folder " + outDir + ": " + e.getMessage(), 0, List.of());
        }

        List<String> cmd = new ArrayList<>(List.of(tool, "-o", out.toString(), hive.toAbsolutePath().toString(), "--continue-on-error"));
        if (kind.equals(SHELLBAGS)) {
            cmd.addAll(List.of("-p", "usrclass_shellbag_plugin"));
        } else {
            // recentdocs is flagged "unvalidated" by regipy 6.5.0, so it needs --include-unvalidated
            cmd.addAll(List.of("-p", "user_assist,ntuser_persistence,typed_paths,ntuser_shellbag_plugin,recentdocs", "--include-unvalidated"));
        }

        ProcessRunner.Result run;
        try {
            run = ProcessRunner.run(cmd, ToolConfig.timeoutSeconds());
        } catch (IOException e) {
            return new Result(Outcome.UNSUPPORTED, null, "",
                    "cannot start regipy using '" + tool + "'" + (toolPath.isAbsolute() ? "" : " (a bare name is looked up on PATH, which Eclipse may not share with your terminal)")
                            + ". Set 'regipy' to the full path of regipy-plugins-run in a sherlock.properties file. Config file in use: " + ToolConfig.configSource(), 0, List.of());
        }
        String version = versionOf(toolPath);
        if (run.timedOut()) return new Result(Outcome.FAILED, null, version, "regipy timed out on " + hive.getFileName(), 0, List.of());
        if (run.exitCode() != 0 || !Files.isRegularFile(out))
            return new Result(Outcome.FAILED, null, version, "regipy failed (exit " + run.exitCode() + "): " + ProcessRunner.tail(run.output(), 400), 0, List.of());

        Object root;
        try {
            root = MiniJson.parse(new String(Files.readAllBytes(out), java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            return new Result(Outcome.FAILED, null, version, "regipy wrote output that is not valid JSON: " + e.getMessage(), 0, List.of());
        }
        if (!(root instanceof Map) || ((Map<?, ?>) root).isEmpty())
            return new Result(Outcome.PARTIAL, out, version,
                    "regipy ran but no plugin produced output (the hive may be the wrong type for this extraction)", 0, List.of());

        int records = 0;
        List<String> plugins = new ArrayList<>(), errors = new ArrayList<>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) root).entrySet()) {
            String plugin = String.valueOf(e.getKey());
            plugins.add(plugin);
            Object v = e.getValue();
            if (v instanceof Map && ((Map<?, ?>) v).containsKey("error")) errors.add(plugin + ": " + ((Map<?, ?>) v).get("error"));
            else records += countRecords(v);
        }
        String companions = companionLogs(hive);
        String note = companions.isEmpty() ? "" : " Note: " + companions + " found next to the hive were not replayed (transaction-log recovery is not implemented), so very recent changes may be missing.";
        if (kind.equals(SHELLBAGS) && !plugins.contains("usrclass_shellbag_plugin"))
            return new Result(Outcome.PARTIAL, out, version, "regipy ran but the shellbag plugin did not run (is this a UsrClass hive?)." + note, records, plugins);
        if (!errors.isEmpty())
            return new Result(Outcome.PARTIAL, out, version, "some plugins failed: " + String.join("; ", errors) + "." + note, records, plugins);
        if (records == 0)
            return new Result(Outcome.SUCCESS, out, version, "extraction succeeded but found 0 records in this hive." + note, 0, plugins);
        return new Result(Outcome.SUCCESS, out, version, records + " record(s) from " + plugins.size() + " plugin(s)." + note, records, plugins);
    }

    /** Records in a plugin's output: list length, or the number of entries/values inside a dictionary. */
    static int countRecords(Object v) {
        if (v instanceof List) return ((List<?>) v).size();
        if (v instanceof Map) {
            int n = 0;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                Object x = e.getValue();
                if (x instanceof List) n += ((List<?>) x).size();
                else if (x instanceof Map && ((Map<?, ?>) x).get("values") instanceof List) n += ((List<?>) ((Map<?, ?>) x).get("values")).size();
            }
            return n;
        }
        return 0;
    }

    /** "UsrClass.dat.LOG1 and UsrClass.dat.LOG2" style text for transaction logs next to a hive, or "". */
    static String companionLogs(Path hive) {
        List<String> found = new ArrayList<>();
        for (String suffix : List.of(".LOG1", ".LOG2", ".log1", ".log2")) {
            Path p = hive.resolveSibling(hive.getFileName() + suffix);
            if (Files.isRegularFile(p) && found.stream().noneMatch(f -> f.equalsIgnoreCase(p.getFileName().toString())))
                found.add(p.getFileName().toString());
        }
        return found.isEmpty() ? "" : String.join(" and ", found);
    }

    /** regipy's version, read with the Python that sits beside regipy-plugins-run ("unknown" if that fails). */
    static String versionOf(Path tool) {
        if (!tool.isAbsolute() || tool.getParent() == null) return "unknown";
        return VERSIONS.computeIfAbsent(tool.toString(), k -> {
            for (String py : List.of("python3", "python")) {
                Path interpreter = tool.getParent().resolve(py);
                if (!Files.isRegularFile(interpreter)) continue;
                try {
                    ProcessRunner.Result r = ProcessRunner.run(List.of(interpreter.toString(), "-c",
                            "import importlib.metadata as m; print(m.version('regipy'))"), 30);
                    if (r.exitCode() == 0 && !r.output().isBlank()) return r.output().trim();
                } catch (IOException ignored) {
                    // try the next interpreter name
                }
            }
            return "unknown";
        });
    }
}
