package dfir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Where the external tools live. Nothing machine-specific is compiled in. Lookup order for each setting:
 * 1) Java system property  -Dsherlock.&lt;key&gt;     2) environment variable SHERLOCK_&lt;KEY&gt;
 * 3) the first sherlock.properties found: -Dsherlock.configfile, SHERLOCK_CONFIG, ./config/, ./, next to the classes (project/config),
 * ~/.sherlock/, ~/.config/sherlock/
 * 4) built-in default.
 * Keys: regipy (path to regipy-plugins-run), dotnet (the dotnet command), evtxecmd (path to EvtxECmd.dll or an
 * EvtxECmd executable), timeout.seconds.
 */
public final class ToolConfig {
    private static Properties FILE = new Properties();
    private static Path loadedFrom = null;
    private static final List<Path> searched = new ArrayList<>();

    static { reload(); }

    private ToolConfig() {}

    /** Re-reads the config file. Candidate locations, first one that exists wins. */
    public static synchronized void reload() {
        FILE = new Properties();
        loadedFrom = null;
        searched.clear();
        List<Path> candidates = new ArrayList<>();
        addIfSet(candidates, System.getProperty("sherlock.configfile"));
        addIfSet(candidates, System.getenv("SHERLOCK_CONFIG"));
        candidates.add(Paths.get("config", "sherlock.properties"));            // working directory (Eclipse: the project folder)
        candidates.add(Paths.get("sherlock.properties"));
        try {                                                                 // next to the compiled classes: <project>/target/classes -> <project>
            Path code = Paths.get(ToolConfig.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            Path dir = Files.isDirectory(code) ? code : code.getParent();
            for (int i = 0; i < 4 && dir != null; i++, dir = dir.getParent()) candidates.add(dir.resolve("config").resolve("sherlock.properties"));
        } catch (Exception ignored) {
            // no code source (unusual launcher): skip this location
        }
        String home = System.getProperty("user.home");
        if (home != null) {
            candidates.add(Paths.get(home, ".sherlock", "sherlock.properties"));
            candidates.add(Paths.get(home, ".config", "sherlock", "sherlock.properties"));
        }
        for (Path c : candidates) {
            searched.add(c.toAbsolutePath().normalize());
            if (loadedFrom == null && Files.isRegularFile(c)) {
                try (InputStream in = Files.newInputStream(c)) {
                    FILE.load(in);
                    loadedFrom = c.toAbsolutePath().normalize();
                } catch (IOException ignored) {
                    // unreadable: try the next candidate
                }
            }
        }
    }

    private static void addIfSet(List<Path> l, String v) {
        if (v != null && !v.isBlank()) l.add(Paths.get(v.trim()));
    }

    /** The config file in use, or a sentence saying none was found and where Sherlock looked. */
    public static String configSource() {
        if (loadedFrom != null) return loadedFrom.toString();
        StringBuilder sb = new StringBuilder("none found (looked in: ");
        for (int i = 0; i < Math.min(searched.size(), 4); i++) sb.append(i > 0 ? ", " : "").append(searched.get(i));
        return sb.append(searched.size() > 4 ? ", ..." : "").append(")").toString();
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    public static String get(String key, String dflt) {
        String v = System.getProperty("sherlock." + key);
        if (blank(v)) v = System.getenv("SHERLOCK_" + key.toUpperCase().replace('.', '_'));
        if (blank(v)) v = FILE.getProperty(key);
        return blank(v) ? dflt : v.trim();
    }

    /** regipy-plugins-run. A bare name is looked up on PATH, which an IDE may not share with your terminal. */
    public static String regipy() { return get("regipy", "regipy-plugins-run"); }

    public static String dotnet() { return get("dotnet", "dotnet"); }

    /** EvtxECmd.dll (run through dotnet) or a native EvtxECmd executable. Empty if not configured. */
    public static String evtxecmd() { return get("evtxecmd", ""); }

    public static long timeoutSeconds() {
        try { return Long.parseLong(get("timeout.seconds", "300")); } catch (NumberFormatException e) { return 300; }
    }

    public static String describe() {
        return "config=" + configSource() + "; regipy=" + regipy() + ", dotnet=" + dotnet() + ", evtxecmd=" + (evtxecmd().isEmpty() ? "(not configured)" : evtxecmd());
    }
}
