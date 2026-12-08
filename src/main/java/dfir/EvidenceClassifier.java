package dfir;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Decides, from a file's name and first bytes, whether it is evidence Sherlock knows what to do with. */
public final class EvidenceClassifier {
    private EvidenceClassifier() {}

    /** What the file is. The triage catalog describes each kind. */
    public enum Kind {
        WTMP, BTMP, AUTH_LOG, MONGOD, SHADOW, SHELL_HISTORY, WEB_ACCESS,
        USRCLASS, SHELLBAG_JSON, EVTX_CSV, NTFS_CSV, PREFETCH_CSV,
        EVTX_RAW, MFT_RAW, J_RAW, PREFETCH_PF, NTUSER, REGISTRY_HIVE, REGISTRY_LOG, DISK_IMAGE, ARCHIVE, COMPRESSED
    }

    /** Which parser reads it. */
    public enum Parser { WTMP, AUTH_LOG, MONGOD, SHADOW, SHELL_HISTORY, USRCLASS, SHELLBAG_JSON, EVTX_CSV, NTFS_CSV, BTMP, WEB_ACCESS, PREFETCH_CSV, EVTX_RAW, NTUSER }

    /** parser == null means "recognised, but Sherlock cannot read it yet; see hint". */
    public record Classification(Kind kind, String label, Parser parser, String hint) {
        public boolean supported() { return parser != null; }
    }

    private static final String EVTX_HINT = "convert first: EvtxECmd.exe -d <folder with .evtx> --csv <output folder> --csvf results.csv, then scan the CSV";
    private static final String MFT_HINT = "convert first: MFTECmd.exe -f '$MFT' --csv <output folder>, then scan the CSV";
    private static final String J_HINT = "convert first: MFTECmd.exe -f '$J' --csv <output folder>, then scan the CSV (scan the $MFT CSV too so paths can be filled in)";

    /** Returns null for files that are not evidence (the scan ignores them). */
    public static Classification classify(Path file) {
        String n = file.getFileName().toString().toLowerCase();
        boolean gz = n.endsWith(".gz") || n.endsWith(".xz") || n.endsWith(".bz2");

        // Registry transaction logs belong to a hive; they are evidence, but never a hive of their own.
        if (n.endsWith(".log1") || n.endsWith(".log2"))
            return new Classification(Kind.REGISTRY_LOG, "Registry transaction log (.LOG1/.LOG2)", null,
                    "companion of a registry hive; kept as evidence, recovery (replaying it into the hive) is not implemented");

        if (n.equals("wtmp") || n.startsWith("wtmp."))
            return gz ? packed("Linux wtmp") : new Classification(Kind.WTMP, "Linux wtmp (logins)", Parser.WTMP, "");
        if (n.equals("btmp") || n.startsWith("btmp."))
            return gz ? packed("Linux btmp") : new Classification(Kind.BTMP, "Linux btmp (failed logins)", Parser.BTMP, "");
        if (n.equals("access.log") || n.startsWith("access.log.") || n.equals("access_log")
                || n.endsWith("_access.log") || n.endsWith("-access.log") || n.endsWith(".access.log"))
            return gz ? packed("Web access log") : new Classification(Kind.WEB_ACCESS, "Web server access log", Parser.WEB_ACCESS, "");
        if (n.endsWith(".pf"))
            return new Classification(Kind.PREFETCH_PF, "Windows Prefetch (.pf)", null,
                    "convert first: PECmd.exe -d <Prefetch folder> --csv <output folder>, then scan the main CSV");
        if (n.startsWith("auth.log") || n.equals("secure") || n.startsWith("secure.")
                || n.equals("messages") || n.startsWith("messages.") || n.equals("syslog") || n.startsWith("syslog."))
            return gz ? packed("Linux auth/syslog log") : new Classification(Kind.AUTH_LOG, "Linux auth/syslog log", Parser.AUTH_LOG, "");
        if (n.startsWith("mongod.log"))
            return gz ? packed("MongoDB log") : new Classification(Kind.MONGOD, "MongoDB log", Parser.MONGOD, "");
        if (n.equals("shadow"))
            return new Classification(Kind.SHADOW, "Linux /etc/shadow (only key-only and locked accounts are read)", Parser.SHADOW, "");
        if (n.equals(".ash_history") || n.equals(".bash_history") || n.equals(".zsh_history") || n.equals(".sh_history"))
            return new Classification(Kind.SHELL_HISTORY, "Shell history", Parser.SHELL_HISTORY, "");
        if (n.equals("usrclass.dat"))
            return new Classification(Kind.USRCLASS, "Windows shellbags hive (UsrClass.dat, runs regipy)", Parser.USRCLASS, "");
        if (n.equals("ntuser.dat"))
            return new Classification(Kind.NTUSER, "Windows NTUSER.DAT hive (runs regipy)", Parser.NTUSER, "");
        if (n.endsWith(".json") && n.contains("shellbag"))
            return new Classification(Kind.SHELLBAG_JSON, "Shellbags JSON (regipy)", Parser.SHELLBAG_JSON, "");
        if (n.endsWith(".evtx"))
            return new Classification(Kind.EVTX_RAW, "Windows event log (.evtx, converted automatically)", Parser.EVTX_RAW, "");
        if (n.equals("$mft")) return new Classification(Kind.MFT_RAW, "NTFS $MFT (raw)", null, MFT_HINT);
        if (n.equals("$j")) return new Classification(Kind.J_RAW, "NTFS $J USN journal (raw)", null, J_HINT);
        if (n.endsWith(".vhdx") || n.endsWith(".vhd") || n.endsWith(".vmdk") || n.endsWith(".e01") || n.endsWith(".dd"))
            return new Classification(Kind.DISK_IMAGE, "Disk image", null,
                    "mount it read-only first (Linux: qemu-nbd for .vhdx; Windows: right-click Mount), then scan the mounted $MFT and $Extend\\$J");
        if (n.endsWith(".zip") || n.endsWith(".7z") || n.endsWith(".rar"))
            return new Classification(Kind.ARCHIVE, "Archive", null,
                    "extract it first (Sherlock zips are password-protected; the password is on the Sherlock page)");
        if (n.endsWith(".csv")) {
            String header = firstLine(file).toLowerCase().replaceAll("[^a-z0-9,]", "");
            if (header.contains("executablename") && header.contains("runcount"))
                return new Classification(Kind.PREFETCH_CSV, "PECmd Prefetch CSV", Parser.PREFETCH_CSV, "");
            if (header.contains("timecreated") && header.contains("eventid"))
                return new Classification(Kind.EVTX_CSV, "EvtxECmd event log CSV", Parser.EVTX_CSV, "");
            if (header.contains("updatereasons") || (header.contains("parentpath") && header.contains("filename") && header.contains("created0x10")))
                return new Classification(Kind.NTFS_CSV, "MFTECmd CSV ($MFT or $J)", Parser.NTFS_CSV, "");
            return null;
        }
        // Unknown name: check the magic bytes.
        try (InputStream in = Files.newInputStream(file)) {
            byte[] b = in.readNBytes(8);
            String s = new String(b, StandardCharsets.ISO_8859_1);
            if (s.startsWith("ElfFile")) return new Classification(Kind.EVTX_RAW, "Windows event log (.evtx, converted automatically)", Parser.EVTX_RAW, "");
            if (s.startsWith("regf")) return new Classification(Kind.REGISTRY_HIVE, "Windows registry hive", null, "not supported yet (only UsrClass.dat)");
        } catch (IOException ignored) {
            // unreadable: treat as not evidence
        }
        return null;
    }

    private static Classification packed(String label) {
        return new Classification(Kind.COMPRESSED, label + " (compressed)", null, "decompress it first (for example gunzip), then scan again");
    }

    private static String firstLine(Path file) {
        try (Reader r = new InputStreamReader(Files.newInputStream(file), StandardCharsets.UTF_8)) {
            char[] buf = new char[8192];
            int n = r.read(buf);
            if (n <= 0) return "";
            String s = new String(buf, 0, n);
            int nl = s.indexOf('\n');
            return nl < 0 ? s : s.substring(0, nl);
        } catch (IOException e) {
            return "";
        }
    }
}
