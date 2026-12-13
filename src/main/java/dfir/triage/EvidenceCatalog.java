package dfir.triage;

import dfir.EvidenceClassifier.Kind;
import dfir.triage.ArtifactType.Status;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The single list of what Sherlock looks for. Triage reports and the "catalog" command are generated from it,
 * so what is printed is exactly what the tool is built to check. Add a new evidence type here when you add a parser.
 */
public final class EvidenceCatalog {
    private EvidenceCatalog() {}

    private static final Map<Kind, ArtifactType> BY_KIND = new EnumMap<>(Kind.class);
    private static final List<ArtifactType> ALL = new ArrayList<>();

    private static void add(Kind kind, String name, String files, Status status, Set<Question> answers,
                            List<String> checks, String how) {
        ArtifactType t = new ArtifactType(kind, name, files, status, answers, checks, how);
        BY_KIND.put(kind, t);
        ALL.add(t);
    }

    private static final List<String> WINDOWS_EVENT_CHECKS = List.of(
            "Every readable event is kept; events without dedicated handling become generic events (nothing is silently dropped)",
            "Process creation (4688): risky command lines, credential or directory-database tooling, discovery commands (information only)",
            "Scheduled tasks (4698-4702): tasks with risky actions flagged, ordinary tasks listed",
            "Kerberos (4768, 4769): repeated failures, bursts of RC4 service tickets, many different services (leads, low confidence)",
            "Network shares (5140, 5142, 5145): shares created, administrative shares accessed remotely",
            "Credential Manager reads (5379) and local group enumeration (4799)",
            "Logons (4624, 4625): brute force, login after failures, remote logon followed by unusual activity",
            "Accounts created (4720), services installed (7045), PowerShell script blocks (4104), RDP connection events (1149), logs cleared (1102, 104)",
            "SmartScreen debug records: tools run, sensitive documents opened");

    static {
        // ---- readable now: Linux ----
        add(Kind.AUTH_LOG, "Linux auth/syslog log", "auth.log, secure, messages, syslog (not .gz)", Status.READ,
                Set.of(Question.LOGINS, Question.PERSISTENCE, Question.ACTIVITY),
                List.of("Brute force: more than 4 failed passwords from one IP",
                        "Successful login after failures from the same IP",
                        "One IP using several accounts",
                        "New account created, added to sudo/admin, sudo commands run",
                        "Risky sudo commands (scans, remote scripts, uploads, cover-up)"), "");
        add(Kind.WTMP, "Linux wtmp (logins)", "wtmp", Status.READ, Set.of(Question.LOGINS),
                List.of("Successful logins (user, source IP, time) to confirm auth.log",
                        "Which login came just before a new account was created"), "");
        add(Kind.BTMP, "Linux btmp (failed logins)", "btmp", Status.READ, Set.of(Question.LOGINS),
                List.of("Brute force: more than 4 failed logins from one IP (counted once if auth.log has the same ones)"), "");
        add(Kind.SHADOW, "Linux /etc/shadow", "shadow", Status.READ, Set.of(Question.PERSISTENCE, Question.LOGINS),
                List.of("Accounts with no password ('*') or locked ('!')",
                        "Password logins accepted for those accounts = authentication bypass (SSHole pattern). Hashes are never stored"), "");
        add(Kind.SHELL_HISTORY, "Shell history", ".ash_history, .bash_history, .zsh_history, .sh_history", Status.READ,
                Set.of(Question.ACTIVITY, Question.COVER_UP, Question.FILES),
                List.of("Network scanning (nmap, nc -z)",
                        "Remote script downloaded and run (bash <(wget ...), curl | sh)",
                        "Data upload / exfiltration (--post-file, curl -d @file)",
                        "Evidence removal (shred, history -c, rm of logs)",
                        "Credential files read (/etc/shadow, id_rsa)",
                        "Note: most shells store no timestamps, so the history file's modified time is used"), "");
        // ---- readable now: services ----
        add(Kind.MONGOD, "MongoDB log", "mongod.log", Status.READ, Set.of(Question.SERVICE),
                List.of("Many connections from one IP with no client metadata (MongoBleed pattern)"), "");
        add(Kind.WEB_ACCESS, "Web server access log", "access.log, access_log, *_access.log", Status.READ,
                Set.of(Question.SERVICE, Question.LOGINS),
                List.of("Attack patterns: path traversal, SQL injection, XSS, command injection, Log4Shell, sensitive-file probes",
                        "Scanner tools in the user-agent (sqlmap, nikto, gobuster ...)",
                        "Forced browsing: 50+ error responses from one IP",
                        "Login hammering: 20+ POSTs to login-style paths",
                        "Only errors and suspicious requests are kept, so quiet logs give few events"), "");
        // ---- readable now: Windows (after conversion to CSV / JSON) ----
        add(Kind.EVTX_CSV, "EvtxECmd event log CSV", "any .csv made by EvtxECmd", Status.READ,
                Set.of(Question.LOGINS, Question.ACTIVITY, Question.FILES, Question.PERSISTENCE, Question.COVER_UP),
                WINDOWS_EVENT_CHECKS, "");
        add(Kind.NTFS_CSV, "MFTECmd CSV ($MFT or $J)", "any .csv made by MFTECmd for $MFT or $J", Status.READ,
                Set.of(Question.FILES, Question.PERSISTENCE),
                List.of("Programs or shortcuts written to the Startup folder or straight into AppData",
                        "Archive-style dropper: archive, then decoy document + program + Startup shortcut within seconds",
                        "Attacker tools whose setup file or program was created",
                        "Only files under \\Users\\ with common extensions are kept; scan $MFT and $J together"), "");
        add(Kind.PREFETCH_CSV, "PECmd Prefetch CSV", "any .csv made by PECmd", Status.READ, Set.of(Question.ACTIVITY),
                List.of("Programs that ran and when (last 8 runs): file-search, cloud-sync, secure-delete, remote-access and attack tools"), "");
        add(Kind.USRCLASS, "Windows shellbags hive", "UsrClass.dat (needs regipy installed)", Status.READ,
                Set.of(Question.FILES, Question.ACTIVITY),
                List.of("Network shares browsed and folders inside them",
                        "Archives opened in Explorer and what was inside",
                        "Folders named like VPN, password, credential",
                        "A folder X and archive X.zip created minutes apart (staging)"), "pip install \"regipy[full]\"");
        add(Kind.SHELLBAG_JSON, "Shellbags JSON", "*shellbag*.json made by regipy", Status.READ,
                Set.of(Question.FILES, Question.ACTIVITY),
                List.of("Same checks as UsrClass.dat"), "");
        // ---- recognised, convert or extract first ----
        add(Kind.EVTX_RAW, "Windows event log (.evtx)", "*.evtx", Status.READ,
                Set.of(Question.LOGINS, Question.ACTIVITY, Question.FILES, Question.PERSISTENCE, Question.COVER_UP),
                WINDOWS_EVENT_CHECKS,
                "converted automatically at scan time with EvtxECmd (needs .NET): set 'evtxecmd' and 'dotnet' in sherlock.properties");
        add(Kind.MFT_RAW, "NTFS $MFT (raw)", "$MFT", Status.CONVERT, Set.of(Question.FILES, Question.PERSISTENCE), List.of(),
                "MFTECmd.exe -f '$MFT' --csv <output folder>, then scan the CSV");
        add(Kind.J_RAW, "NTFS $J USN journal (raw)", "$J (in $Extend)", Status.CONVERT, Set.of(Question.FILES, Question.PERSISTENCE), List.of(),
                "MFTECmd.exe -f '$J' --csv <output folder>, then scan the CSV together with the $MFT CSV");
        add(Kind.PREFETCH_PF, "Windows Prefetch (.pf)", "*.pf", Status.CONVERT, Set.of(Question.ACTIVITY), List.of(),
                "PECmd.exe -d <Prefetch folder> --csv <output folder>, then scan the main CSV");
        add(Kind.DISK_IMAGE, "Disk image", ".vhdx, .vhd, .vmdk, .e01, .dd", Status.CONVERT,
                Set.of(Question.FILES, Question.PERSISTENCE), List.of(),
                "mount read-only (Linux: qemu-nbd for .vhdx; Windows: right-click Mount), then convert $MFT and $J");
        add(Kind.ARCHIVE, "Archive", ".zip, .7z, .rar", Status.CONVERT, Set.of(), List.of(),
                "extract it first (Sherlock zips are password-protected; the password is on the Sherlock page)");
        add(Kind.COMPRESSED, "Compressed log", ".gz, .xz, .bz2 next to a known log", Status.CONVERT, Set.of(), List.of(),
                "decompress it (for example gunzip), then scan again");
        // ---- recognised, not usable yet ----
        add(Kind.NTUSER, "Windows NTUSER.DAT hive", "NTUSER.DAT (needs regipy installed)", Status.READ,
                Set.of(Question.PERSISTENCE, Question.ACTIVITY, Question.FILES),
                List.of("Run / RunOnce autostart values (suspicious locations and launchers are flagged)",
                        "UserAssist: programs this user launched, last run time and run counts (tool detection)",
                        "TypedPaths: paths typed in the Explorer address bar (network and admin shares are flagged)",
                        "RecentDocs: recently used document names (regipy marks this plugin unvalidated: low confidence, never proof of opening)",
                        "Shellbags stored in NTUSER.DAT",
                        "OpenSavePidlMRU is NOT supported: regipy 6.5.0 has no plugin for it"),
                "pip install \"regipy[full]\" and set 'regipy' in config/sherlock.properties");
        add(Kind.REGISTRY_LOG, "Registry transaction log", ".LOG1, .LOG2 next to a hive", Status.NOT_YET, Set.of(), List.of(),
                "kept as evidence only; replaying it into the hive is not implemented");
        add(Kind.REGISTRY_HIVE, "Windows registry hive", "any file starting with 'regf'", Status.NOT_YET, Set.of(), List.of(), "");
    }

    public static List<ArtifactType> all() { return List.copyOf(ALL); }

    public static ArtifactType get(Kind kind) { return BY_KIND.get(kind); }

    /** Evidence types that can answer a question and that Sherlock reads directly. */
    public static List<ArtifactType> readableFor(Question q) {
        List<ArtifactType> out = new ArrayList<>();
        for (ArtifactType t : ALL) if (t.readable() && t.answers().contains(q)) out.add(t);
        return out;
    }

    /** Text for the "catalog" command: exactly what Sherlock looks for and checks. */
    public static String render() {
        StringBuilder sb = new StringBuilder();
        sb.append("================================\n");
        sb.append("     WHAT SHERLOCK LOOKS FOR\n");
        sb.append("================================\n\n");
        sb.append("Questions it tries to answer:\n");
        int i = 1;
        for (Question q : Question.values()) sb.append("  ").append(i++).append(". ").append(q.text).append("\n");
        sb.append("\nEvidence types (READ = reads it now, CONVERT FIRST = prepare it, NOT YET = recognised only):\n");
        for (ArtifactType t : ALL) {
            sb.append("\n").append(t.name()).append("  [").append(t.status().label).append("]\n");
            sb.append("  files:   ").append(t.files()).append("\n");
            if (!t.answers().isEmpty()) {
                sb.append("  helps:   ");
                boolean first = true;
                for (Question q : Question.values()) {
                    if (!t.answers().contains(q)) continue;
                    if (!first) sb.append("; ");
                    sb.append(q.text);
                    first = false;
                }
                sb.append("\n");
            }
            for (String c : t.checks()) sb.append("  check:   ").append(c).append("\n");
            if (!t.howToGetReady().isEmpty()) sb.append("  prepare: ").append(t.howToGetReady()).append("\n");
        }
        return sb.toString();
    }
}
