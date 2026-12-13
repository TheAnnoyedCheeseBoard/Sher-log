package dfir;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Reads the CSV that Eric Zimmerman's EvtxECmd produces from .evtx files.
 * <p>
 * Every readable row becomes exactly one {@link LogEvent}; nothing is dropped because its Event ID is unknown.
 * Events with a dedicated type (logons, process creation, scheduled tasks, Kerberos, shares, ...) get that type and
 * their fields; everything else is kept as {@link Type#WINDOWS_EVENT} with whatever fields could be read. Each event says
 * how well it was understood in the attribute {@code parse_status}:
 * PARSED (supported type, expected fields present), PARTIAL (supported type, something expected is missing),
 * UNSUPPORTED (no dedicated handling yet, kept as generic), MISSING_TIMESTAMP and INVALID (kept in {@link #unplaced()},
 * not on the timeline, because they have no usable time or no event id).
 * <p>
 * Fields come from named EventData in the Payload column first, then from PayloadData1..6 as a fallback; column
 * positions are never used. Each event keeps its original record numbers, the CSV row it came from, and the payload
 * (shortened if very long) so it can be traced back to the evidence.
 */
public class EvtxCsvParser {
    /** How well one record was understood. */
    public enum Status { PARSED, PARTIAL, UNSUPPORTED, INVALID, MISSING_TIMESTAMP }

    private static final Pattern IPV4 = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern LOGON_TYPE = Pattern.compile("(?i)logon\\s*type\\D{0,5}(\\d+)");
    private static final Pattern TARGET = Pattern.compile("(?i)target:\\s*(?:[^\\\\\\s]+\\\\)?(\\S+)");
    private static final Pattern SERVICE = Pattern.compile("(?i)service\\s*name\\D{0,4}([^,;|\"]+)");
    private static final Pattern SS_PATH = Pattern.compile("\"path\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern USER_IN_PATH = Pattern.compile("(?i)\\\\Users\\\\([^\\\\]+)\\\\");
    private static final Pattern TASK_COMMAND = Pattern.compile("(?is)<Command>(.*?)</Command>");
    private static final Pattern TASK_ARGS = Pattern.compile("(?is)<Arguments>(.*?)</Arguments>");
    private static final int PAYLOAD_KEEP = 3000, FIELD_KEEP = 1500, MAX_FIELDS = 60;

    private final List<String> warnings = new ArrayList<>();
    private final Map<String, Integer> idCounts = new LinkedHashMap<>();
    private final Map<Status, Integer> statusCounts = new EnumMap<>(Status.class);
    private final List<LogEvent> unplaced = new ArrayList<>();
    private int rows = 0;

    /** Notes about missing columns, unreadable rows or records that were counted but not kept. */
    public List<String> warnings() { return warnings; }

    /** Every event in the CSV by "EventId (Provider)". */
    public Map<String, Integer> eventInventory() { return idCounts; }

    /** Number of event rows seen in the last parse. */
    public int rowCount() { return rows; }

    /** How many records ended in each {@link Status}. */
    public Map<Status, Integer> statusCounts() { return statusCounts; }

    /** Records with no usable timestamp (or no event id): preserved here, not on the timeline. */
    public List<LogEvent> unplaced() { return unplaced; }

    public List<LogEvent> parse(Path file) throws IOException {
        return parse(file, file.getFileName().toString(), "");
    }

    /**
     * @param sourceLabel what to show as the event's source (the original .evtx name for converted files)
     * @param originalPath path of the original .evtx, or "" if this CSV is itself the evidence
     */
    public List<LogEvent> parse(Path file, String sourceLabel, String originalPath) throws IOException {
        warnings.clear();
        idCounts.clear();
        statusCounts.clear();
        unplaced.clear();
        rows = 0;
        int genericCap = intSetting("max.generic.events", 250_000), genericKept = 0, genericNotKept = 0, dataRow = 0;
        List<LogEvent> out = new ArrayList<>();
        String csvName = file.getFileName().toString();
        try (CsvReader r = new CsvReader(file)) {
            String[] header = r.next();
            if (header == null) { warnings.add(csvName + ": empty file"); return out; }
            CsvReader.Cols c = new CsvReader.Cols(header);
            if (!c.has("eventid") || !c.has("timecreated"))
                throw new IOException("not an EvtxECmd CSV (no TimeCreated / EventId columns)");
            for (String col : new String[] {"provider", "username", "remotehost", "payload"})
                if (!c.has(col)) warnings.add(csvName + ": no '" + col + "' column; events that depend on it may be missing or have less detail");
            String[] row;
            while ((row = r.next()) != null) {
                dataRow++;
                if (row.length < 2 || String.join("", row).isBlank()) continue;   // blank line
                rows++;
                String id = c.get(row, "eventid").trim();
                String providerRaw = c.get(row, "provider");
                idCounts.merge(id + " (" + providerRaw.replace("Microsoft-Windows-", "") + ")", 1, Integer::sum);

                Ctx x = new Ctx();
                x.id = id;
                x.provider = providerRaw.toLowerCase();
                x.userCol = cleanUser(c.get(row, "username"));
                x.remote = c.get(row, "remotehost");
                x.mapDescription = c.get(row, "mapdescription");
                x.executableInfo = c.get(row, "executableinfo");
                String payload = c.get(row, "payload");
                String[] pds = new String[6];
                for (int i = 0; i < 6; i++) pds[i] = c.get(row, "payloaddata" + (i + 1));
                x.f = EventDataExtractor.fields(payload);
                x.pd = EventDataExtractor.payloadData(pds);
                x.blob = x.remote + " " + String.join(" ", pds) + " " + payload;
                x.payload = payload;

                String recNo = c.get(row, "recordnumber").trim(), evRec = c.get(row, "eventrecordid").trim();
                Map<String, String> a = x.attrs;
                a.put("evtx_event_id", id);
                if (!recNo.isEmpty()) a.put("record_number", recNo);
                if (!evRec.isEmpty()) a.put("event_record_id", evRec);
                putIf(a, "channel", c.get(row, "channel"));
                putIf(a, "provider", providerRaw);
                putIf(a, "computer", c.get(row, "computer"));
                a.put("csv_file", csvName);
                if (!originalPath.isEmpty()) a.put("original_evtx", originalPath);
                a.put("raw_ref", (originalPath.isEmpty() ? csvName : sourceLabel + (recNo.isEmpty() ? "" : " record " + recNo) + " via " + csvName)
                        + " row " + dataRow);
                if (!x.remote.isBlank()) a.put("remote_host", x.remote.trim());
                for (int i = 0; i < 6; i++) putIf(a, "payloaddata" + (i + 1), pds[i]);
                a.put("payload", payload.length() > PAYLOAD_KEEP ? payload.substring(0, PAYLOAD_KEEP) : payload);
                if (payload.length() > PAYLOAD_KEEP) a.put("payload_truncated", "true (full record: " + a.get("raw_ref") + ")");
                int n = 0;
                for (Map.Entry<String, String> e : x.f.entrySet()) {
                    if (n++ >= MAX_FIELDS) break;
                    a.put("field." + e.getKey(), e.getValue().length() > FIELD_KEEP ? e.getValue().substring(0, FIELD_KEEP) + "..." : e.getValue());
                }

                decode(x, file);
                LocalDateTime t = ShellbagTime.parse(c.get(row, "timecreated"));
                Status status = x.status;
                if (id.isEmpty()) status = Status.INVALID;
                else if (t == null) status = Status.MISSING_TIMESTAMP;
                a.put("parse_status", status.name());
                if (!x.note.isEmpty()) a.put("parse_note", x.note);
                statusCounts.merge(status, 1, Integer::sum);

                LogEvent ev = new LogEvent(t, x.type, x.user, x.ip, x.detail.isEmpty() ? "event " + id : x.detail, sourceLabel, a);
                if (status == Status.INVALID || status == Status.MISSING_TIMESTAMP) { unplaced.add(ev); continue; }
                if (x.type == Type.WINDOWS_EVENT) {
                    if (genericKept >= genericCap) { genericNotKept++; continue; }
                    genericKept++;
                }
                out.add(ev);
            }
        }
        if (genericNotKept > 0)
            warnings.add(csvName + ": " + genericNotKept + " unrecognised event(s) were counted in the inventory but not kept as events (limit "
                    + genericCap + "); raise 'max.generic.events' in sherlock.properties to keep them");
        int unp = unplaced.size();
        if (unp > 0) warnings.add(csvName + ": " + unp + " record(s) had no usable timestamp or event id; kept as unplaced records, not on the timeline");
        return out;
    }

    // ------------------------------------------------------------------ decoding

    private static final class Ctx {
        String id = "", provider = "", userCol = "", remote = "", mapDescription = "", executableInfo = "", blob = "", payload = "";
        Map<String, String> f = new LinkedHashMap<>(), pd = new LinkedHashMap<>(), attrs = new LinkedHashMap<>();
        Type type = Type.WINDOWS_EVENT;
        Status status = Status.UNSUPPORTED;
        String user = "", ip = null, detail = "", note = "";

        /** First non-empty named field among the names (case-insensitive). */
        String g(String... names) {
            for (String n : names)
                for (Map.Entry<String, String> e : f.entrySet())
                    if (e.getKey().equalsIgnoreCase(n) && !e.getValue().isBlank()) return e.getValue().trim();
            return "";
        }

        String pdv(String key) { return pd.getOrDefault(key, ""); }

        void set(String key, String value) { if (value != null && !value.isBlank() && !value.equals("-")) attrs.put(key, value.trim()); }
    }

    private void decode(Ctx x, Path file) {
        String id = x.id;
        switch (id) {
            case "4688": {
                x.type = Type.PROCESS_CREATED;
                String proc = x.g("NewProcessName", "ProcessName");
                String cmd = x.g("CommandLine");
                if (cmd.isEmpty()) cmd = x.executableInfo.trim();
                String parent = x.g("ParentProcessName", "CreatorProcessName");
                x.user = x.g("SubjectUserName");
                x.set("domain", x.g("SubjectDomainName"));
                x.set("process", proc);
                x.set("process_id", x.g("NewProcessId"));
                x.set("parent_process", parent);
                x.set("parent_process_id", x.g("ProcessId", "CreatorProcessId"));
                x.set("command", cmd);
                x.set("executable", proc);
                x.set("token_elevation", x.g("TokenElevationType"));
                x.detail = "Process created: " + (proc.isEmpty() ? "(name not recorded)" : proc) + (cmd.isEmpty() ? "" : "  cmd: " + cmd)
                        + (parent.isEmpty() ? "" : "  parent: " + parent) + (x.user.isEmpty() ? "" : "  by " + qualified(x));
                finish(x, !proc.isEmpty() || !cmd.isEmpty(), "no process name or command line");
                break;
            }
            case "4698": case "4699": case "4700": case "4701": case "4702": {
                x.type = Type.SCHEDULED_TASK;
                String verb = id.equals("4698") ? "created" : id.equals("4699") ? "deleted" : id.equals("4700") ? "enabled" : id.equals("4701") ? "disabled" : "updated";
                String name = x.g("TaskName");
                String xml = unescapeXml(x.g("TaskContent", "TaskContentNew"));
                Matcher mc = TASK_COMMAND.matcher(xml), ma = TASK_ARGS.matcher(xml);
                String action = (mc.find() ? mc.group(1).trim() : "") + (ma.find() ? " " + ma.group(1).trim() : "");
                x.user = x.g("SubjectUserName");
                x.set("domain", x.g("SubjectDomainName"));
                x.set("task_name", name);
                x.set("task_action", action.trim());
                if (!xml.isEmpty()) x.attrs.put("task_xml", xml.length() > 3000 ? xml.substring(0, 3000) + "..." : xml);
                x.set("task_event", verb);
                x.detail = "Scheduled task " + verb + ": " + (name.isEmpty() ? "(name not recorded)" : name)
                        + (action.isBlank() ? "" : "  action: " + action.trim()) + (x.user.isEmpty() ? "" : "  by " + qualified(x));
                finish(x, !name.isEmpty(), "no task name");
                break;
            }
            case "4768": case "4769": {
                x.type = Type.KERBEROS_TICKET;
                x.user = x.g("TargetUserName");
                String realm = x.g("TargetDomainName");
                int at = x.user.indexOf('@');                         // "svc_backup@FORELA.LOCAL": keep the plain account name, realm separately
                if (at > 0) { if (realm.isEmpty()) realm = x.user.substring(at + 1); x.user = x.user.substring(0, at); }
                x.set("domain", realm);
                setIp(x, x.g("IpAddress"));
                x.set("ip_port", x.g("IpPort"));
                String service = x.g("ServiceName"), enc = x.g("TicketEncryptionType"), status = x.g("Status");
                x.set("service_name", service);
                x.set("encryption_type", enc);
                if (!enc.isEmpty()) x.set("encryption_type_name", encName(enc));
                x.set("auth_status", status);
                x.set("ticket_options", x.g("TicketOptions"));
                x.detail = (id.equals("4768") ? "Kerberos TGT requested" : "Kerberos service ticket requested") + " for " + (x.user.isEmpty() ? "(unknown)" : x.user)
                        + (service.isEmpty() ? "" : " service " + service) + (x.ip == null ? "" : " from " + x.ip)
                        + (status.isEmpty() ? "" : " status " + status) + (enc.isEmpty() ? "" : " enc " + enc + " (" + encName(enc) + ")");
                finish(x, !x.user.isEmpty(), "no account name");
                break;
            }
            case "5140": case "5142": case "5143": case "5144": case "5145": {
                x.type = Type.NETWORK_SHARE;
                String verb = id.equals("5140") ? "accessed" : id.equals("5142") ? "created" : id.equals("5143") ? "modified" : id.equals("5144") ? "deleted" : "object accessed";
                x.user = x.g("SubjectUserName");
                x.set("domain", x.g("SubjectDomainName"));
                setIp(x, x.g("IpAddress"));
                x.set("ip_port", x.g("IpPort"));
                String share = x.g("ShareName"), path = x.g("ShareLocalPath", "SharePath"), rel = x.g("RelativeTargetName");
                x.set("share_name", share);
                x.set("share_path", path);
                x.set("object_path", rel);
                x.set("access_mask", x.g("AccessMask"));
                x.detail = "Network share " + verb + ": " + (share.isEmpty() ? "(name not recorded)" : share) + (path.isEmpty() ? "" : " -> " + path)
                        + (rel.isEmpty() ? "" : " object " + rel) + (x.user.isEmpty() ? "" : " by " + qualified(x)) + (x.ip == null ? "" : " from " + x.ip);
                finish(x, !share.isEmpty(), "no share name");
                break;
            }
            case "4799": {
                x.type = Type.GROUP_ENUMERATION;
                x.user = x.g("SubjectUserName");
                x.set("domain", x.g("SubjectDomainName"));
                String group = x.g("TargetUserName");
                x.set("group_name", group);
                x.set("group_domain", x.g("TargetDomainName"));
                x.set("process", x.g("CallerProcessName"));
                x.set("process_id", x.g("CallerProcessId"));
                x.detail = "Local group membership enumerated: " + (group.isEmpty() ? "(group not recorded)" : group)
                        + (x.g("CallerProcessName").isEmpty() ? "" : " by process " + x.g("CallerProcessName")) + (x.user.isEmpty() ? "" : " as " + qualified(x));
                finish(x, !group.isEmpty(), "no group name");
                break;
            }
            case "5379": case "5380": case "5381": case "5382": {
                x.type = Type.CREDENTIAL_ACCESS;
                x.user = x.g("SubjectUserName");
                x.set("domain", x.g("SubjectDomainName"));
                String target = x.g("TargetName");
                x.set("credential_target", target);
                x.set("credential_type", x.g("Type"));
                x.set("read_operation", x.g("ReadOperation"));
                x.set("credentials_returned", x.g("CountOfCredentialsReturned"));
                x.set("process_id", x.g("ClientProcessId"));
                x.detail = "Credential Manager " + (id.equals("5379") ? "credentials read" : "vault operation (event " + id + ")") + ": "
                        + (target.isEmpty() ? "(target not recorded)" : target) + (x.user.isEmpty() ? "" : " by " + qualified(x));
                finish(x, !target.isEmpty() || !x.user.isEmpty(), "no credential target or account");
                break;
            }
            case "4624": case "4625": {
                boolean ok = id.equals("4624");
                x.type = ok ? Type.LOGIN_SUCCESS : Type.FAILED_PASSWORD;
                Matcher tm = TARGET.matcher(x.pd.containsKey("target") ? "target: " + x.pd.get("target") : "");
                x.user = x.g("TargetUserName");
                if (x.user.isEmpty() && tm.find()) x.user = tm.group(1);
                if (x.user.isEmpty()) x.user = x.userCol;
                x.set("domain", x.g("TargetDomainName"));
                String ipField = x.g("IpAddress");
                setIp(x, ipField.isEmpty() ? anyIp(x.remote) : ipField);
                x.set("ip_port", x.g("IpPort"));
                String lt = x.g("LogonType");
                if (lt.isEmpty()) { Matcher m = LOGON_TYPE.matcher(x.blob); if (m.find()) lt = m.group(1); else lt = x.pdv("logontype"); }
                x.set("logon_type", lt);
                x.set("workstation", x.g("WorkstationName"));
                x.set("auth_package", x.g("AuthenticationPackageName"));
                x.set("logon_process", x.g("LogonProcessName"));
                x.set("process", x.g("ProcessName"));
                x.set("auth_status", x.g("Status"));
                x.set("sub_status", x.g("SubStatus"));
                x.set("subject_user", x.g("SubjectUserName"));
                x.detail = (ok ? "Successful logon" : "Failed logon") + (lt.isEmpty() ? "" : " type " + lt) + " for " + (x.user.isEmpty() ? "(unknown)" : qualified(x))
                        + (x.ip == null ? (x.remote.isBlank() ? "" : " from '" + x.remote.trim() + "'") : " from " + x.ip)
                        + (!ok && !x.g("Status").isEmpty() ? " status " + x.g("Status") + (x.g("SubStatus").isEmpty() ? "" : "/" + x.g("SubStatus")) : "");
                finish(x, !x.user.isEmpty() && !lt.isEmpty(), x.user.isEmpty() ? "no account name" : "no logon type");
                break;
            }
            case "4720": {
                x.type = Type.USER_CREATED;
                x.user = x.g("TargetUserName");
                if (x.user.isEmpty()) { Matcher m = TARGET.matcher(x.blob); if (m.find()) x.user = m.group(1); }
                x.set("domain", x.g("TargetDomainName"));
                x.set("created_by", x.g("SubjectUserName"));
                x.set("sam_account", x.g("SamAccountName"));
                x.detail = "User account created: " + (x.user.isEmpty() ? "(name not recorded)" : x.user) + (x.g("SubjectUserName").isEmpty() ? "" : " by " + x.g("SubjectUserName"));
                finish(x, !x.user.isEmpty(), "no account name");
                break;
            }
            case "7045": {
                if (!x.provider.contains("service control manager")) { generic(x); break; }
                x.type = Type.SERVICE_INSTALLED;
                String name = x.g("ServiceName"), image = x.g("ImagePath");
                if (name.isEmpty()) { Matcher m = SERVICE.matcher(x.blob); if (m.find()) name = m.group(1).trim(); }
                x.set("service_name", name);
                x.set("service_image", image);
                x.set("executable", image);
                x.set("service_type", x.g("ServiceType"));
                x.set("start_type", x.g("StartType"));
                x.set("service_account", x.g("AccountName"));
                x.detail = "Service installed: " + (name.isEmpty() ? "(name not recorded)" : name) + (image.isEmpty() ? "" : " image " + image);
                finish(x, !name.isEmpty(), "no service name");
                break;
            }
            case "1102": case "104": {
                if (!x.provider.contains("eventlog")) { generic(x); break; }
                x.type = Type.LOG_CLEARED;
                x.user = x.g("SubjectUserName");
                if (x.user.isEmpty()) x.user = x.userCol;
                x.set("domain", x.g("SubjectDomainName"));
                x.set("cleared_channel", x.g("Channel"));
                x.detail = (id.equals("1102") ? "Security" : "System") + " event log cleared (event " + id + ")" + (x.user.isEmpty() ? "" : " by " + x.user);
                x.status = Status.PARSED;
                break;
            }
            case "1149": {
                if (!x.provider.contains("remoteconnectionmanager")) { generic(x); break; }
                x.type = Type.RDP_CONNECTION;
                x.user = x.g("Param1");
                if (x.user.isEmpty()) x.user = x.userCol;
                x.set("domain", x.g("Param2"));
                String ipRaw = x.g("Param3");
                setIp(x, ipRaw.isEmpty() ? anyIp(x.blob) : ipRaw);
                x.detail = "RDP network connection event 1149 (the RDP service accepted a connection; this alone does not prove an interactive session)"
                        + (x.user.isEmpty() ? "" : " for " + qualified(x)) + (x.ip == null ? "" : " from " + x.ip);
                finish(x, x.ip != null || !x.user.isEmpty(), "no user or source address");
                break;
            }
            case "4104": {
                if (!x.provider.contains("powershell")) { generic(x); break; }
                x.type = Type.SCRIPT_BLOCK;
                String script = x.g("ScriptBlockText");
                if (script.isEmpty()) script = scriptText(x.payload);
                x.user = x.userCol;
                x.set("command", script);
                x.set("script_path", x.g("Path"));
                x.set("script_block_id", x.g("ScriptBlockId"));
                x.set("message_number", x.g("MessageNumber"));
                x.detail = "PowerShell script block: " + (script.length() > 140 ? script.substring(0, 140) + "..." : script);
                finish(x, !script.isEmpty(), "no script text");
                break;
            }
            default:
                if (x.provider.contains("smartscreen")) {
                    String path = smartScreenPath(x.payload);
                    if (path != null) {
                        x.type = Type.FILE_ACTIVITY;
                        x.attrs.put("path", path);
                        x.attrs.put("source", "smartscreen");
                        Matcher um = USER_IN_PATH.matcher(path);
                        x.user = um.find() ? um.group(1) : x.userCol;
                        x.detail = "SmartScreen saw " + path;
                        x.status = Status.PARSED;
                        break;
                    }
                }
                generic(x);
                break;
        }
    }

    /** No dedicated handling: keep the record as a generic Windows event with the fields that could be read. */
    private void generic(Ctx x) {
        x.type = Type.WINDOWS_EVENT;
        x.status = Status.UNSUPPORTED;
        x.user = !x.userCol.isEmpty() ? x.userCol : x.g("SubjectUserName", "TargetUserName");
        String ip = x.g("IpAddress", "SourceAddress", "ClientAddress");
        if (!ip.isEmpty()) setIp(x, ip);
        String dest = x.g("DestAddress", "DestinationAddress", "DestinationIp");
        x.set("dest_ip", dest);
        x.set("process", x.g("ProcessName", "NewProcessName", "Image", "Application"));
        x.set("command", x.g("CommandLine"));
        x.set("object_path", x.g("ObjectName", "TargetObject", "TargetFilename", "ObjectValueName"));
        StringBuilder d = new StringBuilder();
        d.append(x.mapDescription.isBlank() ? "Event " + x.id : x.mapDescription.trim());
        if (!x.provider.isEmpty()) d.append(" [").append(x.attrs.getOrDefault("provider", x.provider).replace("Microsoft-Windows-", "")).append("]");
        int n = 0;
        for (Map.Entry<String, String> e : x.f.entrySet()) {
            if (n++ >= 3) break;
            String v = e.getValue().length() > 60 ? e.getValue().substring(0, 60) + "..." : e.getValue();
            if (!v.isBlank()) d.append("  ").append(e.getKey()).append("=").append(v);
        }
        x.detail = d.toString();
        x.note = "no dedicated handling for this event id yet; kept as a generic event";
    }

    /** PARSED if the expected data is there, PARTIAL if not (with a note saying what is missing). */
    private static void finish(Ctx x, boolean complete, String missing) {
        x.status = complete ? Status.PARSED : Status.PARTIAL;
        if (!complete) x.note = "expected field missing: " + missing;
    }

    private static void setIp(Ctx x, String raw) {
        if (raw == null || raw.isBlank()) return;
        String ip = raw.trim();
        if (ip.startsWith("::ffff:")) ip = ip.substring(7);
        x.attrs.put("ip_raw", raw.trim());
        boolean none = ip.equals("-") || ip.equals("::1") || ip.startsWith("127.") || ip.equals("0.0.0.0");
        boolean looksLikeIp = IPV4.matcher(ip).matches() || (ip.chars().filter(ch -> ch == ':').count() >= 2 && ip.matches("[0-9a-fA-F:.%]+"));
        x.ip = (!none && looksLikeIp) ? ip : null;
    }

    private static String qualified(Ctx x) {
        String d = x.attrs.getOrDefault("domain", "");
        return d.isEmpty() ? x.user : d + "\\" + x.user;
    }

    private static void putIf(Map<String, String> a, String k, String v) { if (v != null && !v.isBlank()) a.put(k, v.trim()); }

    private static String unescapeXml(String s) {
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    }

    /** Names for the Kerberos encryption-type codes that appear in events 4768/4769. */
    static String encName(String code) {
        switch (code.toLowerCase()) {
            case "0x1": return "DES-CBC-CRC";
            case "0x3": return "DES-CBC-MD5";
            case "0x11": return "AES128";
            case "0x12": return "AES256";
            case "0x17": return "RC4-HMAC";
            case "0x18": return "RC4-HMAC-EXP";
            case "0xffffffff": return "none (request failed)";
            default: return "unknown";
        }
    }

    private static int intSetting(String key, int dflt) {
        try { return Integer.parseInt(ToolConfig.get(key, String.valueOf(dflt))); } catch (NumberFormatException e) { return dflt; }
    }

    // ------------------------------------------------------------------ helpers kept for callers and tests

    /** SmartScreen payloads are JSON inside JSON, so paths carry several layers of backslashes; flatten them. */
    static String smartScreenPath(String payload) {
        if (payload == null || payload.isEmpty()) return null;
        Matcher m = SS_PATH.matcher(payload.replace("\\\"", "\""));
        return m.find() ? m.group(1).replaceAll("\\\\+", "\\\\") : null;
    }

    /** Text after "ScriptBlockText" (or the whole payload), with JSON escapes flattened, capped at 4000 characters. */
    static String scriptText(String payload) {
        if (payload == null) return "";
        int i = payload.indexOf("ScriptBlockText");
        String s = i >= 0 ? payload.substring(i + "ScriptBlockText".length()) : payload;
        if (s.length() > 4000) s = s.substring(0, 4000);
        s = s.replace("\\r", " ").replace("\\n", " ").replace("\\\"", "\"").replace("\\\\", "\\");
        int t = s.indexOf("#text");
        if (i >= 0 && t >= 0) s = s.substring(t + "#text".length());
        if (i >= 0) s = s.replaceFirst("^[^A-Za-z0-9$(\\-]+", "");
        return s.replaceAll("[\"\\]}\\s]+$", "").trim();
    }

    /** First IPv4 address in the text, private ones included; loopback and 0.0.0.0 count as "no remote address". */
    static String anyIp(String s) {
        Matcher m = IPV4.matcher(s == null ? "" : s);
        while (m.find()) {
            String ip = m.group();
            if (!ip.startsWith("127.") && !ip.equals("0.0.0.0")) return ip;
        }
        return null;
    }

    private static String cleanUser(String u) {
        if (u == null) return "";
        u = u.trim();
        int i = u.lastIndexOf('\\');
        return i >= 0 ? u.substring(i + 1) : u;
    }
}
