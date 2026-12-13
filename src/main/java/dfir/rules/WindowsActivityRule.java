package dfir.rules;

import java.time.Duration;
import java.util.*;
import model.Finding;
import model.Finding.Confidence;
import model.Finding.Severity;
import model.LogEvent;
import model.LogEvent.Type;

/**
 * Windows Security-log activity: scheduled tasks, Kerberos tickets, network shares, Credential Manager reads and local group
 * enumeration. Each area gets a plain INFO summary (so the records are visible) and, only where the evidence supports it, a
 * flagged finding with a stated confidence. Normal-looking activity is summarised, never called malicious.
 */
public class WindowsActivityRule implements Rule {
    private static final int FAILED_TGT_THRESHOLD = 5, RC4_THRESHOLD = 5, ENUM_TICKETS = 10, CRED_BURST = 10, CAP = 200;
    private static final Duration RC4_WINDOW = Duration.ofMinutes(10), ENUM_WINDOW = Duration.ofMinutes(5), CRED_WINDOW = Duration.ofMinutes(10);

    @Override public String name() { return "windows-activity"; }

    @Override
    public List<Finding> evaluate(List<LogEvent> events) {
        List<Finding> out = new ArrayList<>();
        tasks(events, out);
        kerberos(events, out);
        shares(events, out);
        credentials(events, out);
        groups(events, out);
        return out;
    }

    // ------------------------------------------------------------------ scheduled tasks
    private void tasks(List<LogEvent> events, List<Finding> out) {
        List<LogEvent> all = of(events, Type.SCHEDULED_TASK);
        if (all.isEmpty()) return;
        for (LogEvent e : all) {
            if (e.attr("task_event").equals("deleted")) continue;
            String reasons = Risky.reasons(e.attr("task_action") + " " + e.attr("task_xml"));
            if (reasons.isEmpty()) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Scheduled task " + e.attr("task_event") + " with an unusual action: " + e.attr("task_name"),
                    "Task '" + e.attr("task_name") + "' was " + e.attr("task_event") + " at " + e.time() + (e.user().isEmpty() ? "" : " by " + e.user())
                            + ". Action: " + (e.attr("task_action").isEmpty() ? "(not recorded)" : e.attr("task_action")) + ". Flagged because it " + reasons
                            + ". Scheduled tasks are a normal Windows feature, so this is a lead to check, not proof of compromise.",
                    List.of(e), Confidence.MEDIUM, "Task action " + reasons + "."));
        }
        Set<String> names = new LinkedHashSet<>();
        for (LogEvent e : all) names.add(e.attr("task_name"));
        StringBuilder d = new StringBuilder(all.size() + " scheduled-task event(s) across " + names.size() + " task(s): ");
        int i = 0;
        for (LogEvent e : all) {
            if (i++ >= 8) break;
            d.append(i > 1 ? "; " : "").append(e.time()).append(" ").append(e.attr("task_event")).append(" ").append(e.attr("task_name"));
        }
        out.add(new Finding(Severity.INFO, name(), "Scheduled task activity: " + all.size() + " event(s)", d.toString(), cap(all), Confidence.HIGH,
                "Task create/update/delete events were recorded in the Security log."));
    }

    // ------------------------------------------------------------------ Kerberos
    private void kerberos(List<LogEvent> events, List<Finding> out) {
        List<LogEvent> krb = of(events, Type.KERBEROS_TICKET);
        if (krb.isEmpty()) return;

        // repeated failures for one account from one address
        Map<String, List<LogEvent>> failed = new LinkedHashMap<>();
        for (LogEvent e : krb) {
            String s = e.attr("auth_status");
            if (!s.isEmpty() && !s.equalsIgnoreCase("0x0") && !s.equals("0"))
                failed.computeIfAbsent(e.user() + "|" + e.ip(), k -> new ArrayList<>()).add(e);
        }
        for (List<LogEvent> l : failed.values()) {
            if (l.size() < FAILED_TGT_THRESHOLD) continue;
            Map<String, Integer> codes = new TreeMap<>();
            for (LogEvent e : l) codes.merge(e.attr("auth_status") + " " + statusMeaning(e.attr("auth_status")), 1, Integer::sum);
            out.add(new Finding(Severity.MEDIUM, name(), "Repeated Kerberos failures for " + l.get(0).user() + (l.get(0).ip() == null ? "" : " from " + l.get(0).ip()),
                    l.size() + " failed Kerberos requests between " + l.get(0).time() + " and " + l.get(l.size() - 1).time() + ". Status codes: " + codes
                            + ". This can be password guessing, but failures also come from stale credentials and misconfigured services.",
                    cap(l), Confidence.MEDIUM, "At least " + FAILED_TGT_THRESHOLD + " failed Kerberos requests for the same account and address."));
        }

        // many RC4 service tickets for user-account services in a short time
        Map<String, List<LogEvent>> rc4 = new LinkedHashMap<>();
        for (LogEvent e : krb)
            if (e.attr("evtx_event_id").equals("4769") && e.attr("encryption_type").equalsIgnoreCase("0x17") && userService(e.attr("service_name")))
                rc4.computeIfAbsent(e.user(), k -> new ArrayList<>()).add(e);
        for (Map.Entry<String, List<LogEvent>> g : rc4.entrySet()) {
            List<LogEvent> burst = burst(g.getValue(), RC4_WINDOW, RC4_THRESHOLD, "service_name");
            if (burst.isEmpty()) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Several RC4 Kerberos service tickets requested by " + g.getKey(),
                    distinct(burst, "service_name") + " different service accounts received RC4-encrypted tickets within " + RC4_WINDOW.toMinutes() + " minutes, starting "
                            + burst.get(0).time() + ". This pattern is associated with Kerberoasting, but older systems legitimately use RC4, so check which services support AES before drawing a conclusion.",
                    cap(burst), Confidence.LOW, "RC4 (0x17) service tickets for several user-account services in a short window."));
        }

        // many different service tickets in a short time (any encryption)
        Map<String, List<LogEvent>> byUser = new LinkedHashMap<>();
        for (LogEvent e : krb) if (e.attr("evtx_event_id").equals("4769") && userService(e.attr("service_name"))) byUser.computeIfAbsent(e.user(), k -> new ArrayList<>()).add(e);
        for (Map.Entry<String, List<LogEvent>> g : byUser.entrySet()) {
            List<LogEvent> burst = burst(g.getValue(), ENUM_WINDOW, ENUM_TICKETS, "service_name");
            if (burst.isEmpty() || rc4.containsKey(g.getKey())) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Many different Kerberos service tickets requested by " + g.getKey(),
                    distinct(burst, "service_name") + " different services within " + ENUM_WINDOW.toMinutes() + " minutes, starting " + burst.get(0).time()
                            + ". Could be service discovery or a busy workstation.", cap(burst), Confidence.LOW, "Unusually many distinct service tickets in a short window."));
        }

        long tgt = krb.stream().filter(e -> e.attr("evtx_event_id").equals("4768")).count();
        Set<String> accounts = new TreeSet<>();
        for (LogEvent e : krb) if (!e.user().isEmpty()) accounts.add(e.user());
        out.add(new Finding(Severity.INFO, name(), "Kerberos ticket activity: " + krb.size() + " event(s)",
                tgt + " TGT request(s) (4768) and " + (krb.size() - tgt) + " service-ticket request(s) (4769) for " + accounts.size() + " account(s): "
                        + String.join(", ", accounts.stream().limit(12).toList()) + (accounts.size() > 12 ? ", ..." : "") + ". " + failed.values().stream().mapToInt(List::size).sum() + " had a non-zero status.",
                cap(krb), Confidence.HIGH, "Kerberos ticket events were recorded."));
    }

    // ------------------------------------------------------------------ network shares
    private void shares(List<LogEvent> events, List<Finding> out) {
        List<LogEvent> sh = of(events, Type.NETWORK_SHARE);
        if (sh.isEmpty()) return;
        for (LogEvent e : sh) {
            if (!e.attr("evtx_event_id").equals("5142")) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Network share created: " + e.attr("share_name"),
                    "Share '" + e.attr("share_name") + "'" + (e.attr("share_path").isEmpty() ? "" : " -> " + e.attr("share_path")) + " was created at " + e.time()
                            + (e.user().isEmpty() ? "" : " by " + e.user()) + ". Creating a share is normal administration but also how data is exposed for collection.",
                    List.of(e), Confidence.MEDIUM, "A network share was created (event 5142)."));
        }
        Map<String, List<LogEvent>> admin = new LinkedHashMap<>();
        for (LogEvent e : sh) {
            String s = e.attr("share_name");
            if ((e.attr("evtx_event_id").equals("5140") || e.attr("evtx_event_id").equals("5145")) && s.endsWith("$") && !s.toUpperCase().endsWith("IPC$") && e.ip() != null)
                admin.computeIfAbsent(e.user() + "|" + e.ip() + "|" + s, k -> new ArrayList<>()).add(e);
        }
        for (List<LogEvent> l : admin.values())
            out.add(new Finding(Severity.MEDIUM, name(), "Administrative share " + l.get(0).attr("share_name") + " accessed from " + l.get(0).ip(),
                    l.size() + " access event(s) between " + l.get(0).time() + " and " + l.get(l.size() - 1).time()
                            + (l.get(0).user().isEmpty() ? "" : " as " + l.get(0).user()) + ". Administrative shares are used by management tools and by lateral movement; check whether this source and account are expected.",
                    cap(l), Confidence.MEDIUM, "A hidden/administrative share was accessed over the network."));
        Map<String, Integer> names = new TreeMap<>();
        for (LogEvent e : sh) names.merge(e.attr("share_name").isEmpty() ? "(unknown)" : e.attr("share_name"), 1, Integer::sum);
        out.add(new Finding(Severity.INFO, name(), "Network share activity: " + sh.size() + " event(s)", "Shares seen: " + names + ".", cap(sh), Confidence.HIGH,
                "Share access/creation events were recorded."));
    }

    // ------------------------------------------------------------------ Credential Manager
    private void credentials(List<LogEvent> events, List<Finding> out) {
        List<LogEvent> cr = of(events, Type.CREDENTIAL_ACCESS);
        if (cr.isEmpty()) return;
        Map<String, List<LogEvent>> byUser = new LinkedHashMap<>();
        for (LogEvent e : cr) byUser.computeIfAbsent(e.user(), k -> new ArrayList<>()).add(e);
        for (Map.Entry<String, List<LogEvent>> g : byUser.entrySet()) {
            List<LogEvent> burst = burst(g.getValue(), CRED_WINDOW, CRED_BURST, null);
            if (burst.isEmpty()) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Many Credential Manager reads by " + g.getKey(),
                    burst.size() + " reads within " + CRED_WINDOW.toMinutes() + " minutes, starting " + burst.get(0).time()
                            + ". Applications read stored credentials routinely; a burst is worth a look but is not proof of theft.", cap(burst), Confidence.LOW,
                    "Unusually many Credential Manager reads in a short window."));
        }
        Set<String> targets = new LinkedHashSet<>();
        for (LogEvent e : cr) if (!e.attr("credential_target").isEmpty()) targets.add(e.attr("credential_target"));
        out.add(new Finding(Severity.INFO, name(), "Credential Manager activity: " + cr.size() + " event(s)",
                "Targets read: " + String.join("; ", targets.stream().limit(8).toList()) + (targets.size() > 8 ? "; ..." : "") + ".", cap(cr), Confidence.HIGH,
                "Credential Manager events were recorded."));
    }

    // ------------------------------------------------------------------ local group enumeration
    private void groups(List<LogEvent> events, List<Finding> out) {
        List<LogEvent> gr = of(events, Type.GROUP_ENUMERATION);
        if (gr.isEmpty()) return;
        for (LogEvent e : gr) {
            String p = e.attr("process").toLowerCase();
            if (p.isEmpty() || p.contains("\\windows\\") || p.contains("\\program files")) continue;
            out.add(new Finding(Severity.MEDIUM, name(), "Local group enumerated by a process outside the Windows folder: " + e.attr("group_name"),
                    "Group '" + e.attr("group_name") + "' was enumerated at " + e.time() + " by " + e.attr("process") + (e.user().isEmpty() ? "" : " as " + e.user())
                            + ". Discovery is a normal step for administrators and for intruders.", List.of(e), Confidence.LOW, "Group enumeration by a process from an unusual location."));
        }
        Map<String, Integer> groups = new TreeMap<>();
        for (LogEvent e : gr) groups.merge(e.attr("group_name").isEmpty() ? "(unknown)" : e.attr("group_name"), 1, Integer::sum);
        out.add(new Finding(Severity.INFO, name(), "Local group enumeration: " + gr.size() + " event(s)", "Groups enumerated: " + groups + ".", cap(gr), Confidence.HIGH,
                "Group enumeration events (4799) were recorded."));
    }

    // ------------------------------------------------------------------ helpers
    private static List<LogEvent> of(List<LogEvent> events, Type t) {
        List<LogEvent> l = new ArrayList<>();
        for (LogEvent e : events) if (e.type() == t) l.add(e);
        return l;
    }

    private static List<LogEvent> cap(List<LogEvent> l) { return new ArrayList<>(l.subList(0, Math.min(l.size(), CAP))); }

    /** Account used by a person or an application (not a machine account, not krbtgt). */
    private static boolean userService(String service) {
        return !service.isEmpty() && !service.endsWith("$") && !service.equalsIgnoreCase("krbtgt") && !service.toLowerCase().startsWith("krbtgt/");
    }

    private static int distinct(List<LogEvent> l, String attr) {
        Set<String> s = new HashSet<>();
        for (LogEvent e : l) s.add(e.attr(attr));
        return s.size();
    }

    /**
     * First run of events inside one time window that reaches the threshold (counting distinct values of {@code distinctAttr},
     * or plain events if null). Returns an empty list if no window qualifies.
     */
    private static List<LogEvent> burst(List<LogEvent> sorted, Duration window, int threshold, String distinctAttr) {
        for (int i = 0; i < sorted.size(); i++) {
            int j = i;
            Set<String> seen = new HashSet<>();
            while (j < sorted.size() && Duration.between(sorted.get(i).time(), sorted.get(j).time()).compareTo(window) <= 0) {
                seen.add(distinctAttr == null ? String.valueOf(j) : sorted.get(j).attr(distinctAttr));
                j++;
            }
            if (seen.size() >= threshold) return new ArrayList<>(sorted.subList(i, j));
        }
        return List.of();
    }

    static String statusMeaning(String code) {
        switch (code.toLowerCase()) {
            case "0x6": return "(account not found)";
            case "0x12": return "(account disabled, locked or expired)";
            case "0x17": return "(password expired)";
            case "0x18": return "(wrong password)";
            case "0x25": return "(clock difference too large)";
            default: return "";
        }
    }
}
