package model;

import java.time.LocalDateTime;
import java.util.Map;

/** One normalized event, whatever file it came from. Every rule works on this. */
public record LogEvent(LocalDateTime time, Type type, String user, String ip, String detail, String source,
                       Map<String, String> attrs) {

    public enum Type { FAILED_PASSWORD, INVALID_USER, LOGIN_SUCCESS, USER_CREATED, GROUP_ADDED, SUDO_COMMAND,
        CONNECTION_ACCEPTED, CLIENT_METADATA, CONNECTION_ENDED, SHELLBAG_ENTRY,
        ACCOUNT_STATE, SHELL_COMMAND,
        LOG_CLEARED, RDP_CONNECTION, SERVICE_INSTALLED, FILE_ACTIVITY, FILE_CREATED,
        WEB_REQUEST, SCRIPT_BLOCK, PROGRAM_RUN,
        REGISTRY_ARTIFACT,
        PROCESS_CREATED, SCHEDULED_TASK, KERBEROS_TICKET, NETWORK_SHARE, GROUP_ENUMERATION, CREDENTIAL_ACCESS,
        /** Any readable Windows event without a dedicated type; kept so no record is silently dropped. */
        WINDOWS_EVENT }

    /** Convenience constructor for events that need no extra attributes. */
    public LogEvent(LocalDateTime time, Type type, String user, String ip, String detail, String source) {
        this(time, type, user, ip, detail, source, Map.of());
    }

    /** Extra attribute (for example path or shell_type), or "" if absent. */
    public String attr(String key) {
        String v = attrs == null ? null : attrs.get(key);
        return v == null ? "" : v;
    }

    @Override
    public String toString() {
        return (time == null ? "(no timestamp)" : time.toString()) + "  " + type + (user == null || user.isEmpty() ? "" : "  user=" + user) + (ip == null ? "" : "  ip=" + ip)
                + (detail == null || detail.isEmpty() ? "" : "  " + detail) + "  [" + source + "]";
    }
}
