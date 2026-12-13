package dfir.rules;

import java.util.ArrayList;
import java.util.List;
import model.Finding;
import model.Finding.Confidence;

/**
 * Fills in confidence and the reason for findings produced by rules that do not state them. Confidence answers "how well
 * does the evidence support this?", separately from severity ("how bad would it be if true?"). A rule that sets its own
 * confidence is never overridden. Defaults are deliberately cautious.
 */
public final class FindingEnricher {
    private FindingEnricher() {}

    public static List<Finding> enrich(List<Finding> findings) {
        List<Finding> out = new ArrayList<>(findings.size());
        for (Finding f : findings) out.add(f.confidence() != Confidence.UNSET ? f : defaults(f));
        return out;
    }

    private static Finding defaults(Finding f) {
        String t = f.title();
        switch (f.rule()) {
            case "brute-force":
                return t.startsWith("Successful login")
                        ? f.withConfidence(Confidence.MEDIUM, "A login from the same address after the failures; this does not prove the password was guessed.")
                        : f.withConfidence(Confidence.HIGH, "More than 4 failed passwords from one address were counted in the logs.");
            case "multi-account-ip":
                return f.withConfidence(Confidence.LOW, "One address used several accounts; shared gateways and administrators do this legitimately.");
            case "persistence":
                return f.withConfidence(Confidence.MEDIUM, "An account was created and then used or given admin rights; the link between the events is by name and time.");
            case "connections-without-metadata":
                return f.withConfidence(Confidence.MEDIUM, "Many connections with no client metadata match the exploit pattern; normal drivers always send metadata.");
            case "password-login-to-passwordless-account":
                return f.withConfidence(Confidence.HIGH, "The shadow file says no password can work for this account, yet a password login was accepted.");
            case "suspicious-commands":
                return f.withConfidence(Confidence.MEDIUM, "The command text matches a known pattern; it was not seen running its effect.");
            case "windows-event-signals":
                if (t.startsWith("Event log cleared")) return f.withConfidence(Confidence.HIGH, "The log-cleared event itself is recorded.");
                if (t.startsWith("RDP")) return f.withConfidence(Confidence.LOW, "Event 1149 shows a connection was accepted, not that a session started.");
                return f.withConfidence(Confidence.MEDIUM, "A service installation event was recorded; whether it is expected needs checking.");
            case "tool-usage":
                return f.withConfidence(Confidence.MEDIUM, "Identified from the file name or path only.");
            case "sensitive-file-access":
                return f.withConfidence(Confidence.LOW, "Based on file names only; the contents were not seen.");
            case "file-drops":
                return f.withConfidence(Confidence.MEDIUM, "Files appeared together in a pattern typical of archive exploits; the archive contents were not seen.");
            case "web-requests":
                return f.withConfidence(Confidence.MEDIUM, "Matched request patterns in the access log; the server's response content was not seen.");
            case "network-share-access":
            case "archive-browsing":
                return f.withConfidence(Confidence.MEDIUM, "Shellbags show Explorer folder navigation or namespace references, not file activity.");
            case "sensitive-folders":
            case "staging-archive":
                return f.withConfidence(Confidence.LOW, "Names and file-system times only; no file contents or copy operations were seen.");
            case "shellbag-summary":
                return f.withConfidence(Confidence.HIGH, "These shellbag records exist in the hive; what they mean for file activity is low confidence.");
            case "registry-artefacts":
                return t.startsWith("RecentDocs")
                        ? f.withConfidence(Confidence.LOW, "The RecentDocs plugin is unvalidated and a name does not prove a file was opened.")
                        : f.withConfidence(Confidence.MEDIUM, "Read directly from the user's registry hive; times are key-level where stated.");
            default:
                return f.withConfidence(Confidence.MEDIUM, "Matched rule '" + f.rule() + "'.");
        }
    }
}
