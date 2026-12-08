package dfir;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/** Patterns that mark a web request as an attack attempt. */
public final class WebSignatures {
    private WebSignatures() {}

    private static final Pattern TRAVERSAL = Pattern.compile("\\.\\./|\\.\\.\\\\");
    private static final Pattern SQLI = Pattern.compile("(?i)union(\\s|\\+|/\\*.*?\\*/)+select|\\bor\\b\\s+1=1|sleep\\(\\d|benchmark\\(|information_schema|'\\s*or\\s*'");
    private static final Pattern XSS = Pattern.compile("(?i)<script|javascript:|onerror\\s*=");
    private static final Pattern CMDI = Pattern.compile("(?i)([;|`]|\\$\\()\\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\\b|[?&]cmd=|/bin/(ba)?sh|\\bpowershell\\b|eval\\(|base64_decode");
    private static final Pattern PROBE = Pattern.compile("(?i)/etc/passwd|/etc/shadow|wp-config|/\\.env\\b|/\\.git/|/\\.ssh/|id_rsa|phpinfo|\\.aws/credentials|web\\.config");
    private static final Pattern LOG4J = Pattern.compile("(?i)\\$\\{jndi:");
    private static final Pattern SCANNER_UA = Pattern.compile("(?i)sqlmap|nikto|nmap|gobuster|dirbuster|wfuzz|nuclei|masscan|hydra|acunetix|zgrab|feroxbuster|burp");

    /** Returns a short label such as "path traversal", or null if the request looks normal. */
    public static String attackKind(String rawPath, String userAgent) {
        String path = rawPath == null ? "" : rawPath;
        try {
            path = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (RuntimeException ignored) {
            // keep the raw path
        }
        if (userAgent != null && SCANNER_UA.matcher(userAgent).find()) return "scanner tool user-agent";
        if (LOG4J.matcher(path).find()) return "Log4Shell (JNDI)";
        if (TRAVERSAL.matcher(path).find()) return "path traversal";
        if (SQLI.matcher(path).find()) return "SQL injection";
        if (XSS.matcher(path).find()) return "cross-site scripting";
        if (CMDI.matcher(path).find()) return "command injection / webshell";
        if (PROBE.matcher(path).find()) return "sensitive file probe";
        return null;
    }
}
