package dfir.rules;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Shared "this looks unusual" checks for task actions, service images and command lines. They are leads, never proof. */
final class Risky {
    private Risky() {}

    static final Pattern LOCATION = Pattern.compile("(?i)\\\\appdata\\\\|\\\\temp\\\\|\\\\users\\\\public\\\\|\\\\programdata\\\\|\\\\windows\\\\temp\\\\|%temp%|%appdata%");
    static final Pattern LAUNCHER = Pattern.compile("(?i)powershell|pwsh|cmd(\\.exe)?\\s*/c|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|%comspec%");
    static final Pattern ENCODED = Pattern.compile("(?i)\\s-(enc|encodedcommand|e)\\s+[A-Za-z0-9+/=]{20,}");
    static final Pattern URL = Pattern.compile("(?i)https?://");

    /** Plain-language reasons the text looks unusual, or "" if nothing stands out. */
    static String reasons(String text) {
        if (text == null || text.isBlank()) return "";
        List<String> r = new ArrayList<>();
        if (LOCATION.matcher(text).find()) r.add("runs something from a user-writable folder");
        if (LAUNCHER.matcher(text).find()) r.add("uses a script host or command interpreter");
        if (ENCODED.matcher(text).find()) r.add("contains an encoded command");
        if (URL.matcher(text).find()) r.add("refers to a web address");
        return String.join("; ", r);
    }
}
