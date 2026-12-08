package dfir;

import java.time.LocalDateTime;

/** Public wrapper so rules can read timestamps stored in event attributes. */
public final class ShellbagTime {
    private ShellbagTime() {}
    public static LocalDateTime parse(String s) { return ShellbagParser.parseTime(s); }
}
