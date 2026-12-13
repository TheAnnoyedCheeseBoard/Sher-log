package dfir;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pulls named fields out of an EvtxECmd record without depending on column positions or on the event's schema.
 * 1) The Payload column: JSON copy of the event's EventData/UserData. Data elements with @Name/#text become name -> text;
 *    other scalar leaves keep their own names (SubjectUserName, Param3 ...). XML-looking payloads are handled too.
 * 2) PayloadData1..6: EvtxECmd map output such as "Target: DOM-slash-user" or "LogonType 3", kept as lower-case keys for
 *    use only where a named field is missing.
 * Nothing is invented: a field that is not present is simply absent.
 */
public final class EventDataExtractor {
    private static final Pattern XML_DATA = Pattern.compile("<Data Name=\"([^\"]+)\"\\s*/?>(?:([^<]*)</Data>)?");
    private static final Pattern PD_COLON = Pattern.compile("^\\s*([A-Za-z][\\w .-]{0,40}?):\\s*(.+)$");
    private static final Pattern PD_SPACE = Pattern.compile("^\\s*([A-Za-z]\\w{2,30})\\s+(\\S.*)$");

    private EventDataExtractor() {}

    /** Named fields from the Payload column (first occurrence of a name wins). Never throws. */
    public static Map<String, String> fields(String payload) {
        Map<String, String> out = new LinkedHashMap<>();
        if (payload == null || payload.isBlank()) return out;
        String t = payload.trim();
        try {
            if (t.startsWith("{") || t.startsWith("[")) {
                walk(MiniJson.parse(t), out);
                return out;
            }
        } catch (RuntimeException e) {
            // malformed JSON: fall through to the XML-style scan, then give up quietly
        }
        Matcher m = XML_DATA.matcher(t);
        while (m.find()) out.putIfAbsent(m.group(1), m.group(2) == null ? "" : m.group(2).trim());
        return out;
    }

    /** "Key: value" and "Key value" pairs from PayloadData1..6, keys lower-cased with spaces removed. */
    public static Map<String, String> payloadData(String... payloadData) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String pd : payloadData) {
            if (pd == null || pd.isBlank()) continue;
            Matcher c = PD_COLON.matcher(pd);
            if (c.matches()) { out.putIfAbsent(c.group(1).toLowerCase().replace(" ", ""), c.group(2).trim()); continue; }
            Matcher s = PD_SPACE.matcher(pd);
            if (s.matches()) out.putIfAbsent(s.group(1).toLowerCase(), s.group(2).trim());
        }
        return out;
    }

    private static void walk(Object node, Map<String, String> out) {
        if (node instanceof java.util.List) {
            for (Object o : (java.util.List<?>) node) walk(o, out);
        } else if (node instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) node;
            if (m.containsKey("@Name")) {
                Object text = m.get("#text");
                out.putIfAbsent(String.valueOf(m.get("@Name")), text == null ? "" : scalar(text));
                return;
            }
            for (Map.Entry<?, ?> e : m.entrySet()) {
                String k = String.valueOf(e.getKey());
                Object v = e.getValue();
                if (v instanceof Map || v instanceof java.util.List) walk(v, out);
                else if (!k.startsWith("@") && !k.equals("#text")) out.putIfAbsent(k, v == null ? "" : scalar(v));
            }
        }
    }

    private static String scalar(Object o) {
        if (o instanceof Double && (Double) o == Math.rint((Double) o)) return String.valueOf(((Double) o).longValue());
        return String.valueOf(o);
    }
}
