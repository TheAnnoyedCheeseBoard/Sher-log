package dfir;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/** $J (USN journal) rows have no folder path; take it from the $MFT row with the same entry and sequence number. */
public final class PathResolver {
    private PathResolver() {}

    public static List<LogEvent> resolve(List<LogEvent> events) {
        Map<String, String> pathByKey = new HashMap<>();
        for (LogEvent e : events)
            if (e.type() == Type.FILE_CREATED && "mft".equals(e.attr("source")) && !e.attr("key").isEmpty())
                pathByKey.put(e.attr("key"), e.attr("path"));

        List<LogEvent> out = new ArrayList<>(events.size());
        for (LogEvent e : events) {
            if (e.type() == Type.FILE_CREATED && "usn".equals(e.attr("source")) && e.attr("path").isEmpty()) {
                String path = pathByKey.get(e.attr("key"));
                if (path != null) {
                    Map<String, String> a = new LinkedHashMap<>(e.attrs());
                    a.put("path", path);
                    String u = e.user();
                    java.util.regex.Matcher um = java.util.regex.Pattern.compile("(?i)\\\\Users\\\\([^\\\\]+)").matcher(path);
                    if ((u == null || u.isEmpty()) && um.find()) u = um.group(1);
                    out.add(new LogEvent(e.time(), e.type(), u, e.ip(), "[USN FileCreate] " + path, e.source(), a));
                    continue;
                }
            }
            out.add(e);
        }
        return out;
    }
}
