package dfir.rules;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;

/** Small helpers shared by the file-based rules. */
final class FileEvents {
    private FileEvents() {}

    static String path(LogEvent e) { return e.attr("path"); }

    static String name(String path) {
        int i = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
        return i < 0 ? path : path.substring(i + 1);
    }

    static String parent(String path) {
        int i = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/'));
        return i < 0 ? "" : path.substring(0, i);
    }

    static String ext(String path) {
        String n = name(path);
        int i = n.lastIndexOf('.');
        return i < 0 ? "" : n.substring(i + 1).toLowerCase();
    }

    /** Events of the given types that have a path, one per path (the earliest; events must be sorted by time). */
    static List<LogEvent> earliestPerPath(List<LogEvent> events, LogEvent.Type... types) {
        Map<String, LogEvent> first = new LinkedHashMap<>();
        for (LogEvent e : events) {
            boolean wanted = false;
            for (LogEvent.Type t : types) if (e.type() == t) wanted = true;
            if (!wanted || path(e).isEmpty()) continue;
            first.putIfAbsent(path(e).toLowerCase(), e);
        }
        return new ArrayList<>(first.values());
    }
}
