package dfir;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import model.LogEvent;
import model.LogEvent.Type;

/** Reads Eric Zimmerman's PECmd CSV (Prefetch): one PROGRAM_RUN event per recorded run time (last run plus up to 7 earlier). */
public class PrefetchCsvParser {
    public List<LogEvent> parse(Path file) throws IOException {
        List<LogEvent> out = new ArrayList<>();
        String src = file.getFileName().toString();
        try (CsvReader r = new CsvReader(file)) {
            String[] header = r.next();
            if (header == null) return out;
            CsvReader.Cols c = new CsvReader.Cols(header);
            if (!c.has("executablename") || !c.has("lastrun"))
                throw new IOException("not a PECmd Prefetch CSV (no ExecutableName / LastRun columns)");
            String[] row;
            while ((row = r.next()) != null) {
                if (row.length < 3) continue;
                String exe = c.get(row, "executablename").trim();
                if (exe.isEmpty()) continue;
                String count = c.get(row, "runcount");
                List<String> times = new ArrayList<>();
                times.add(c.get(row, "lastrun"));
                for (int i = 0; i <= 6; i++) times.add(c.get(row, "previousrun" + i));
                for (String ts : times) {
                    LocalDateTime t = ShellbagTime.parse(ts);
                    if (t == null) continue;
                    Map<String, String> a = new LinkedHashMap<>();
                    a.put("path", exe);
                    a.put("source", "prefetch");
                    out.add(new LogEvent(t, Type.PROGRAM_RUN, "", null,
                            "Prefetch: " + exe + " ran" + (count.isEmpty() ? "" : " (run count " + count + ")"), src, a));
                }
            }
        }
        return out;
    }
}
