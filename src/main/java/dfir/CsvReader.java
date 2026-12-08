package dfir;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PushbackReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Streaming CSV reader (RFC 4180: quoted fields, "" escapes, newlines inside quotes). */
final class CsvReader implements Closeable {
    private final PushbackReader in;
    private boolean first = true;

    CsvReader(Path file) throws IOException {
        in = new PushbackReader(new BufferedReader(
                new InputStreamReader(Files.newInputStream(file), StandardCharsets.UTF_8), 1 << 16), 2);
    }

    /** Next row, or null at end of file. */
    String[] next() throws IOException {
        List<String> fields = new ArrayList<>();
        StringBuilder sb = new StringBuilder();
        boolean quoted = false, any = false;
        int c;
        while ((c = in.read()) != -1) {
            any = true;
            char ch = (char) c;
            if (quoted) {
                if (ch == '"') {
                    int n = in.read();
                    if (n == '"') sb.append('"');
                    else { quoted = false; if (n != -1) in.unread(n); }
                } else {
                    sb.append(ch);
                }
            } else if (ch == '"' && sb.length() == 0) {
                quoted = true;
            } else if (ch == ',') {
                fields.add(sb.toString());
                sb.setLength(0);
            } else if (ch == '\n') {
                fields.add(sb.toString());
                return finish(fields);
            } else if (ch != '\r') {
                sb.append(ch);
            }
        }
        if (!any) return null;
        fields.add(sb.toString());
        return finish(fields);
    }

    private String[] finish(List<String> fields) {
        if (first && !fields.isEmpty() && fields.get(0).startsWith("\uFEFF")) fields.set(0, fields.get(0).substring(1));
        first = false;
        return fields.toArray(new String[0]);
    }

    @Override public void close() throws IOException { in.close(); }

    /** Column lookup by normalised header name (lower case, letters and digits only): "Time Created" -> "timecreated". */
    static final class Cols {
        private final Map<String, Integer> idx = new HashMap<>();

        Cols(String[] header) {
            for (int i = 0; i < header.length; i++) idx.putIfAbsent(norm(header[i]), i);
        }

        static String norm(String s) { return s.toLowerCase().replaceAll("[^a-z0-9]", ""); }

        boolean has(String key) { return idx.containsKey(key); }

        String get(String[] row, String key) {
            Integer i = idx.get(key);
            return i == null || i >= row.length ? "" : row[i];
        }
    }
}
