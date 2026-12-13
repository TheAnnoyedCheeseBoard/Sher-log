package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Builds EvtxECmd-style CSV files for tests: the same columns and Payload JSON layout EvtxECmd writes. */
public final class EvtxFixture {
    public static final String SEC = "Microsoft-Windows-Security-Auditing";
    private static final String HEADER = "RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,Computer,MapDescription,UserName,RemoteHost,"
            + "PayloadData1,PayloadData2,ExecutableInfo,Payload\n";
    private final StringBuilder sb = new StringBuilder(HEADER);
    private int record = 100;

    /** EventData JSON the way EvtxECmd writes it: a list of {"@Name": ..., "#text": ...}. Pass name, value, name, value ... */
    public static String data(String... kv) {
        StringBuilder j = new StringBuilder("{\"EventData\":{\"Data\":[");
        for (int i = 0; i + 1 < kv.length; i += 2) {
            if (i > 0) j.append(',');
            j.append("{\"@Name\":\"").append(esc(kv[i])).append("\",\"#text\":\"").append(esc(kv[i + 1])).append("\"}");
        }
        return j.append("]}}").toString();
    }

    /** UserData layout (used by 1102 and 1149). */
    public static String userData(String... kv) {
        StringBuilder j = new StringBuilder("{\"UserData\":{\"EventXML\":{\"@xmlns\":\"x\"");
        for (int i = 0; i + 1 < kv.length; i += 2) j.append(",\"").append(esc(kv[i])).append("\":\"").append(esc(kv[i + 1])).append("\"");
        return j.append("}}}").toString();
    }

    private static String esc(String s) { return s.replace("\\", "\\\\").replace("\"", "\\\""); }

    private static String q(String s) { return "\"" + s.replace("\"", "\"\"") + "\""; }

    /** A row with the usual columns; PayloadData/ExecutableInfo/UserName/RemoteHost left empty. */
    public EvtxFixture row(String time, String id, String provider, String channel, String payload) {
        return full(time, id, provider, channel, payload, "", "", "", "", "", "");
    }

    public EvtxFixture full(String time, String id, String provider, String channel, String payload,
                            String user, String remote, String pd1, String pd2, String exe, String mapDescription) {
        record++;
        sb.append(record).append(',').append(record + 5000).append(',').append(q(time)).append(',').append(q(id)).append(",Info,")
          .append(q(provider)).append(',').append(q(channel)).append(",DC01,").append(q(mapDescription)).append(',').append(q(user)).append(',')
          .append(q(remote)).append(',').append(q(pd1)).append(',').append(q(pd2)).append(',').append(q(exe)).append(',').append(q(payload)).append('\n');
        return this;
    }

    public Path write(Path dir, String name) throws IOException {
        Files.createDirectories(dir);
        Path f = dir.resolve(name);
        Files.write(f, sb.toString().getBytes(StandardCharsets.UTF_8));
        return f;
    }

    public Path write() throws IOException {
        Path d = Files.createTempDirectory("evtxfixture");
        d.toFile().deleteOnExit();
        return write(d, "Security-fixture.csv");
    }
}
