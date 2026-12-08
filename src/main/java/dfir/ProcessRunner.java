package dfir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Runs an external program safely: argument list only (no shell), output captured, exit code and timeout reported. */
public final class ProcessRunner {
    private ProcessRunner() {}

    public record Result(int exitCode, String output, boolean timedOut) {}

    /** @throws IOException if the program cannot be started at all (missing executable, no permission) */
    public static Result run(List<String> command, long timeoutSeconds) throws IOException {
        Path tmp = Files.createTempFile("sherlock-proc", ".out");
        try {
            Process p = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(tmp.toFile()).start();
            p.getOutputStream().close();   // nothing is ever typed into these tools
            boolean done;
            try {
                done = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                p.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("interrupted while running " + command.get(0));
            }
            if (!done) p.destroyForcibly();
            String out = new String(Files.readAllBytes(tmp), StandardCharsets.UTF_8);
            return new Result(done ? p.exitValue() : -1, out, !done);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public static String tail(String s, int max) {
        String t = s == null ? "" : s.trim().replaceAll("\\s*\\R\\s*", " | ");   // one line, so CLI output and case.json stay tidy
        return t.length() > max ? "..." + t.substring(t.length() - max) : t;
    }
}
