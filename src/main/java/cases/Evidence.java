package cases;

/** One discovered evidence file: where it came from and its SHA-256 at discovery time. */
public record Evidence(String path, String sha256, long size, boolean analysed) {
    public Evidence withAnalysed(boolean value) {
        return new Evidence(path, sha256, size, value);
    }
}