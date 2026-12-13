// Offline identity check. Uses the extension's validated boundary reader and image verification.
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class VerifyB4a {
  public static void main(String[] args) throws Exception {
    if (args.length != 1) {
      throw new IllegalArgumentException("Usage: VerifyB4a <samples-directory>");
    }
    Path root = Path.of(args[0]);
    List<Path> samples;
    try (var paths = Files.list(root)) {
      samples = paths.filter(Files::isDirectory)
          .filter(path -> Files.isRegularFile(path.resolve("b4a.json")))
          .sorted().toList();
    }
    if (samples.isEmpty()) {
      throw new IllegalArgumentException("No sample pairs in " + root);
    }
    for (Path sample : samples) {
      Path document = sample.resolve("b4a.json");
      var index = ghidart.importer.DartCodeIndex.read(document);
      Path binary = sample.resolve(Files.isRegularFile(sample.resolve("libapp.so")) ? "libapp.so" : "App");
      index.verifyBinary(binary);
      System.out.printf("%s: %d Code ranges, SHA-256 OK%n", sample.getFileName(), index.codeUnits().size());
    }
    System.out.println("Offline identity checks passed; no Ghidra analysis was run.");
  }
}
