import ghidart.importer.DartCodeIndex;
import java.nio.file.Files;
import java.nio.file.Path;

/** Exercise the sidecar trust boundary without a Ghidra process. */
public class CodeIndexTest {
  private static final String DOCUMENT = """
      {"format":"b4a","version":1,"target":{"arch":"arm64","wordSize":8,"endian":"little"},
       "image":{"preferredBase":"0x0","fileSize":3,"sliceOffset":"0x1",
                "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "checks":[["0x0","61"]]},
       "codeUnits":[{"start":"0x10","end":"0x20","primaryEntry":"0x14",
         "entries":[{"rva":"0x14","kind":"normal"},{"rva":"0x14","kind":"unchecked"}]}]}
      """;

  public static void main(String[] args) throws Exception {
    var dir = Files.createDirectories(Path.of("build/unit"));
    var binary = Files.writeString(dir.resolve("slice"), "_abc");
    var json = dir.resolve("b4a.json");
    var index = DartCodeIndex.read(Files.writeString(json, DOCUMENT));
    index.verifyBinary(binary);
    var entries = index.codeUnits().getFirst().entries();
    if (entries.size() != 1 || entries.getFirst().roles().size() != 2) {
      throw new AssertionError("entry roles were lost or duplicated");
    }
    // Target may follow codeUnits. Entry and payload alignment still apply.
    String target = "\"target\":{\"arch\":\"arm64\",\"wordSize\":8,\"endian\":\"little\"}";
    String late = DOCUMENT.replace(target + ",", "").stripTrailing();
    late = late.substring(0, late.length() - 1) + "," + target + "}";
    var reordered = DartCodeIndex.read(Files.writeString(json, late));
    if (!index.boundarySha256().equals(reordered.boundarySha256())) throw new AssertionError("key order");
    String misaligned = late.replace("0x20", "0x21");
    reject(() -> DartCodeIndex.read(Files.writeString(json, misaligned)));
    reject(() -> index.verifyBinary(Files.writeString(binary, "_abd")));
    DartCodeIndex.read(Files.writeString(json, misaligned.replace("arm64", "x64").replace("0x14", "0x13")));
    reject(() -> DartCodeIndex.read(Files.writeString(json, DOCUMENT.replace("arm64", "arm"))));
    reject(() -> DartCodeIndex.read(Files.writeString(json, DOCUMENT.replace("0x14", "0x20"))));
    reject(() -> DartCodeIndex.read(Files.writeString(json, DOCUMENT.replace("0x14", "0x13"))));
    reject(() -> DartCodeIndex.read(Files.writeString(json, DOCUMENT.replace("normal", "exception"))));
  }

  private static void reject(java.util.concurrent.Callable<?> operation) throws Exception {
    try {
      operation.call();
      throw new AssertionError("invalid b4a input accepted");
    } catch (IllegalArgumentException expected) {
      // Exact diagnostic text is deliberately not part of the contract.
    }
  }
}
