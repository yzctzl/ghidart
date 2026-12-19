package ghidart.target;

import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import java.util.Set;

/**
 * Connect the Ghidra language to the architecture recorded by Dart and b4a.
 * A native program on the same CPU must not enable Dart analyzers. The compiler
 * spec may vary within one language (for example the older x23 heap base).
 */
public enum DartTarget {
  ARM64("AARCH64:LE:64:dart", "arm64", 4);

  private final String language;
  private final String arch;
  private final int instructionAlignment;

  DartTarget(String language, String arch, int instructionAlignment) {
    this.language = language;
    this.arch = arch;
    this.instructionAlignment = instructionAlignment;
  }

  private static DartTarget lookup(Program program) {
    String id = program.getLanguageID().toString();
    for (var target : values()) if (target.language.equals(id)) return target;
    return null;
  }

  public static boolean supports(Program program) {
    return lookup(program) != null;
  }

  public static DartTarget of(Program program) {
    var target = lookup(program);
    if (target == null) throw new IllegalArgumentException("Select a supported Dart language first");
    return target;
  }

  public static DartTarget forArchitecture(String arch) {
    for (var target : values()) if (target.arch.equals(arch)) return target;
    throw new IllegalArgumentException("Unsupported Dart architecture: " + arch);
  }

  public boolean matchesSnapshot(Set<String> features) {
    return features.stream().anyMatch(flag -> flag.equals(arch) || flag.startsWith(arch + "-"));
  }

  // The processor spec names PP, THR and ARGS. Only managed calling convention
  // details that Ghidra cannot distinguish from hidden inputs belong here.
  public ManagedAbi abi() {
    return switch (this) {
      case ARM64 -> ManagedAbi.ARM64;
    };
  }

  public record ManagedAbi(String receiver, Set<String> positional, int stackStart) {
    private static final ManagedAbi ARM64 = new ManagedAbi("x1",
        Set.of("x1", "x2", "x3", "x5", "x6", "x7", "d0", "d1", "d2", "d3", "d4", "d5"), 0);
  }

  // The legacy compiler reserves a separate heap register. HBS continues
  // to carry the barrier mask, so the two roles must not be interchanged.
  public static Register heapBase(Program program) {
    return switch (of(program)) {
      case ARM64 -> program.getRegister(
          program.getCompilerSpec().getCompilerSpecID().toString().equals("dart-r23") ? "x23" : "HBS");
    };
  }

  /** Use the compiler model's output rules, including the order of joined pieces. */
  public static VariableStorage resultStorage(Program program, DataType type) {
    var model = program.getCompilerSpec().getDefaultCallingConvention();
    return model.getStorageLocations(program, new DataType[] {type}, true, false)[0];
  }

  public static VariableStorage wordResult(Program program) {
    return resultStorage(program, Undefined.getUndefinedDataType(8));
  }

  /** DispatchTable::kOriginElement is in slots, not bytes. */
  public long dispatchSlot(long displacement) {
    return switch (this) {
      case ARM64 -> 4096 + displacement / 8;
    };
  }

  public boolean aligned(long rva) {
    return rva % instructionAlignment == 0;
  }
}
