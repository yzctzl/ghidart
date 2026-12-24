/**
 * Apply externally established Dart Code boundaries before normal disassembly.
 *
 * Only image identity, mapping checks and Code ranges are read from b4a.json;
 * no app signatures or IL are imported. Disassembly is restricted to validated
 * payloads, with one primary function owner and labels for alternate entries.
 * Existing user/imported definitions are preserved when they conflict.
 * Without a sidecar this analyzer does nothing: it is not an independent
 * snapshot parser or a heuristic prologue-based function finder.
 */
package ghidart.importer;

import ghidart.target.DartTarget;
import ghidart.analysis.DartAnalysisLog;
import ghidart.analysis.DartFunctionAnalyzer;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/** Discovers Dart AOT functions from validated Code payload boundaries. */
public final class DartAotAnalyzer {
  private static final String PROGRAM_OPTIONS = "ghidart";
  private static final String IMPORTED_IDENTITY = "codeIndexSha256";

  private String configuredMetadataPath = "";

  public String getName() { return "Dart AOT Code Boundaries"; }

  public boolean getDefaultEnablement(Program program) {
    return false;
  }

  public boolean canAnalyze(Program program) {
    return DartTarget.supports(program);
  }

  public void registerOptions(Options options, Program program) {
    options.registerOption(
        ghidart.analysis.DartOptions.METADATA_OPTION,
        "",
        null,
        "Optional b4a.json path. If empty, ghidart looks next to the input binary.");
  }

  public void optionsChanged(Options options, Program program) {
    configuredMetadataPath = options.getString(ghidart.analysis.DartOptions.METADATA_OPTION, "").trim();
  }

  public boolean added(
      Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      return analyze(program, set, monitor, output.messages());
    }
  }

  private boolean analyze(
      Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    if (B4aFacts.isImported(program)) {
      log.appendMsg(getName(), "Skipped: full b4a import already owns these boundaries.");
      return true;
    }
    Optional<Path> metadataPath = findMetadata(program);
    if (metadataPath.isEmpty()) {
      log.appendMsg(
          getName(),
          "No b4a.json sidecar found; skipping boundary import. "
              + "Run Dart Machine Code Functions on the managed code region for independent discovery.");
      return true;
    }

    try {
      DartCodeIndex index = DartCodeIndex.read(metadataPath.get(), DartTarget.of(program));
      String boundaryIdentity = index.boundarySha256();
      String imported = program.getOptions(PROGRAM_OPTIONS).getString(IMPORTED_IDENTITY, "");
      if (boundaryIdentity.equals(imported)
          && program.getOptions(PROGRAM_OPTIONS).getInt("boundaryVersion", 0) == 3) {
        recoverNoReturns(program, index.codeUnits(), monitor, log);
        return true;
      }

      verifyIdentity(program, index);
      DiscoveryStats stats = applyBoundaries(program, index.codeUnits(), monitor, log);
      if (stats.functionsCreated + stats.functionsExisting == 0) {
        throw new IllegalArgumentException("no Dart functions could be created; boundary import incomplete");
      }
      program.getOptions(PROGRAM_OPTIONS).setInt("boundaryVersion", 3);
      program.getOptions(PROGRAM_OPTIONS).setString(IMPORTED_IDENTITY, boundaryIdentity);
      program.getOptions(PROGRAM_OPTIONS).setString("b4aPath", metadataPath.get().toString());
      log.appendMsg(
          getName(),
          "Validated "
              + index.codeUnits().size()
              + " Code payloads; created "
              + stats.functionsCreated
              + " functions and "
              + stats.entryLabelsCreated
              + " entry labels ("
              + stats.functionsSkipped
              + " conflicts/skips).");
      return true;
    } catch (IOException | IllegalArgumentException e) {
      log.appendMsg(getName(), "Function discovery rejected: " + e.getMessage());
      return false;
    }
  }

  public Optional<Path> findMetadata(Program program) {
    if (!configuredMetadataPath.isEmpty()) {
      return Optional.of(Path.of(configuredMetadataPath).toAbsolutePath().normalize());
    }

    String executablePath = program.getExecutablePath();
    if (executablePath == null || executablePath.isBlank()) {
      return Optional.empty();
    }
    Path executable = Path.of(executablePath).toAbsolutePath().normalize();
    Path directory = executable.getParent();
    if (directory == null) {
      return Optional.empty();
    }
    Path conventional = directory.resolve("b4a.json");
    if (Files.isRegularFile(conventional)) {
      return Optional.of(conventional);
    }
    Path named = directory.resolve(executable.getFileName() + ".b4a.json");
    return Files.isRegularFile(named) ? Optional.of(named) : Optional.empty();
  }

  public static void verifyIdentity(Program program, DartCodeIndex index) throws IOException {
    String executablePath = program.getExecutablePath();
    Path executable =
        executablePath == null || executablePath.isBlank()
            ? null
            : Path.of(executablePath).toAbsolutePath().normalize();
    if (executable != null && Files.isRegularFile(executable)) {
      String binaryHash = index.verifyBinary(executable);
      if (!binaryHash.equalsIgnoreCase(program.getExecutableSHA256())) {
        throw new IllegalArgumentException("database identity differs from the input binary");
      }
    } else {
      String programSha256 = program.getExecutableSHA256();
      if (programSha256 == null || !index.imageSha256().equalsIgnoreCase(programSha256)) {
        throw new IllegalArgumentException("cannot verify the original input binary");
      }
    }
    for (DartCodeIndex.Check check : index.checks()) {
      byte[] actual = new byte[check.bytes().length];
      try {
        program.getMemory().getBytes(program.getImageBase().add(check.rva()), actual);
      } catch (ghidra.program.model.mem.MemoryAccessException e) {
        throw new IllegalArgumentException("image mapping check is not readable", e);
      }
      if (!java.util.Arrays.equals(actual, check.bytes())) {
        throw new IllegalArgumentException("b4a RVA mapping differs from the loaded image");
      }
    }
  }

  public static DiscoveryStats applyBoundaries(
      Program program, java.util.List<DartCodeIndex.CodeUnit> units, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    Address base = program.getImageBase();
    Memory memory = program.getMemory();
    AddressSet ranges = new AddressSet();
    AddressSet seeds = new AddressSet();

    for (DartCodeIndex.CodeUnit unit : units) {
      monitor.checkCancelled();
      Address start = base.add(unit.start());
      Address end = base.add(unit.end() - 1);
      if (!memory.getExecuteSet().contains(start, end)
          || !memory.getLoadedAndInitializedAddressSet().contains(start, end)) {
        throw new IllegalArgumentException(
            "Code payload is not fully mapped executable memory: " + unit.rangeString());
      }
      ranges.add(start, end);
      for (DartCodeIndex.Entry entry : unit.entries()) {
        seeds.add(base.add(entry.rva()));
      }
    }

    DartFunctionAnalyzer.prepareInstructionSnapshots(program, ranges, monitor);

    if (!seeds.isEmpty()) {
      DisassembleCommand command = new DisassembleCommand(seeds, ranges, true);
      command.enableCodeAnalysis(false);
      if (!command.applyTo(program, monitor)) {
        log.appendMsg(
            DartAotAnalyzer.class.getSimpleName(),
            "Restricted disassembly was incomplete: " + command.getStatusMsg());
      }
      if (DartTarget.of(program) == DartTarget.X64) {
        disassembleX64SuspendResumes(program, base, units, ranges, monitor);
      }
    }

    DiscoveryStats stats = new DiscoveryStats();
    monitor.initialize(units.size(), "Creating Dart functions");
    for (DartCodeIndex.CodeUnit unit : units) {
      monitor.checkCancelled();
      createEntryLabels(program, base, unit, stats);
      if (unit.primaryEntry() == null) {
        stats.functionsSkipped++;
        monitor.increment();
        continue;
      }

      Address entry = base.add(unit.primaryEntry());
      Function existing = program.getFunctionManager().getFunctionAt(entry);
      AddressSet expected = instructionBody(program, base, unit);
      AddressSet payload = new AddressSet(base.add(unit.start()), base.add(unit.end() - 1));
      if (expected.contains(entry) && reconcileL1(program, entry, expected, payload, monitor)) {
        stats.functionsReconciled++;
        existing = program.getFunctionManager().getFunctionAt(entry);
      }
      if (existing != null) {
        if (payload.contains(existing.getBody())) {
          completeLoaderPlaceholder(program, existing, expected);
          if (!expected.hasSameAddresses(existing.getBody())) {
            stats.functionsPreserved++;
            if (stats.functionsPreserved <= 5) {
              log.appendMsg("Dart boundaries", "Preserved noncanonical body at " + entry
                  + ": owners did not match untouched L1 output; review before changing it.");
            }
          }
          stats.functionsExisting++;
        } else {
          stats.functionsSkipped++;
        }
        monitor.increment();
        continue;
      }

      AddressSet body = expected;
      var owners = program.getFunctionManager().getFunctionsOverlapping(body);
      if (body.contains(entry) && owners.hasNext()) {
        Function alternate = owners.next();
        boolean declaredEntry = unit.entries().stream()
            .anyMatch(candidate -> base.add(candidate.rva()).equals(alternate.getEntryPoint()));
        if (!owners.hasNext() && declaredEntry && relocateLoaderPlaceholder(program, alternate, entry, body)) {
          stats.functionsCreated++;
          monitor.increment();
          continue;
        }
      }
      if (!body.contains(entry)
          || program.getFunctionManager().getFunctionContaining(entry) != null
          || program.getFunctionManager().getFunctionsOverlapping(body).hasNext()) {
        stats.functionsSkipped++;
        monitor.increment();
        continue;
      }

      Symbol entrySymbol = program.getSymbolTable().getPrimarySymbol(entry);
      String name = entrySymbol != null && (entrySymbol.getSource() == SourceType.USER_DEFINED
          || entrySymbol.getSource() == SourceType.IMPORTED)
          ? null : "dart_" + Long.toUnsignedString(unit.primaryEntry(), 16);
      CreateFunctionCmd command =
          new CreateFunctionCmd(name, entry, body, SourceType.ANALYSIS, false, false);
      if (command.applyTo(program, monitor)) {
        stats.functionsCreated++;
      } else {
        stats.functionsSkipped++;
      }
      monitor.increment();
    }
    recoverNoReturns(program, units, monitor, log);
    shortenEntryLabels(program, monitor);
    if (stats.functionsReconciled > 0) {
      log.appendMsg("Dart boundaries", "Reconciled " + stats.functionsReconciled
          + " untouched L1 payloads; user/imported or modified owners were preserved.");
    }
    if (stats.functionsPreserved > 0) {
      log.appendMsg("Dart boundaries", "Preserved " + stats.functionsPreserved
          + " existing bodies differing from decoded payloads; no forced replacement was made.");
    }
    return stats;
  }

  /** x64 SuspendStubs resume 5 bytes past CALL (after MOV RSP,RBP; POP RBP; RET).
   * Disassemble those resume points within their owning CodeUnit before function
   * bodies and pool/thread references are published.
   */
  private static void disassembleX64SuspendResumes(Program program, Address base,
      java.util.List<DartCodeIndex.CodeUnit> units, AddressSet ranges, TaskMonitor monitor)
      throws CancelledException {
    var rbx = program.getRegister("RBX");
    var listing = program.getListing();
    var payloads = new java.util.TreeMap<Address, AddressSet>();
    var stubs = new java.util.ArrayList<Address>();
    for (var unit : units) {
      monitor.checkCancelled();
      Address start = base.add(unit.start());
      Address end = base.add(unit.end() - 1);
      var payload = new AddressSet(start, end);
      payloads.put(start, payload);
      if (unit.primaryEntry() == null || unit.end() - unit.start() > 4096) continue;
      Address entry = base.add(unit.primaryEntry());
      var first = listing.getInstructionAt(entry);
      if (first == null || !"MOV".equals(first.getMnemonicString())
          || !rbx.equals(first.getRegister(0))) continue;
      var effect = ghidart.analysis.DartX64Helpers.frameEffect(program, entry, payload);
      if (effect != null && !effect.init()) stubs.add(entry);
    }
    if (stubs.isEmpty()) return;
    var refs = program.getReferenceManager();
    for (int round = 0; round < 16; round++) {
      var resumeSeeds = new AddressSet();
      var resumeCalls = new java.util.ArrayList<java.util.Map.Entry<Address, Address>>();
      for (Address stub : stubs) {
        monitor.checkCancelled();
        for (var ref : refs.getReferencesTo(stub)) {
          if (!ref.getReferenceType().isCall()) continue;
          Address site = ref.getFromAddress();
          var floor = payloads.floorEntry(site);
          if (floor == null || !floor.getValue().contains(site)) continue;
          Address resume = ghidart.analysis.DartX64Helpers.suspendResumeSeed(
              program, site, floor.getValue());
          if (resume != null) {
            resumeSeeds.add(resume);
            resumeCalls.add(java.util.Map.entry(site, resume));
          }
        }
      }
      if (resumeSeeds.isEmpty()) break;
      var command = new DisassembleCommand(resumeSeeds, ranges, true);
      command.enableCodeAnalysis(false);
      command.applyTo(program, monitor);
      for (var pair : resumeCalls) {
        var call = listing.getInstructionAt(pair.getKey());
        if (call != null && !call.isFallThroughOverridden()
            && listing.getInstructionAt(pair.getValue()) != null) {
          call.setFallThrough(pair.getValue());
        }
      }
    }
  }

  /** Code ownership and return behavior are independent; F5 needs both. */
  public static void recoverNoReturns(Program program,
      java.util.List<DartCodeIndex.CodeUnit> units, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var entries = new AddressSet();
    var roots = new java.util.LinkedHashMap<Address, java.util.Set<String>>();
    var ranges = new AddressSet();
    for (var unit : units) {
      monitor.checkCancelled();
      ranges.add(program.getImageBase().add(unit.start()), program.getImageBase().add(unit.end() - 1));
      if (unit.primaryEntry() != null) entries.add(program.getImageBase().add(unit.primaryEntry()));
      for (var entry : unit.entries()) {
        roots.computeIfAbsent(program.getImageBase().add(entry.rva()),
            key -> new java.util.LinkedHashSet<>()).addAll(entry.roles());
      }
    }
    DartFunctionAnalyzer.recordEntries(program, ranges, roots, monitor);
    int proved = DartFunctionAnalyzer.recoverNoReturns(program, entries, monitor);
    log.appendMsg("Dart boundaries", proved + " machine-proved no-return contracts recovered.");
    repairTruncatedFallthroughs(program, units, ranges, monitor, log);
  }

  /** Re-disassemble call fallthroughs inside validated Dart Code payloads that
   * were previously truncated when a callee (e.g. an async Future<Never>
   * function) had been falsely marked no-return in an older database.
   */
  private static void repairTruncatedFallthroughs(Program program,
      java.util.List<DartCodeIndex.CodeUnit> units, AddressSet ranges,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    Address base = program.getImageBase();
    var manager = program.getFunctionManager();
    var listing = program.getListing();
    var repairedUnits = new java.util.ArrayList<DartCodeIndex.CodeUnit>();
    var repairedFunctions = new java.util.ArrayList<Function>();
    for (var unit : units) {
      monitor.checkCancelled();
      if (unit.primaryEntry() == null) continue;
      Address entry = base.add(unit.primaryEntry());
      Function fn = manager.getFunctionAt(entry);
      if (fn == null || fn.getSymbol().getSource() == SourceType.USER_DEFINED) continue;
      AddressSet payload = new AddressSet(base.add(unit.start()), base.add(unit.end() - 1));
      if (!payload.contains(fn.getBody())
          || fn.getBody().getNumAddresses() == payload.getNumAddresses()) continue;
      var seeds = new AddressSet();
      for (var ins : listing.getInstructions(fn.getBody(), true)) {
        // Check the underlying prototype flow so tail-call JMPs that Ghidra
        // annotated with FlowOverride.CALL_RETURN are never mistaken for CALLs.
        var baseFlow = ins.getPrototype().getFlowType(ins.getInstructionContext());
        if (!baseFlow.isCall() || baseFlow.isComputed()) continue;
        Address target = null;
        for (var ref : ins.getReferencesFrom()) {
          if (!ref.getReferenceType().isCall()) continue;
          if (target != null && !target.equals(ref.getToAddress())) { target = null; break; }
          target = ref.getToAddress();
        }
        if (target == null) continue;
        boolean clearedOverride = ins.getFlowOverride() == ghidra.program.model.listing.FlowOverride.CALL_RETURN;
        Address fall = clearedOverride ? ins.getAddress().add(ins.getLength()) : ins.getFallThrough();
        if (fall == null || fn.getBody().contains(fall) || !payload.contains(fall)
            || listing.getInstructionAt(fall) != null) continue;
        Function callee = manager.getFunctionAt(target);
        if (callee == null || callee.hasNoReturn()) continue;
        if (clearedOverride) {
          ins.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);
        }
        seeds.add(fall);
      }
      if (seeds.isEmpty()) continue;
      var cmd = new DisassembleCommand(seeds, payload, true);
      cmd.enableCodeAnalysis(false);
      cmd.applyTo(program, monitor);
      repairedUnits.add(unit);
      repairedFunctions.add(fn);
    }
    if (repairedUnits.isEmpty()) return;
    if (DartTarget.of(program) == DartTarget.X64) {
      disassembleX64SuspendResumes(program, base, units, ranges, monitor);
    }
    int repaired = 0;
    for (int i = 0; i < repairedUnits.size(); i++) {
      var unit = repairedUnits.get(i);
      var fn = repairedFunctions.get(i);
      AddressSet expected = instructionBody(program, base, unit);
      AddressSet missing = expected.subtract(fn.getBody());
      if (missing.isEmpty() || manager.getFunctionsOverlapping(missing).hasNext()) continue;
      try {
        fn.setBody(fn.getBody().union(missing));
        ghidart.analysis.DartValueAnalyzer.invalidate(program, fn);
        repaired++;
      } catch (ghidra.program.database.function.OverlappingFunctionException ignored) {
        // Concurrent/overlapping owner wins; leave untouched.
      }
    }
    if (repaired > 0) {
      log.appendMsg("Dart boundaries",
          "Restored truncated call fallthroughs in " + repaired + " functions.");
    }
  }

  /** Restore decoded catch-block instructions stripped from ANALYSIS-owned
   * function bodies (for example by Ghidra's heuristic no-return analyzer on
   * databases created before it was disabled). Never overrides user-defined
   * functions or instructions already claimed by another function.
   */
  public static int repairExceptionBodies(Program program,
      java.util.List<DartCodeIndex.CodeUnit> units, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    Address base = program.getImageBase();
    var manager = program.getFunctionManager();
    int repaired = 0;
    monitor.initialize(units.size(), "Verifying Dart exception handler bodies");
    for (var unit : units) {
      monitor.checkCancelled();
      monitor.increment();
      if (unit.primaryEntry() == null) continue;
      boolean hasException = unit.entries().stream()
          .anyMatch(e -> e.roles().contains("exception"));
      if (!hasException) continue;
      Address entry = base.add(unit.primaryEntry());
      Function fn = manager.getFunctionAt(entry);
      if (fn == null || fn.getSymbol().getSource() == SourceType.USER_DEFINED) continue;
      AddressSet payload = new AddressSet(base.add(unit.start()), base.add(unit.end() - 1));
      if (!payload.contains(fn.getBody())) continue;
      AddressSet expected = instructionBody(program, base, unit);
      AddressSet missing = expected.subtract(fn.getBody());
      if (missing.isEmpty()) continue;
      boolean missingCatch = unit.entries().stream()
          .filter(e -> e.roles().contains("exception"))
          .anyMatch(e -> missing.contains(base.add(e.rva())));
      if (!missingCatch || manager.getFunctionsOverlapping(missing).hasNext()) continue;
      try {
        fn.setBody(fn.getBody().union(missing));
        ghidart.analysis.DartValueAnalyzer.invalidate(program, fn);
        repaired++;
      } catch (ghidra.program.database.function.OverlappingFunctionException ignored) {
        // Concurrent/overlapping owner wins; leave untouched.
      }
    }
    if (repaired > 0) {
      shortenEntryLabels(program, monitor);
      log.appendMsg("Dart boundaries",
          "Restored stripped exception handler blocks in " + repaired + " functions.");
    }
    return repaired;
  }

  /** Complete an unanalysed loader placeholder at the preferred entry.
   * Its entry and name survive; analyzed or conflicting owners always win.
   */
  private static boolean completeLoaderPlaceholder(Program program, Function function, AddressSet body) {
    if (!loaderPlaceholder(function) || !body.contains(function.getEntryPoint())) return false;
    var owners = program.getFunctionManager().getFunctionsOverlapping(body);
    while (owners.hasNext()) if (!owners.next().equals(function)) return false;
    try {
      function.setBody(body);
      return true;
    } catch (ghidra.program.database.function.OverlappingFunctionException e) {
      return false;
    }
  }

  private static boolean loaderPlaceholder(Function function) {
    return function.getBody().getNumAddresses() == 1
        && function.getSymbol().getSource() != SourceType.USER_DEFINED
        && function.getSignatureSource() == SourceType.DEFAULT
        && function.getAllVariables().length == 0;
  }

  /** ELF symbols may start at a miss trampoline, before the method's frame.
   * An untouched imported placeholder has no analysis to migrate. Keep the
   * original symbol at its real address as a label; let F5 start at the validated
   * normal entry. Never relocate an analyzed or user-defined function.
   */
  private static boolean relocateLoaderPlaceholder(Program program, Function function,
      Address entry, AddressSet body) {
    if (function.getSymbol().getSource() != SourceType.IMPORTED
        || !function.getParentNamespace().isGlobal() || !loaderPlaceholder(function)) return false;
    Address oldEntry = function.getEntryPoint();
    String name = function.getName();
    var namespace = function.getParentNamespace();
    try {
      if (!program.getFunctionManager().removeFunction(oldEntry)) return false;
      program.getSymbolTable().createLabel(oldEntry, name, namespace, SourceType.IMPORTED);
      program.getFunctionManager().createFunction("dart_" + Long.toUnsignedString(
          entry.subtract(program.getImageBase()), 16), entry, body, SourceType.ANALYSIS);
      return true;
    } catch (ghidra.program.database.function.OverlappingFunctionException
        | InvalidInputException e) {
      // The enclosing publication transaction must roll back, including the
      // removed placeholder, if creation fails after the ownership check.
      throw new IllegalStateException("Cannot replace loader placeholder at " + oldEntry, e);
    }
  }

  /** A validated payload supersedes machine-only splits, not user/imported work.
   * Check every owner before changing any, and roll back the whole payload if the
   * native function manager refuses the replacement. Alternate entry labels and
   * instruction references remain at their original addresses.
   */
  private static boolean reconcileL1(Program program, Address entry, AddressSet body,
      AddressSet payload, TaskMonitor monitor) throws CancelledException {
    var owners = new java.util.ArrayList<Function>();
    var overlapping = program.getFunctionManager().getFunctionsOverlapping(payload);
    while (overlapping.hasNext()) {
      monitor.checkCancelled();
      var function = overlapping.next();
      if (!payload.contains(function.getBody())
          || !DartFunctionAnalyzer.ownsUnmodifiedBody(program, function)) return false;
      owners.add(function);
    }
    if (owners.isEmpty() || owners.size() == 1
        && owners.get(0).getEntryPoint().equals(entry)
        && owners.get(0).getBody().hasSameAddresses(body)) return false;
    monitor.checkCancelled();
    int transaction = program.startTransaction("Reconcile owned Dart L1 payload");
    boolean committed = false;
    try {
      var manager = program.getFunctionManager();
      var oldEntries = owners.stream().map(Function::getEntryPoint).toList();
      var primary = manager.getFunctionAt(entry);
      for (var function : owners) {
        ghidart.analysis.DartValueAnalyzer.invalidate(program, function);
        if (!function.getEntryPoint().equals(entry)) manager.removeFunction(function.getEntryPoint());
      }
      if (primary == null) {
        primary = manager.createFunction(null, entry, body, SourceType.ANALYSIS);
      } else {
        primary.setBody(body);
        // The expanded owner may contain returning alternate/catch entries.
        // Its previous L1 proof covered a different body; publication rechecks it.
        primary.setNoReturn(false);
      }
      // L1 must not reclaim a body now owned by stronger payload evidence.
      var generated = program.getUsrPropertyManager().getStringPropertyMap("ghidart.L1.functions");
      for (var oldEntry : oldEntries) generated.remove(oldEntry);
      committed = true;
      return true;
    } catch (ghidra.program.database.function.OverlappingFunctionException
        | InvalidInputException e) {
      // A nested transaction has no independent savepoint in ProgramDB. Abort
      // publication rather than continuing after a partly applied replacement.
      throw new IllegalStateException("Cannot reconcile Dart payload at " + entry, e);
    } finally {
      program.endTransaction(transaction, committed);
    }
  }

  private static AddressSet instructionBody(
      Program program, Address base, DartCodeIndex.CodeUnit unit) {
    AddressSet range = new AddressSet(base.add(unit.start()), base.add(unit.end() - 1));
    AddressSet body = new AddressSet();
    InstructionIterator instructions = program.getListing().getInstructions(range, true);
    while (instructions.hasNext()) {
      Instruction instruction = instructions.next();
      body.add(instruction.getMinAddress(), instruction.getMaxAddress());
    }
    return body;
  }

  private static void createEntryLabels(
      Program program, Address base, DartCodeIndex.CodeUnit unit, DiscoveryStats stats) {
    for (DartCodeIndex.Entry entry : unit.entries()) {
      Address address = base.add(entry.rva());
      Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
      boolean generated = symbol != null && symbol.getSource() == SourceType.ANALYSIS
          && symbol.getSymbolType() == ghidra.program.model.symbol.SymbolType.LABEL
          && symbol.getName().startsWith("dart_") && symbol.getName().contains("_entry_");
      if (symbol != null && symbol.getSource() != SourceType.DEFAULT && !generated) continue;
      // One address can serve several entry roles. Keep the roles in the index,
      // not repeated in the label shown at every reference to this address.
      String role = entry.roles().contains("exception") ? "catch_"
          : entry.roles().contains("switchable_miss") ? "miss_"
          : entry.roles().contains("monomorphic") ? "monomorphic_"
          : entry.roles().contains("unchecked") ? "unchecked_" : "";
      String name = "dart_" + role + "entry_" + Long.toUnsignedString(entry.rva(), 16);
      try {
        if (generated) symbol.setName(name, SourceType.ANALYSIS);
        else program.getSymbolTable().createLabel(address, name, SourceType.ANALYSIS);
        stats.entryLabelsCreated++;
      } catch (InvalidInputException | ghidra.util.exception.DuplicateNameException ignored) {
        // A conflicting user/imported symbol is never replaced.
      }
    }
  }

  /** Upgrade only owned labels; function names and user/imported symbols survive. */
  public static void shortenEntryLabels(Program program, TaskMonitor monitor) throws CancelledException {
    var symbols = program.getSymbolTable().getAllSymbols(true);
    while (symbols.hasNext()) {
      monitor.checkCancelled();
      var symbol = symbols.next();
      if (symbol.getSource() != SourceType.ANALYSIS
          || symbol.getSymbolType() != ghidra.program.model.symbol.SymbolType.LABEL) continue;
      String name = symbol.getName();
      if (!name.startsWith("dart_") || !name.contains("_entry_")) continue;
      String suffix = name.substring(name.lastIndexOf("_entry_") + 7);
      if (!suffix.matches("[0-9a-f]+")) continue;
      String role = name.contains("_catch_") ? "catch_"
          : name.contains("_miss_") ? "miss_"
          : name.contains("monomorphic") ? "monomorphic_" : name.contains("unchecked") ? "unchecked_" : "";
      try {
        var owner = program.getFunctionManager().getFunctionContaining(symbol.getAddress());
        if (owner == null) symbol.setName("dart_" + role + "entry_" + suffix, SourceType.ANALYSIS);
        else if (symbol.getAddress().equals(owner.getEntryPoint())) symbol.delete();
        else {
          long displacement = symbol.getAddress().subtract(owner.getEntryPoint());
          String offset = (displacement < 0 ? "m" : "p") + Long.toHexString(Math.abs(displacement));
          symbol.setNameAndNamespace("entry_" + role + offset, owner, SourceType.ANALYSIS);
        }
      }
      catch (InvalidInputException | ghidra.util.exception.DuplicateNameException | ghidra.program.model.listing.CircularDependencyException ignored) {
        // A conflicting user symbol wins over a cosmetic label upgrade.
      }
    }
  }

  public static final class DiscoveryStats {
    int functionsCreated;
    int functionsExisting;
    int functionsReconciled;
    int functionsPreserved;
    int entryLabelsCreated;
    int functionsSkipped;

    public int functionsCreated() {
      return functionsCreated;
    }

    public int entryLabelsCreated() {
      return entryLabelsCreated;
    }
  }
}
