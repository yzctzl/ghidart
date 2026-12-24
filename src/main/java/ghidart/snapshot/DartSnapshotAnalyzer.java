package ghidart.snapshot;

import ghidart.snapshot.DartVersionProfile.EntryLayout;
import ghidart.analysis.DartArm64Entries;
import ghidart.analysis.DartX64Entries;
import ghidart.target.DartTarget;
import com.google.gson.Gson;
import ghidart.analysis.DartAnalysisLog;
import ghidart.analysis.DartFunctionAnalyzer;
import ghidart.analysis.DartPoolReferences;
import ghidart.datatype.DartStrings;
import ghidart.importer.DartAotAnalyzer;
import ghidart.importer.DartCodeIndex;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * L2 producer: validate serialized AOT facts before touching the database.
 *
 * <p>L1 never invokes this reader. ELF and Mach-O supply the same mapped snapshot
 * symbols. Parsed strings retain their serialized byte addresses, while logical
 * object identities live in non-loaded OTHER memory: they are not runtime heap
 * addresses and cannot accidentally participate in debugger module mappings.
 * Functions use the same bounded publisher as b4a; this class owns no CFG engine.
 */
public final class DartSnapshotAnalyzer {
  private static final String OWNER = "ghidart.L2";
  private static final int FACT_GENERATION = 10;
  private static final Gson JSON = new Gson();
  private String parentFile = "";

  public record Snapshot(String scope, Address data, Address instructions, byte[] bytes,
      DartClusterParser.Result objects, DartInstructionsTable table,
      List<DartCodeIndex.CodeUnit> units, boolean vmReferences, String identity, EntryLayout entries)
      implements DartPoolReferences.Source {
    // A deferred Code has no instructions in this image. For local Code,
    // names, object references and dispatch slots must resolve the same entry.
    Optional<Address> codeTarget(DartClusterParser.CodeEntry code) {
      if (code.clusterIndex < 0) return Optional.empty();
      int slot = code.clusterIndex + table.firstEntryWithCode;
      long pc = table.entries.get(slot).pcOffset();
      return Optional.of(instructions.add(pc + entries.normalOffset(code.payloadInfo)));
    }

    @Override public List<DartPoolReferences.Range> ranges() {
      return table.uniqueRanges.stream().map(payload -> {
        Address start = instructions.add(payload.pcOffset);
        return new DartPoolReferences.Range(start, start.add(payload.size - 1));
      }).toList();
    }

    @Override public Map<Integer, Address> fileTargets(Program program) throws IOException {
      return DartSnapshotAnalyzer.fileTargets(program, this);
    }
  }

  private static Supplier<List<String>> memoizeEngineStubs(Program program, String snapshotHash) {
    var cached = new java.util.concurrent.atomic.AtomicReference<List<String>>();
    return () -> {
      var existing = cached.get();
      if (existing != null) return existing;
      var read = DartEngineStubs.read(program.getExecutablePath(), snapshotHash, DartTarget.of(program));
      cached.set(read);
      return read;
    };
  }

  /** Only complete, unambiguous scopes may survive another scope's rejection. */
  private record Recovery(List<Snapshot> snapshots, String failure) {}

  public String getName() { return "Dart AOT Objects"; }

  public boolean canAnalyze(Program program) {
    return DartTarget.supports(program);
  }

  public boolean getDefaultEnablement(Program program) {
    return false;
  }

  public void registerOptions(Options options, Program program) {
    options.registerOption(ghidart.analysis.DartOptions.PARENT_FILE, "", null,
        "Parent AOT binary for a non-root loading unit. Empty uses the standard sibling filename.");
  }

  public void optionsChanged(Options options, Program program) {
    parentFile = options.getString(ghidart.analysis.DartOptions.PARENT_FILE, "");
  }

  public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      return analyze(program, monitor, output.messages());
    }
  }

  /** Keep the standalone stage usable without the startup coordinator. */
  public boolean analyze(Program program, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var result = publishSnapshot(program, monitor, log);
    boolean recovered = result.recoverMissing(program, monitor, log);
    return result.accepted() || recovered;
  }

  /** Return only the uncovered range. Do not retain decoded clusters while importing b4a. */
  public record Publication(boolean accepted, AddressSetView missing, boolean tryTables) {
    public boolean recoverMissing(Program program, TaskMonitor monitor, MessageLog log)
        throws CancelledException {
      if (missing.isEmpty()) return false;
      if (ghidart.importer.B4aFacts.isImported(program)) {
        log.appendMsg("Dart AOT Objects", "Preserved imported b4a boundaries.");
        return false;
      }
      int tx = program.startTransaction("Recover missing Dart boundaries");
      boolean commit = false;
      try {
        var remaining = new AddressSet(missing);
        boolean recovered = tryTables && recoverTables(program, remaining, monitor, log);
        if (!remaining.isEmpty()) {
          log.appendMsg("Dart AOT Objects", "Running L1 in the remaining Dart image.");
          DartFunctionAnalyzer.recover(program, new AddressSet(), remaining, true, monitor, log);
        }
        monitor.checkCancelled();
        commit = true;
        return recovered;
      } finally {
        program.endTransaction(tx, commit);
      }
    }
  }

  public Publication publishSnapshot(Program program, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var missing = new AddressSet();
    boolean tryTables = false;
    try {
      tryTables = !DartLoadingUnits.isUnit(program, parentFile);
      Recovery recovery = !tryTables
          ? new Recovery(DartLoadingUnits.read(program, parentFile, monitor), "")
          : readForPublication(program, monitor);
      // Publication failures are not format failures. Never retry a failed write.
      tryTables = false;
      List<Snapshot> snapshots = recovery.snapshots();
      if (snapshots.isEmpty()) {
        return unavailable(program, "UNAVAILABLE", "No mapped AOT snapshot symbols", false, monitor, log);
      }
      // Cluster decoding, reference bounds and image ranges are checked before the
      // transaction. No weak caches or partial Results escape this pass.
      int transaction = program.startTransaction("Publish Dart AOT objects");
      boolean commit = false;
      try (var graph = DartObjectGraph.batch(program, monitor)) {
        DartObjectGraph.migrate(program, monitor);
        ghidart.listing.DartNamespaces.migrate(program, monitor);
        for (Snapshot snapshot : snapshots) publish(program, snapshot, monitor, log);
        DartAotAnalyzer.shortenEntryLabels(program, monitor);
        boolean slotDisplay = enhance(program, OWNER + ".slotDisplay", 1, "slot display", false, () -> {
          ghidart.listing.DartSlotViews.upgradeAnchors(program, monitor);
        }, monitor, log) != StepOutcome.FAILED;
        ghidart.importer.B4aFacts.restoreModelReferences(program, monitor);
        monitor.checkCancelled();
        boolean partial = !recovery.failure().isEmpty() || !slotDisplay
            || snapshots.stream().anyMatch(snapshot -> program.getOptions(OWNER)
                .getBoolean(OWNER + "." + snapshot.scope() + ".partial", false));
        var options = program.getOptions(OWNER);
        options.removeOption("L2.tableRanges");
        options.setString("L2.status", partial ? "PARTIAL" : "PUBLISHED");
        if (recovery.failure().isEmpty()) {
          options.removeOption("L2.recovery.error");
        } else {
          options.setString("L2.recovery.error", recovery.failure());
          missing = unpublishedRange(program, snapshots, recovery.failure(), log);
        }
        graph.flush();
        monitor.checkCancelled();
        commit = true;
      } finally {
        program.endTransaction(transaction, commit);
      }
      return new Publication(true, missing, !recovery.failure().isEmpty());
    } catch (IOException | IllegalArgumentException | MemoryAccessException e) {
      monitor.checkCancelled();
      return unavailable(program, "REJECTED", "L2 rejected: " + e.getMessage(), tryTables, monitor, log);
    }
  }

  /** Rejection never edits a published generation. New inputs can use bounded L1.
   * Own the transaction as well as the publication path: direct scripts and
   * independent ProgramDB callers need not already have an analysis transaction.
   */
  private static Publication unavailable(Program program, String status, String reason,
      boolean tryTables, TaskMonitor monitor, MessageLog log) throws CancelledException {
    int transaction = program.startTransaction("Coordinate Dart L1 recovery");
    boolean commit = false;
    try {
      program.getOptions(OWNER).setString("L2.status", status);
      boolean published = java.util.Arrays.stream(program.getMemory().getBlocks())
          .anyMatch(block -> block.getName().startsWith("DartObjects_"));
      var missing = published ? new AddressSet() : findManagedExecutableRange(program);
      log.appendMsg("Dart AOT Objects", reason + (published ? "; existing snapshot preserved." : ""));
      monitor.checkCancelled();
      if (tryTables) program.getOptions(OWNER).setString("L2.recovery.error", reason);
      commit = true;
      return new Publication(!status.equals("REJECTED"), missing, tryTables);
    } finally {
      program.endTransaction(transaction, commit);
    }
  }

  // The read-only table survives even when a cluster or root cannot be decoded.
  // Do not cross scopes: the VM can be intact while only the isolate needs help.
  private static boolean recoverTables(Program program, AddressSet missing, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    int count = 0;
    for (String scope : List.of("Vm", "Isolate", "")) {
      String prefix = "kDart" + scope + "Snapshot";
      Address text;
      long size;
      List<DartCodeIndex.CodeUnit> units;
      try {
        text = symbol(program, prefix + (scope.isEmpty() ? "Text" : "Instructions"));
        if (text == null || !missing.contains(text.add(32))) continue;
        Address data = symbol(program, prefix + "Data");
        if (data == null) continue;
        byte[] image = bytes(program, text, 128);
        size = new DartStream(image).readInt64();
        if (size < 128 || size > Integer.MAX_VALUE || !missing.contains(text.add(32), text.add(size - 1))) {
          continue;
        }
        var clustered = clusteredBytes(program, data);
        var envelope = DartSnapshotHeader.inspect(clustered, 0, scope.equals("Vm"));
        if (!DartTarget.of(program).matchesSnapshot(envelope.featureFlags)) {
          continue;
        }
        monitor.setMessage("Checking independent Dart instruction table at " + text);
        var table = independentTable(program, data, clustered, image, envelope, scope.isEmpty(), monitor);
        units = tableUnits(program, text, bytes(program, text, (int) size), table, monitor);
      } catch (IOException | MemoryAccessException | IllegalArgumentException e) {
        log.appendMsg("Dart AOT Objects", prefix + " table unavailable: " + e.getMessage());
        continue;
      }

      var stats = DartAotAnalyzer.applyBoundaries(program, units, monitor, log);
      missing.delete(text.add(32), text.add(size - 1));
      count += units.size();
      log.appendMsg("Dart AOT Objects", prefix + ": recovered " + units.size()
          + " payload ranges from InstructionsTable, " + stats.functionsCreated()
          + " new functions. No object identities inferred.");
    }
    if (count == 0) return false;
    var options = program.getOptions(OWNER);
    options.setInt("L2.tableRanges", count);
    options.setString("L2.status", "PARTIAL");
    return true;
  }

  private record TableLayout(DartInstructionsTable table, EntryLayout entries) {}

  private static TableLayout independentTable(Program program, Address data,
      byte[] clustered, byte[] image, DartSnapshotHeader envelope, boolean merged, TaskMonitor monitor)
      throws IOException, MemoryAccessException, CancelledException {
    TableLayout selected = null;
    String failure = "no independent instruction table";
    // Versions that only differ in object fields share one physical table layout.
    record Layout(int fields, boolean unsigned, int cid, DartVersionProfile.DataLayout data,
        int alignment, EntryLayout entries) {}
    var tried = new java.util.HashSet<Layout>();
    for (var profile : DartVersionProfile.candidates(envelope)) {
      monitor.checkCancelled();
      if (profile.codeTextOffsetDelta
          || merged != (profile.codeFormat() == DartVersionProfile.CodeFormat.MERGED_TABLE)) continue;
      var entries = profile.entries(DartTarget.of(program));
      if (!tried.add(new Layout(profile.headerFields, profile.fillRefUnsigned,
          profile.cids.oneByteString, profile.dataLayout, profile.instructionSectionPayloadAlignment, entries))) continue;
      DartInstructionsTable table;
      try {
        var header = DartSnapshotHeader.parse(clustered, 0, profile, envelope.isVm);
        table = DartInstructionsTable.independent(snapshotBytes(program, data, header), header, image, entries.target());
      } catch (IOException | IllegalArgumentException | MemoryAccessException e) {
        failure = e.getMessage();
        continue;
      }
      if (selected != null && (!selected.entries().equals(entries)
          || !selected.table().entries.equals(table.entries)
          || selected.table().uniqueRanges.getLast().size != table.uniqueRanges.getLast().size)) {
        throw new IOException("ambiguous independent instruction tables");
      }
      selected = new TableLayout(table, entries);
    }
    if (selected == null) throw new IOException(failure);
    return selected;
  }

  private static List<DartCodeIndex.CodeUnit> tableUnits(Program program, Address text, byte[] image,
      TableLayout layout, TaskMonitor monitor) throws CancelledException {
    var table = layout.table();
    var units = new ArrayList<DartCodeIndex.CodeUnit>(table.length);
    long base = text.subtract(program.getImageBase());
    var words = java.nio.ByteBuffer.wrap(image).order(java.nio.ByteOrder.LITTLE_ENDIAN);
    for (var range : table.uniqueRanges) {
      monitor.checkCancelled();
      long start = base + range.pcOffset;
      var prefix = layout.entries();
      int offset = switch (prefix.target()) {
        case ARM64 -> DartArm64Entries.normalEntryOffset(
            words, (int) range.pcOffset, (int) range.size, prefix.normal());
        case X64 -> DartX64Entries.normalEntryOffset(program, text, words,
            (int) range.pcOffset, (int) range.size, prefix.monomorphic(), prefix.normal());
      };
      long entry = start + offset;
      var entries = new ArrayList<DartCodeIndex.Entry>(3);
      if (offset != 0) {
        entries.add(new DartCodeIndex.Entry(start, Set.of("payload")));
        entries.add(new DartCodeIndex.Entry(start + layout.entries().monomorphic(), Set.of("monomorphic")));
      }
      entries.add(new DartCodeIndex.Entry(entry, Set.of("primary")));
      units.add(new DartCodeIndex.CodeUnit(start, start + range.size, entry, entries));
    }
    return units;
  }

  /** A symbol locates an image, never the containing native text block.
   * The image's own bounded envelope is independent of clustered object layouts.
   * Missing/invalid envelopes leave recovery to an explicit user selection.
   */
  private static AddressSet findManagedExecutableRange(Program program) {
    AddressSet range = new AddressSet();
    for (String name : List.of(
        "kDartVmSnapshotInstructions", "kDartIsolateSnapshotInstructions", "kDartSnapshotText",
        "_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions", "_kDartSnapshotText")) {
      for (var symbol : program.getSymbolTable().getGlobalSymbols(name)) {
        if (symbol.getSource() != SourceType.IMPORTED) continue;
        Address start = symbol.getAddress();
        try {
          long size = new DartStream(bytes(program, start, 32)).readInt64();
          if (size < 32 || (size & 15) != 0 || size > Integer.MAX_VALUE) continue;
          Address end = start.addNoWrap(size - 1);
          if (program.getMemory().getExecuteSet().contains(start, end)) {
            range.add(start.add(32), end);
          }
        } catch (IOException | MemoryAccessException
            | ghidra.program.model.address.AddressOverflowException e) {
          // A modified image without an independently bounded envelope is not
          // permission to scan unrelated native instructions.
        }
      }
    }
    return range;
  }

  /** An isolate uses the VM reference table, but a VM snapshot is self-contained.
   * Retry only that independently framed scope after full-input rejection. Every
   * candidate must finish its objects, roots and instruction validation; a hash
   * never authorizes publishing a prefix or choosing between conflicting facts.
   * Loading units deliberately keep their existing parent validation path.
   */
  private static Recovery readForPublication(Program program, TaskMonitor monitor)
      throws IOException, MemoryAccessException, CancelledException {
    try {
      return new Recovery(read(program, monitor), "");
    } catch (IOException rejected) {
      Address data = symbol(program, "kDartVmSnapshotData");
      if (data == null) throw rejected; // Merged snapshots have no independent prefix.
      var envelope = DartSnapshotHeader.inspect(clusteredBytes(program, data), 0, true);
      Supplier<List<String>> stubs = memoizeEngineStubs(program, envelope.snapshotHash);
      Snapshot selected = null;
      String meaning = null;
      for (var profile : DartVersionProfile.candidates(envelope)) {
        monitor.checkCancelled();
        Snapshot candidate;
        try {
          candidate = read(program, "vm", data, symbol(program, "kDartVmSnapshotInstructions"),
              null, true, profile, monitor, false, stubs);
        } catch (IOException | IllegalArgumentException | MemoryAccessException e) {
          continue;
        }
        String facts = interpretation(List.of(candidate));
        if (selected != null && !meaning.equals(facts)) {
          throw new IOException("ambiguous independent VM layouts; " + rejected.getMessage(), rejected);
        }
        if (selected == null) {
          selected = candidate;
          meaning = facts;
        }
      }
      if (selected == null) throw rejected;
      return new Recovery(List.of(selected), rejected.getMessage());
    }
  }

  /** L1 may cover the rejected scope, never replace the retained L2 scope. */
  private static AddressSet unpublishedRange(Program program, List<Snapshot> retained,
      String reason, MessageLog log) {
    log.appendMsg("Dart AOT Objects", "L2 partial: independent VM facts retained; " + reason);
    if (program.getMemory().getBlock("DartObjects_isolate") != null
        && program.getOptions(OWNER).contains(OWNER + ".isolate")) {
      log.appendMsg("Dart AOT Objects",
          "Existing isolate generation preserved; automatic L1 recovery was not run.");
      return new AddressSet();
    }
    var remaining = findManagedExecutableRange(program);
    for (var snapshot : retained) {
      long end = snapshot.table().uniqueRanges.stream()
          .mapToLong(range -> range.pcOffset + range.size).max().orElse(0);
      if (end > 0) remaining.delete(snapshot.instructions(), snapshot.instructions().add(end - 1));
    }
    return remaining;
  }

  static List<Snapshot> read(Program program, TaskMonitor monitor)
      throws IOException, MemoryAccessException, CancelledException {
    Address data = symbol(program, "kDartVmSnapshotData");
    if (data == null) data = symbol(program, "kDartIsolateSnapshotData");
    if (data == null) data = symbol(program, "kDartSnapshotData");
    if (data == null) return List.of();
    var envelope = DartSnapshotHeader.inspect(clusteredBytes(program, data), 0, false);
    Supplier<List<String>> stubs = memoizeEngineStubs(program, envelope.snapshotHash);
    List<Snapshot> selected = null;
    String interpretation = null;
    var failures = new ArrayList<String>();
    for (var profile : DartVersionProfile.candidates(envelope)) {
      monitor.checkCancelled();
      List<Snapshot> candidate;
      try {
        candidate = read(program, profile, monitor, stubs);
      } catch (IOException | IllegalArgumentException | MemoryAccessException e) {
        failures.add(profile.dartVersion + ": " + e.getMessage());
        continue;
      }
      // A matching hash is an optimization only after complete decoding and validation.
      if (DartVersionProfile.isHashHint(envelope, profile)) return candidate;
      String facts = interpretation(candidate);
      if (selected != null && !interpretation.equals(facts)) {
        throw new IOException("ambiguous AOT layouts: "
            + selected.getFirst().objects().profile.dartVersion + " / " + profile.dartVersion);
      }
      if (selected == null) {
        selected = candidate;
        interpretation = facts;
      }
    }
    if (selected != null) return selected;
    // Report a representative failure per phase, furthest first. A failure
    // reached in Roots is more informative than a dozen incompatible headers.
    var grouped = new java.util.TreeMap<Integer, String>(java.util.Comparator.reverseOrder());
    for (String failure : failures) {
      int phase = failure.contains("Roots at ") ? 3 : failure.contains("Fill cluster ") ? 2
          : failure.contains("Alloc cluster ") ? 1 : 0;
      grouped.putIfAbsent(phase, failure);
    }
    throw new IOException("no validated AOT format (" + failures.size() + " candidates; "
        + String.join("; ", grouped.values()) + ")");
  }

  /** Compare retained meanings, not candidate version labels or a plausible first cluster. */
  private static String interpretation(List<Snapshot> snapshots) throws IOException {
    var factsJson = new com.google.gson.GsonBuilder()
        .addSerializationExclusionStrategy(new com.google.gson.ExclusionStrategy() {
          @Override
          public boolean shouldSkipClass(Class<?> type) {
            return false;
          }

          @Override
          public boolean shouldSkipField(com.google.gson.FieldAttributes field) {
            return field.getDeclaringClass() == DartClusterParser.Result.class
                && Set.of("profile", "header", "vm", "diagnostics").contains(field.getName());
          }
        }).create();
    MessageDigest digest = digest();
    try (var writer = new java.io.OutputStreamWriter(new java.security.DigestOutputStream(
        java.io.OutputStream.nullOutputStream(), digest), java.nio.charset.StandardCharsets.UTF_8)) {
      for (var snapshot : snapshots) {
        var objects = snapshot.objects();
        factsJson.toJson(objects, writer);
        factsJson.toJson(snapshot.table(), writer);
        factsJson.toJson(snapshot.units(), writer);
        // Layout-dependent interpretations must agree as well as raw records.
        // Otherwise identical bytes could silently acquire different class/value links.
        var typeClasses = new java.util.TreeMap<Integer, Integer>();
        for (var type : objects.types) typeClasses.put(type.refId, objects.typeClassId(type));
        factsJson.toJson(typeClasses, writer);
        var fieldStorage = new java.util.TreeMap<Integer, DartClusterParser.FieldStorage>();
        for (var field : objects.fields) fieldStorage.put(field.refId, objects.fieldStorage(field));
        factsJson.toJson(fieldStorage, writer);
      }
    }
    return HexFormat.of().formatHex(digest.digest());
  }

  private static List<Snapshot> read(Program program, DartVersionProfile profile,
      TaskMonitor monitor, Supplier<List<String>> stubs)
      throws IOException, MemoryAccessException, CancelledException {
    var result = new ArrayList<Snapshot>();
    DartClusterParser.Result vm = null;
    Address vmData = symbol(program, "kDartVmSnapshotData");
    if (vmData != null) {
      Snapshot snapshot = read(program, "vm", vmData,
          symbol(program, "kDartVmSnapshotInstructions"), null, true, profile, monitor, false, stubs);
      result.add(snapshot);
      vm = snapshot.objects();
    }
    Address isolate = symbol(program, "kDartIsolateSnapshotData");
    Address instructions = symbol(program, "kDartIsolateSnapshotInstructions");
    if (isolate == null) {
      isolate = symbol(program, "kDartSnapshotData");
      instructions = symbol(program, "kDartSnapshotText");
    }
    if (isolate != null) result.add(read(program, "isolate", isolate, instructions, vm, false,
        profile, monitor, false, vm == null ? stubs : List::of));
    return List.copyOf(result);
  }

  static Snapshot readUnit(Program program, DartClusterParser.Result parent, String parentIdentity, TaskMonitor monitor)
      throws IOException, MemoryAccessException, CancelledException {
    Address data = symbol(program, "kDartIsolateSnapshotData");
    Address instructions = symbol(program, "kDartIsolateSnapshotInstructions");
    if (data == null) {
      data = symbol(program, "kDartSnapshotData");
      instructions = symbol(program, "kDartSnapshotText");
    }
    var unit = read(program, "isolate", data, instructions, parent, false, parent.profile, monitor, true, List::of);
    MessageDigest identity = digest();
    identity.update(unit.identity().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    identity.update(parentIdentity.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    return new Snapshot(unit.scope(), unit.data(), unit.instructions(), unit.bytes(), unit.objects(),
        unit.table(), unit.units(), unit.vmReferences(), HexFormat.of().formatHex(identity.digest()), unit.entries());
  }

  private static Snapshot read(Program program, String scope, Address data, Address instructions,
      DartClusterParser.Result vm, boolean isVm, DartVersionProfile profile, TaskMonitor monitor,
      boolean unit, Supplier<List<String>> stubs) throws IOException, MemoryAccessException, CancelledException {
    if (data == null) throw new IOException("missing " + scope + " data image");
    if (instructions == null) throw new IOException("missing " + scope + " instruction image");
    monitor.setMessage("Reading Dart " + scope + " snapshot (layout " + profile.dartVersion + ")");
    byte[] clustered = clusteredBytes(program, data);
    var header = unit ? DartSnapshotHeader.parseLoadingUnit(clustered, 0, profile)
        : DartSnapshotHeader.parse(clustered, 0, profile, isVm);
    if (!DartTarget.of(program).matchesSnapshot(header.featureFlags)) {
      throw new IOException("snapshot architecture does not match the selected Dart language");
    }
    byte[] input = snapshotBytes(program, data, header);
    monitor.checkCancelled();
    if (vm != null && header.numBaseObjects != vm.header.numObjects) {
      throw new IOException("VM / isolate base-reference counts differ");
    }
    DartClusterParser.Result objects;
    try {
      objects = DartClusterParser.parseSnapshot(input, header, header.profile, vm,
          monitor::isCancelled, stubs);
    } catch (IOException e) {
      throw new IOException(scope + " snapshot at " + data + ": " + e.getMessage(), e);
    }
    if (objects.roots == null) {
      throw new IOException("root layout is not yet adapted for Dart " + header.profile.dartVersion
          + "; no L2 facts published");
    }
    var table = header.profile.codeTextOffsetDelta
        ? DartInstructionsTable.fromCodeEntries(objects.codes)
        : DartInstructionsTable.parse(input, header, header.profile);
    long end = DartInstructionsTable.readInstructionPayloadEnd(
        bytes(program, instructions, 0x80), 0, header.profile);
    if (end <= 0 || !program.getMemory().getExecuteSet().contains(instructions, instructions.add(end - 1))) {
      throw new IOException("instruction payload is not mapped executable memory");
    }
    var entries = header.profile.entries(DartTarget.of(program));
    try {
      table = table.withInstructionLimit(end, entries.target());
    } catch (IOException e) {
      throw new IOException(scope + " instructions at " + instructions + ": " + e.getMessage(), e);
    }
    long mainCodes = objects.codes.stream().filter(code -> code.clusterIndex >= 0).count();
    if (mainCodes != table.length - table.firstEntryWithCode) {
      throw new IOException("Code / instruction table cardinality differs");
    }
    for (var declaration : objects.namedObjects) {
      monitor.checkCancelled();
      if (declaration.cid != objects.profile.cids.function) continue;
      var record = objects.object(declaration.refId);
      if (record != null && record.scalars().length > 0) {
        objects.codeReference(record.scalars()[0], table.firstEntryWithCode);
      }
    }
    var units = boundaries(program, instructions, objects, table, entries);
    MessageDigest digest = digest();
    digest.update(input);
    byte[] chunk = new byte[65536];
    for (long offset = 0; offset < end; offset += chunk.length) {
      monitor.checkCancelled();
      int count = (int) Math.min(chunk.length, end - offset);
      if (program.getMemory().getBytes(instructions.add(offset), chunk, 0, count) != count) {
        throw new IOException("truncated instruction image");
      }
      digest.update(chunk, 0, count);
    }
    return new Snapshot(scope, data, instructions, input, objects, table, units, vm != null && !unit,
        HexFormat.of().formatHex(digest.digest()), entries);
  }

  private static byte[] snapshotBytes(Program program, Address data, DartSnapshotHeader header)
      throws IOException, MemoryAccessException {
    long imageOffset = header.dataImageOffset();
    long imageSize = new DartStream(bytes(program, data.add(imageOffset), 8)).readInt64();
    if (imageSize < 16 || imageSize > Integer.MAX_VALUE - imageOffset) {
      throw new IOException("invalid read-only data image extent");
    }
    return bytes(program, data, (int) (imageOffset + imageSize));
  }

  private static byte[] clusteredBytes(Program program, Address data)
      throws IOException, MemoryAccessException {
    var stream = new DartStream(bytes(program, data, 20));
    if (stream.readInt32() != DartSnapshotHeader.SNAPSHOT_MAGIC) throw new IOException("snapshot magic");
    long length = stream.readInt64();
    if (length < 49 || length > Integer.MAX_VALUE - 4L) throw new IOException("snapshot extent");
    return bytes(program, data, (int) length + 4);
  }

  private static List<DartCodeIndex.CodeUnit> boundaries(Program program, Address image,
      DartClusterParser.Result objects, DartInstructionsTable table, EntryLayout offsets) throws IOException {
    var target = offsets.target();
    Map<Integer, DartClusterParser.CodeEntry> codes = new LinkedHashMap<>();
    for (var code : objects.codes) if (code.clusterIndex >= 0) codes.put(code.clusterIndex, code);
    var units = new ArrayList<DartCodeIndex.CodeUnit>();
    long base = image.subtract(program.getImageBase());
    for (var range : table.uniqueRanges) {
      long start = base + range.pcOffset;
      long end = start + range.size;
      var roles = new java.util.TreeMap<Long, java.util.LinkedHashSet<String>>();
      Long primary = null;
      for (int slot : range.slots) {
        var code = codes.get(slot - table.firstEntryWithCode);
        if (code == null) continue;
        boolean mono = (code.payloadInfo & 1) != 0;
        long normal = start + offsets.normalOffset(code.payloadInfo);
        long unchecked = code.payloadInfo >>> 1;
        addEntry(target, roles, normal, "normal", start, end);
        addEntry(target, roles, normal + unchecked, "unchecked", start, end);
        // ReadInstructions initializes all four cached entries even when they
        // coincide. Preserve their roles rather than dropping aliased entries.
        if (mono) addEntry(target, roles, start, "switchable_miss", start, end);
        long monomorphic = start + (mono ? offsets.monomorphic() : 0);
        addEntry(target, roles, monomorphic, "monomorphic", start, end);
        addEntry(target, roles, monomorphic + unchecked, "monomorphic_unchecked", start, end);
        if (primary == null) primary = normal;
        for (int pc : objects.exceptionEntries(code.exceptionRef)) {
          addEntry(target, roles, start + pc, "exception", start, end);
        }
      }
      if (primary == null) {
        primary = start;
        addEntry(target, roles, start, "normal", start, end);
      }
      var entries = roles.entrySet().stream()
          .map(entry -> new DartCodeIndex.Entry(entry.getKey(), Set.copyOf(entry.getValue()))).toList();
      units.add(new DartCodeIndex.CodeUnit(start, end, primary, entries));
    }
    return List.copyOf(units);
  }

  private static void addEntry(DartTarget target, Map<Long, java.util.LinkedHashSet<String>> entries, long address,
      String role, long start, long end) throws IOException {
    if (address < start || address >= end || !target.aligned(address)) {
      throw new IOException(role + " entry outside owning payload");
    }
    entries.computeIfAbsent(address, ignored -> new java.util.LinkedHashSet<>()).add(role);
  }

  private static void publish(Program program, Snapshot snapshot, TaskMonitor monitor, MessageLog log)
      throws CancelledException, IOException, MemoryAccessException {
    String option = OWNER + "." + snapshot.scope();
    String identity = FACT_GENERATION + ":" + snapshot.identity() + ":"
        + snapshot.data() + ":" + snapshot.instructions();
    // Older published facts used +24 even for the +20 ARM64 entry prefix.
    // Do not silently retain their stale boundaries, call targets or user edits.
    if (snapshot.entries().equals(DartVersionProfile.ARM64_SHORT))
      identity += ":arm64-entry20";
    String previous = program.getOptions(OWNER).getString(option, "");
    if (identity.equals(previous)) {
      DartAotAnalyzer.recoverNoReturns(program, snapshot.units(), monitor, log);
      enrich(program, snapshot, monitor, log);
      log.appendMsg("Dart AOT Objects", snapshot.scope() + ": validated facts already published.");
      return;
    }
    // Never silently overwrite a previous generation, which may have user edits.
    if (!previous.isEmpty()) {
      if (identity.endsWith(":arm64-entry20") && !previous.endsWith(":arm64-entry20")) {
        throw new IOException("older ARM64 L2 facts used +24 instead of +20 normal entries; "
            + "existing analysis preserved; use a fresh import");
      }
      throw new IOException("snapshot/schema changed; existing L2 generation preserved; use a fresh import");
    }
    String blockName = "DartObjects_" + snapshot.scope();
    if (program.getMemory().getBlock(blockName) != null) throw new IOException("object block name conflict");
    var objects = snapshot.objects();
    long references = objects.header.numObjects + 1;
    var roots = objects.roots;
    if (roots != null && !objects.header.isLoadingUnit) {
      var roles = roots.references().keySet();
      long named = roles.stream().filter(key -> key.startsWith("stub.")).count();
      long indexed = roles.stream().filter(key -> key.startsWith("stub[")).count();
      if (named + indexed > 0) {
        log.appendMsg("Dart AOT Objects", snapshot.scope() + ": " + named
            + " named stub roots, " + indexed + " indexed.");
      }
    }
    long rootSlots = roots == null ? 0 : (long) roots.references().size()
        + roots.staticFields().length + roots.sharedStaticFields().length
        + roots.dispatchCodeIndices().length;
    long size = Math.multiplyExact(references + objects.imagePoolEntries().size() + rootSlots, 8L);
    // Separate serialized scopes without creating new address spaces. Ghidra
    // 12.2 leaves stale address-set ranges when an OTHER overlay is rolled back.
    // These addresses describe database identities only, never runtime pointers.
    long scopeStart = snapshot.scope().equals("vm") ? 0x1_0000_0000L : 0x2_0000_0000L;
    if (size > 0x1_0000_0000L) throw new IOException("logical object scope is too large");
    Address zero = program.getAddressFactory().getAddressSpace("OTHER").getAddress(scopeStart);
    MemoryBlock block;
    try {
      block = program.getMemory().createInitializedBlock(blockName, zero, size, (byte) 0, monitor, false);
    } catch (ghidra.framework.store.LockException | ghidra.program.model.mem.MemoryConflictException
        | ghidra.program.model.address.AddressOverflowException e) {
      throw new IOException("cannot create logical object block", e);
    }
    block.setRead(true);
    block.setWrite(false);
    block.setExecute(false);
    block.setArtificial(true);
    block.setComment("ghidart L2 logical object identities, NOT runtime heap addresses. " + identity);
    Address anchor = block.getStart();
    StringPropertyMap facts = property(program);
    detail(facts, anchor, "clusters", objects.clusters);
    var identityType = new StructureDataType("DartSerializedObjectId", 0);
    identityType.add(DWordDataType.dataType, "reference", "Serialized identity, not a heap pointer");
    identityType.add(DWordDataType.dataType, "cid", "Serialized cluster class ID");
    byte[] identities = new byte[Math.toIntExact(references * 8)];
    var identityBytes = java.nio.ByteBuffer.wrap(identities).order(java.nio.ByteOrder.LITTLE_ENDIAN);
    for (int ref = 0; ref < references; ref++) {
      identityBytes.putInt(ref * 8, ref);
      // Base references have no local cluster. Do not mislabel them as CID 0.
      identityBytes.putInt(ref * 8 + 4, -1);
    }
    if (objects.header.isLoadingUnit) {
      for (var parent = objects.vm; parent != null; parent = parent.vm) {
        for (var object : parent.objects.values()) {
          monitor.checkCancelled();
          identityBytes.putInt(object.refId() * 8 + 4, object.cid());
          detail(facts, anchor.add(object.refId() * 8L), "inherited", object);
          for (int ref : object.references()) if (ref > 0) {
            reference(program, anchor.add(object.refId() * 8L), anchor.add(ref * 8L));
          }
        }
        for (var string : parent.strings) {
          // Parent character bytes belong to another file, not this image.
          // Retain the complete value without inventing a local heap address.
          detail(facts, anchor.add(string.refId * 8L), "inheritedString",
              Map.of("value", string.value, "encoding", string.isOneByte ? "latin1" : "utf16le"));
        }
      }
    }
    for (var cluster : objects.clusters) {
      for (int ref = cluster.startRef; ref < cluster.stopRef; ref++) identityBytes.putInt(ref * 8 + 4, cluster.cid);
    }
    program.getMemory().setBytes(anchor, identities);
    if (snapshot.vmReferences()) {
      MemoryBlock vmBlock = program.getMemory().getBlock("DartObjects_vm");
      if (vmBlock != null && program.getOptions(OWNER).contains(OWNER + ".vm")) {
        // ProgramDeserializationRoots carries the entire VM reference table,
        // preserving its indices. The count was checked before publication.
        for (int ref = 1; ref <= objects.header.numBaseObjects; ref++) {
          monitor.checkCancelled();
          reference(program, anchor.add((long) ref * 8), vmBlock.getStart().add((long) ref * 8));
        }
      }
    }
    try {
      program.getListing().createData(anchor, new ArrayDataType(identityType, (int) references, 8));
    } catch (ghidra.program.model.util.CodeUnitInsertionException e) {
      throw new IOException("object identity table collision", e);
    }
    monitor.initialize(objects.strings.size(), "Publishing Dart string identities");
    for (var string : objects.strings) {
      monitor.checkCancelled();
      Address object = anchor.add((long) string.refId * 8);
      Address payload = snapshot.data().add(string.dataOffset);
      facts.add(object, JSON.toJson(Map.of("kind", "String", "payload", payload.toString(),
          "length", string.value.length(), "encoding", string.isOneByte ? "latin1" : "utf16le")));
      reference(program, object, payload);
      monitor.increment();
    }
    monitor.initialize((long) objects.classes.size() + objects.fields.size()
        + objects.namedObjects.size() + objects.types.size() + objects.funcTypes.size()
        + objects.mintValues.size() + objects.codes.size() + objects.exceptionEntries.size(),
        "Publishing Dart declarations and code relationships");
    for (var cls : objects.classes) {
      monitor.checkCancelled();
      monitor.increment();
      facts.add(anchor.add((long) cls.refId * 8), JSON.toJson(Map.of("kind", "Class", "object", cls)));
    }
    for (var field : objects.fields) {
      monitor.checkCancelled();
      monitor.increment();
      Address address = anchor.add((long) field.refId * 8);
      facts.add(address, JSON.toJson(Map.of("kind", "Field", "object", field)));
      var storage = objects.fieldStorage(field);
      detail(facts, address, "storage", storage);
      if (field.typeRefId > 0) {
        reference(program, address, anchor.add((long) field.typeRefId * 8));
      }
      if (storage.initialValueRef() != null && storage.initialValueRef() > 0) {
        reference(program, address, anchor.add(storage.initialValueRef() * 8L));
      }
    }
    for (var named : objects.namedObjects) {
      monitor.checkCancelled();
      monitor.increment();
      Address address = anchor.add((long) named.refId * 8);
      detail(facts, address, "declaration", named);
      for (int ref : new int[] {named.nameRefId, named.ownerRefId, named.signatureRefId}) {
        if (ref > 0) reference(program, address, anchor.add((long) ref * 8));
      }
    }
    for (var type : objects.types) {
      monitor.checkCancelled();
      monitor.increment();
      Address address = anchor.add((long) type.refId * 8);
      detail(facts, address, "type", type);
      Integer classRef = objects.classRefByCid.get(objects.typeClassId(type));
      if (classRef != null) {
        detail(facts, address, "typeClassRef", classRef);
        reference(program, address, anchor.add((long) classRef * 8));
      }
      for (int ref : type.refs) {
        if (ref > 0) reference(program, anchor.add((long) type.refId * 8), anchor.add((long) ref * 8));
      }
    }
    for (var signature : objects.funcTypes) {
      monitor.checkCancelled();
      monitor.increment();
      // Logical Dart counts are metadata, never a physical ABI prototype.
      detail(facts, anchor.add((long) signature.refId * 8), "signature", signature);
    }
    for (var mint : objects.mintValues.entrySet()) {
      monitor.checkCancelled();
      monitor.increment();
      detail(facts, anchor.add((long) mint.getKey() * 8), "integer", mint.getValue());
    }
    for (var code : objects.codes) {
      monitor.checkCancelled();
      monitor.increment();
      Address object = anchor.add((long) code.refId * 8);
      detail(facts, object, "kind", "Code");
      detail(facts, object, "object", code);
      if (code.ownerRef > 0) reference(program, object, anchor.add((long) code.ownerRef * 8));
      snapshot.codeTarget(code).ifPresent(target -> reference(program, object, target));
      if (code.exceptionRef > 0) reference(program, object, anchor.add((long) code.exceptionRef * 8));
      if (code.clusterIndex < 0) continue;
      int slot = code.clusterIndex + snapshot.table().firstEntryWithCode;
      long pc = snapshot.table().entries.get(slot).pcOffset();
      reference(program, object, snapshot.instructions().add(pc));
    }
    for (var handlers : objects.exceptionEntries.entrySet()) {
      monitor.checkCancelled();
      monitor.increment();
      facts.add(anchor.add((long) handlers.getKey() * 8), JSON.toJson(Map.of("kind", "ExceptionHandlers", "offsets", handlers.getValue())));
    }
    int position = 0;
    Map<Integer, Address> pools = new LinkedHashMap<>();
    monitor.initialize(objects.imagePoolEntries().size(), "Publishing Dart pool slot identities");
    for (var entry : objects.imagePoolEntries()) {
      monitor.checkCancelled();
      monitor.increment();
      Address slot = anchor.add((references + position++) * 8);
      pools.putIfAbsent(entry.poolRef, slot);
      facts.add(slot, JSON.toJson(entry));
      try {
        program.getListing().createData(slot, QWordDataType.dataType);
      } catch (ghidra.program.model.util.CodeUnitInsertionException e) {
        throw new IOException("logical slot collision", e);
      }
      program.getMemory().setLong(slot, entry.kind == DartClusterParser.PoolEntryKind.IMMEDIATE ? entry.imm : entry.refId);
      if (entry.kind == DartClusterParser.PoolEntryKind.TAGGED && entry.refId > 0) {
        reference(program, slot, anchor.add((long) entry.refId * 8));
      }
    }
    for (var pool : pools.entrySet()) {
      Address object = anchor.add((long) pool.getKey() * 8);
      reference(program, object, pool.getValue());
      detail(facts, object, "kind", "ObjectPool");
      detail(facts, object, "firstSlot", pool.getValue().toString());
    }
    monitor.initialize(objects.objects.size(), "Publishing Dart serialized object fields");
    for (var object : objects.objects.values()) {
      monitor.checkCancelled();
      Address address = anchor.add((long) object.refId() * 8);
      detail(facts, address, "serialized", object);
      // Instance clusters encode their Class via CID, not a serialized reference.
      if (object.cid() >= objects.profile.cids.numPredefinedCids) {
        Integer classRef = objects.classRefByCid.get(object.cid());
        if (classRef != null) reference(program, address, anchor.add((long) classRef * 8));
      }
      for (int ref : object.references()) {
        if (ref > 0) reference(program, address, anchor.add((long) ref * 8));
      }
      if (object.dataOffset() >= 0) {
        reference(program, address, snapshot.data().add(object.dataOffset()));
      }
      monitor.increment();
    }
    if (roots != null) {
      detail(facts, anchor, "roots", roots);
      if (roots.unit() != null) {
        for (var patches : List.of(roots.unit().codeSourceMaps(), roots.unit().codeStackMaps())) {
          for (var patch : patches.entrySet()) {
            reference(program, anchor.add(patch.getKey() * 8L), anchor.add(patch.getValue() * 8L));
          }
        }
      }
      Address slot = anchor.add((references + objects.imagePoolEntries().size()) * 8);
      monitor.initialize(rootSlots, "Publishing Dart roots and dispatch table");
      for (var root : roots.references().entrySet()) {
        rootSlot(program, facts, slot, anchor, root.getKey(), root.getValue(), null);
        slot = slot.add(8);
        monitor.checkCancelled();
        monitor.increment();
      }
      int[][] fieldTables = {roots.staticFields(), roots.sharedStaticFields()};
      for (int table = 0; table < fieldTables.length; table++) {
        String name = table == 0 ? "static_fields" : "shared_static_fields";
        for (int index = 0; index < fieldTables[table].length; index++) {
          rootSlot(program, facts, slot, anchor, name + "[" + index + "]", fieldTables[table][index], null);
          slot = slot.add(8);
          monitor.checkCancelled();
          monitor.increment();
        }
      }
      long[] dispatch = roots.dispatchCodeIndices();
      Map<Long, Address> targets = dispatchTargets(snapshot);
      for (int index = 0; index < dispatch.length; index++) {
        // These are Code indices, not snapshot reference IDs or addresses.
        rootSlot(program, facts, slot, anchor, "dispatch[" + index + "]", dispatch[index], index);
        Address target = targets.get(dispatch[index]);
        if (target != null) {
          reference(program, slot, target);
          detail(facts, slot, "target", target.toString());
        }
        slot = slot.add(8);
        monitor.checkCancelled();
        monitor.increment();
      }
    }
    var renameable = new java.util.HashSet<Address>();
    for (var unit : snapshot.units()) {
      Address entry = program.getImageBase().add(unit.primaryEntry());
      var function = program.getFunctionManager().getFunctionAt(entry);
      var symbol = program.getSymbolTable().getPrimarySymbol(entry);
      if (function != null) symbol = function.getSymbol();
      if (symbol == null || symbol.getSource() == SourceType.DEFAULT) {
        renameable.add(entry);
      } else if (symbol.getSource() == SourceType.ANALYSIS
          && symbol.getName().equals("dart_" + Long.toUnsignedString(unit.primaryEntry(), 16))) {
        // L1/b4a's generated address name is ours to enrich. Preserve other
        // analyzers' names as well as imported and user-defined symbols.
        renameable.add(entry);
      }
    }
    // Keep L3-owned bodies intact. L2 may add disjoint payloads absent from the
    // export (notably VM helpers), never another owner for an existing range.
    // A null primary preserves that owner while still contributing L2 alternate
    // entry labels and bounded disassembly, hence their real string/pool references.
    var units = snapshot.units();
    if (ghidart.importer.B4aFacts.isImported(program)) {
      var merged = new java.util.ArrayList<DartCodeIndex.CodeUnit>();
      for (var unit : units) {
        monitor.checkCancelled();
        var body = new AddressSet(program.getImageBase().add(unit.start()),
            program.getImageBase().add(unit.end() - 1));
        merged.add(program.getFunctionManager().getFunctionsOverlapping(body).hasNext()
            ? new DartCodeIndex.CodeUnit(unit.start(), unit.end(), null, unit.entries()) : unit);
      }
      units = merged;
    }
    var stats = units.isEmpty() ? new DartAotAnalyzer.DiscoveryStats()
        : DartAotAnalyzer.applyBoundaries(program, units, monitor, log);
    int named = 0;
    for (int rangeIndex = 0; rangeIndex < snapshot.table().uniqueRanges.size(); rangeIndex++) {
      var range = snapshot.table().uniqueRanges.get(rangeIndex);
      monitor.checkCancelled();
      String name = objects.resolveRangeSymbol(range, snapshot.table().firstEntryWithCode);
      if (name == null) continue;
      // The primary entry may follow a monomorphic preamble. Match the same
      // canonical payload used by the shared boundary publisher.
      var unit = snapshot.units().get(rangeIndex);
      var function = program.getFunctionManager().getFunctionAt(program.getImageBase().add(unit.primaryEntry()));
      if (function == null || !renameable.contains(function.getEntryPoint())) continue;
      try {
        function.setName(ghidra.program.model.symbol.SymbolUtilities.replaceInvalidChars(name, true), SourceType.ANALYSIS);
        named++;
      } catch (ghidra.util.exception.InvalidInputException | ghidra.util.exception.DuplicateNameException e) {
        // An existing definition wins. Object facts still retain the original name.
      }
    }
    enrich(program, snapshot, monitor, log);
    program.getOptions(OWNER).setString(option, identity);
    log.appendMsg("Dart AOT Objects", snapshot.scope() + ": " + snapshot.units().size()
        + " payloads (" + objects.codes.stream().filter(code -> code.clusterIndex >= 0).count()
        + " serialized Code objects), " + stats.functionsCreated() + " new functions, " + stats.entryLabelsCreated()
        + " entry labels, " + named + " function names, " + objects.strings.size() + " string identities, "
        + objects.imagePoolEntries().size() + " scoped pool slots, " + objects.objects.size()
        + " retained object records; " + rootSlots + " root/dispatch slots."
        + (roots == null ? " Root layout is not yet adapted." : " Root stream fully consumed.")
        + (objects.opaqueObjects.isEmpty() ? "" : " " + objects.opaqueObjects.size()
            + " objects retained without role interpretation (raw fields/bytes preserved)."));
  }

  private static final String CID_BITS = "isolate.cidBits";

  static int classIdBits(Program program) {
    return program.getOptions(OWNER).getInt(CID_BITS, 0);
  }

  /** Independent, retryable enrichments of a fully validated structural generation. */
  private static void enrich(Program program, Snapshot snapshot, TaskMonitor monitor, MessageLog log)
      throws IOException, CancelledException {
    String scope = snapshot.scope();
    if (scope.equals("isolate"))
      program.getOptions(OWNER).setInt(CID_BITS, snapshot.objects().profile.dataLayout.cidBits());
    Address anchor = program.getMemory().getBlock("DartObjects_" + scope).getStart();
    monitor.initialize(snapshot.objects().classes.size(), "Linking Dart class declarations");
    for (var cls : snapshot.objects().classes) {
      monitor.checkCancelled();
      monitor.increment();
      ghidart.importer.B4aFacts.annotateClass(program, anchor.add(cls.refId * 8L), cls.classId);
    }
    boolean complete = snapshot.objects().opaqueObjects.isEmpty();
    complete &= enhance(program, scope, PublishStep.STRING_DATA, false, () -> {
          DartStrings.prepareSnapshotData(program, snapshot.data(), snapshot.bytes().length, monitor);
          int defined = 0;
          int conflicts = 0;
          Address firstConflict = null;
          monitor.initialize(snapshot.objects().strings.size(), "Defining Dart string payloads");
          for (var string : snapshot.objects().strings) {
            monitor.checkCancelled();
            Address payload = snapshot.data().add(string.dataOffset);
            int length = Math.multiplyExact(string.value.length(), string.isOneByte ? 1 : 2);
            if (length > 0) {
              boolean created;
              try {
                created = DartStrings.defineString(program, payload, length, string.isOneByte);
              } catch (IOException e) {
                created = false;
              }
              if (created) {
                defined++;
              } else {
                if (firstConflict == null) firstConflict = payload;
                conflicts++;
              }
            }
            monitor.increment();
          }
          log.appendMsg("Dart AOT Objects", scope + ": " + defined
              + " string data definitions; " + conflicts + " conflicts (existing data preserved).");
          if (conflicts > 0) {
            throw new IOException(conflicts + " string data conflicts; first at " + firstConflict);
          }
        }, monitor, log) != StepOutcome.FAILED;
    var semanticOutcome = enhance(program, scope, PublishStep.SEMANTIC_FACTS, false, () -> {
      publishSemanticFacts(program, scope, snapshot.objects(), anchor, monitor);
    }, monitor, log);
    complete &= semanticOutcome != StepOutcome.FAILED;
    var poolFactsOutcome = enhance(program, scope, PublishStep.POOL_FACTS, false,
        () -> publishPoolFacts(program, snapshot, anchor, monitor), monitor, log);
    complete &= poolFactsOutcome != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.SYMBOLS, false, () -> {
      DartSnapshotSymbols.publish(program, snapshot, anchor, monitor, log);
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.STUB_PROTOTYPES, false, () -> {
      var destinations = fileTargets(program, snapshot);
      var objects = snapshot.objects();
      var rootTargets = new LinkedHashMap<String, Address>();
      if (objects.roots != null) {
        for (var role : objects.roots.references().entrySet()) {
          var record = objects.objects.get(role.getValue());
          if (record == null || record.cid() != objects.profile.cids.code) continue;
          Address target = destinations.get(role.getValue());
          if (target != null) rootTargets.put(role.getKey(), target);
        }
      }
      var typeRefs = new java.util.HashSet<Integer>();
      for (var t : objects.types) typeRefs.add(t.refId);
      var typeTests = new java.util.HashSet<Address>();
      for (var code : objects.codes) {
        if (typeRefs.contains(code.ownerRef)) {
          snapshot.codeTarget(code).ifPresent(typeTests::add);
        }
      }
      int count = ghidart.analysis.DartStubContracts.publishStubPrototypes(
          program, scope, rootTargets, typeTests, monitor);
      log.appendMsg("Dart AOT Objects", scope + ": " + count + " fixed-ABI stub prototypes published.");
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.STUB_RETURNS, false, () -> {
      var destinations = fileTargets(program, snapshot);
      var objects = snapshot.objects();
      var targets = new java.util.HashSet<Address>();
      if (objects.roots != null) {
        for (var role : objects.roots.references().entrySet()) {
          var record = objects.objects.get(role.getValue());
          if (record == null || record.cid() != objects.profile.cids.code) continue;
          Address target = destinations.get(role.getValue());
          if (target != null) targets.add(target);
        }
      }
      for (var code : objects.codes) snapshot.codeTarget(code).ifPresent(targets::add);
      var functions = new java.util.ArrayList<ghidra.program.model.listing.Function>();
      for (Address target : targets) {
        var fn = program.getFunctionManager().getFunctionAt(target);
        if (fn != null) functions.add(fn);
      }
      int returns = ghidart.analysis.DartStubContracts.provedReturns(program, functions, monitor);
      log.appendMsg("Dart AOT Objects", scope + ": " + returns
          + " structurally proved return contracts published.");
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.CLASS_TYPES, false, () -> {
      DartSnapshotTypes.publish(program, snapshot, monitor, log);
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.FUNCTION_CODES, false, () -> {
      publishFunctionCodes(program, snapshot, anchor, monitor);
    }, monitor, log) != StepOutcome.FAILED;
    // Upstream object/pool fact upgrades automatically refresh PP slot views.
    boolean refreshViews = semanticOutcome == StepOutcome.COMPLETED
        || poolFactsOutcome == StepOutcome.COMPLETED;
    complete &= enhance(program, scope, PublishStep.SLOT_VIEWS, refreshViews, () -> {
      ghidart.listing.DartSlotViews.publishPools(program, scope, snapshot.objects(), anchor, monitor);
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.POOL_REFERENCES, false, () -> {
      int links = DartPoolReferences.publish(program, snapshot, anchor, monitor);
      log.appendMsg("Dart AOT Objects", scope + ": " + links + " PP slot references.");
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.THREAD_REFERENCES, false, () -> {
      var ranges = new AddressSet();
      for (var payload : snapshot.table().uniqueRanges) {
        Address start = snapshot.instructions().add(payload.pcOffset);
        ranges.add(start, start.add(payload.size - 1));
      }
      int links = ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(
          program, "snapshot:" + scope, ranges, monitor);
      log.appendMsg("Dart AOT Objects", scope + ": " + links + " observed THR accesses (no layout required).");
    }, monitor, log) != StepOutcome.FAILED;
    complete &= enhance(program, scope, PublishStep.EXCEPTION_HANDLERS, false, () -> {
      DartAotAnalyzer.repairExceptionBodies(program, snapshot.units(), monitor, log);
      int edges = publishTryHandlers(program, snapshot, monitor);
      log.appendMsg("Dart AOT Objects", scope + ": " + edges + " validated try-handler call edges.");
    }, monitor, log) != StepOutcome.FAILED;
    program.getOptions(OWNER).setBoolean(OWNER + "." + scope + ".partial", !complete);
  }

  private static int publishTryHandlers(Program program, Snapshot snapshot, TaskMonitor monitor)
      throws CancelledException {
    var ranges = new AddressSet();
    for (var payload : snapshot.table().uniqueRanges) {
      Address start = snapshot.instructions().add(payload.pcOffset);
      ranges.add(start, start.add(payload.size - 1));
    }
    var resolved = DartExceptionHandlers.resolveTrySites(
        snapshot.objects(), snapshot.bytes(), snapshot.table(), DartTarget.of(program));
    var callToHandler = new LinkedHashMap<Address, Address>();
    var listing = program.getListing();
    for (var entry : resolved.entrySet()) {
      monitor.checkCancelled();
      Address returnPc = snapshot.instructions().add(entry.getKey());
      Address handlerPc = snapshot.instructions().add(entry.getValue());
      if (listing.getInstructionAt(handlerPc) == null) continue;
      var call = listing.getInstructionContaining(returnPc.subtract(1));
      if (call == null || !call.getFlowType().isCall()) continue;
      if (!call.getAddress().add(call.getLength()).equals(returnPc)) continue;
      callToHandler.put(call.getAddress(), handlerPc);
    }
    return ghidart.analysis.DartExceptionEdges.publish(program, ranges, callToHandler, monitor);
  }

  /** Versioned L2 enrichment steps for a snapshot scope.
   * Bumping a step version triggers idempotent re-execution on existing databases;
   * SLOT_VIEWS also cascades automatically whenever SEMANTIC_FACTS or POOL_FACTS runs.
   */
  private enum PublishStep {
    STRING_DATA("stringData", 1, "string data"),
    SEMANTIC_FACTS("semanticFacts", 8, "semantic facts"),
    POOL_FACTS("poolFacts", 2, "PP slot facts"),
    SYMBOLS("presentation", 16, "symbol hierarchy"),
    STUB_PROTOTYPES("stubPrototypes", 2, "stub prototypes"),
    STUB_RETURNS("stubReturns", 1, "stub return contracts"),
    CLASS_TYPES("classTypes", 7, "class types"),
    FUNCTION_CODES("functionCodes", 1, "Function/Code relationships"),
    SLOT_VIEWS("slotViews", 6, "PP views"),
    THREAD_REFERENCES("threadReferences", 12, "THR references"),
    POOL_REFERENCES("poolReferences", 9, "PP references"),
    EXCEPTION_HANDLERS("exceptionHandlers", 1, "exception handlers");

    final String suffix;
    final int version;
    final String label;

    PublishStep(String suffix, int version, String label) {
      this.suffix = suffix;
      this.version = version;
      this.label = label;
    }

    String key(String scope) {
      return OWNER + "." + scope + "." + suffix;
    }
  }

  /** True when any already-published L2 scope has a {@link PublishStep} behind
   * the current plugin version, so automatic startup analysis runs incremental
   * upgrades even when {@link ghidart.analysis.DartStartupAnalyzer#PIPELINE_VERSION}
   * is unchanged. Steps with a persisted {@code .error} (e.g. an ELF data
   * conflict on {@code STRING_DATA}) remain retryable on manual reanalysis
   * without triggering an automatic loop on every reopen.
   */
  public static boolean needsUpgrade(Program program) {
    var options = program.getOptions(OWNER);
    for (String scope : List.of("isolate", "vm")) {
      boolean hasScope = false;
      for (var step : PublishStep.values()) {
        if (options.getInt(step.key(scope), 0) > 0) {
          hasScope = true;
          break;
        }
      }
      if (!hasScope) continue;
      for (var step : PublishStep.values()) {
        String key = step.key(scope);
        if (options.getString(key + ".error", null) != null) continue;
        if (options.getInt(key, 0) < step.version) {
          return true;
        }
      }
    }
    return false;
  }

  private enum StepOutcome { UP_TO_DATE, COMPLETED, FAILED }

  @FunctionalInterface
  private interface Enhancement {
    void publish() throws IOException, CancelledException;
  }

  private static StepOutcome enhance(Program program, String scope, PublishStep step, boolean force,
      Enhancement action, TaskMonitor monitor, MessageLog log) throws CancelledException {
    return enhance(program, step.key(scope), step.version, step.label, force, action, monitor, log);
  }

  /** Expected presentation conflicts must not discard unrelated, valid facts.
   * Publishers add evidence incrementally and preserve user edits. Failed steps may
   * retain valid additions, but never receive a completion stamp; reruns retry them.
   * Cancellation and unexpected programming failures still abort the transaction.
   */
  private static StepOutcome enhance(Program program, String key, int version, String label,
      boolean force, Enhancement action, TaskMonitor monitor, MessageLog log) throws CancelledException {
    var options = program.getOptions(OWNER);
    if (!force && options.getInt(key, 0) == version && !options.contains(key + ".error")) {
      return StepOutcome.UP_TO_DATE;
    }
    long started = System.nanoTime();
    monitor.setMessage("Publishing Dart " + label);
    try {
      action.publish();
      log.appendMsg("Dart AOT Objects", label + " completed in "
          + String.format(java.util.Locale.ROOT, "%.2f", (System.nanoTime() - started) / 1e9) + " s.");
      options.setInt(key, version);
      options.removeOption(key + ".error");
      return StepOutcome.COMPLETED;
    } catch (IOException e) {
      options.setString(key + ".error", e.getMessage());
      log.appendMsg("Dart AOT Objects", label + " incomplete: " + e.getMessage()
          + "; validated facts retained; this step will retry on reanalysis.");
      return StepOutcome.FAILED;
    }
  }

  // A namespace collision must not change which PP loads can be lifted. The
  // separate stamp also repairs older databases whose symbol pass was interrupted.
  private static void publishPoolFacts(Program program, Snapshot snapshot, Address anchor,
      TaskMonitor monitor) throws IOException, CancelledException {
    var objects = snapshot.objects();
    if (objects.imagePoolEntries().isEmpty()) return;
    var facts = property(program);
    var targets = fileTargets(program, snapshot);
    long position = objects.header.numObjects + 1L;
    monitor.initialize(objects.imagePoolEntries().size(), "Linking Dart pool slots");
    for (var entry : objects.imagePoolEntries()) {
      monitor.checkCancelled();
      monitor.increment();
      Address slot = anchor.add(position++ * 8);
      detail(facts, slot, "stableTaggedBits", entry.stableTaggedBits(objects.profile));
      detail(facts, slot, "patchable", entry.isPatchable(objects.profile));
      if (entry.kind != DartClusterParser.PoolEntryKind.TAGGED) continue;
      Address target = targets.get(entry.refId);
      if (target != null) reference(program, slot, target);
    }
  }

  /** Add validated semantic facts without reallocating published object identities.
   * Parent facts use the child's logical anchor, not another file's addresses.
   * Nearest loading-unit definitions win; no native user types are rewritten.
   */
  public static void publishSemanticFacts(Program program, String scopeName,
      DartClusterParser.Result rootObjects, Address anchor, TaskMonitor monitor)
      throws CancelledException, IOException {
    var facts = property(program);
    program.getOptions(OWNER).setString(OWNER + "." + scopeName + ".cids",
        JSON.toJson(DartPoolValues.cidMap(rootObjects.profile.cids)));
    var functions = new java.util.HashSet<Integer>();
    var signatures = new java.util.HashSet<Integer>();
    var types = new java.util.HashSet<Integer>();
    var instances = new java.util.HashSet<Integer>();
    var fields = new java.util.HashSet<Integer>();
    var doubles = new java.util.HashSet<Integer>();
    // Persist canonical base-object roles in structured FACTS so consumers never parse display prefixes.
    var baseScope = rootObjects;
    while (baseScope.vm != null) baseScope = baseScope.vm;
    if (baseScope.roots != null) {
      for (var entry : DartClusterParser.cachedDescriptors(baseScope).entrySet()) {
        detail(facts, anchor.add(entry.getKey() * 8L), "cachedDescriptor", entry.getValue());
      }
      for (var role : baseScope.roots.baseIdentities().entrySet()) {
        monitor.checkCancelled();
        if (role.getKey().startsWith("base.")) {
          detail(facts, anchor.add(role.getValue() * 8L), "baseRole", role.getKey().substring(5));
        }
      }
    }
    for (var scope = rootObjects; scope != null;
        scope = rootObjects.header.isLoadingUnit ? scope.vm : null) {
      for (var opaque : scope.opaqueObjects.entrySet()) {
        monitor.checkCancelled();
        detail(facts, anchor.add(opaque.getKey() * 8L), "interpretation",
            Map.of("status", "opaque", "capability", "Function role", "reason", opaque.getValue()));
      }
      for (var named : scope.namedObjects) {
        if (named.cid == scope.profile.cids.function) {
          detail(facts, anchor.add(named.refId * 8L), "kind", "Function");
        } else if (named.cid == scope.profile.cids.library) {
          detail(facts, anchor.add(named.refId * 8L), "kind", "Library");
        } else if (named.cid == scope.profile.cids.unlinkedCall) {
          var object = scope.object(named.refId);
          String selector = scope.string(named.nameRefId);
          if (object == null || object.references().length != 2 || selector == null) continue;
          detail(facts, anchor.add(named.refId * 8L), "callSite", Map.of(
              "kind", "UnlinkedCall", "selector", selector,
              "descriptor", anchor.add(object.references()[1] * 8L).toString()));
        }
      }
      for (var object : scope.objects.values()) {
        monitor.checkCancelled();
        if (object.cid() == scope.profile.cids.doubleCid && object.scalars().length > 0
            && doubles.add(object.refId())) {
          detail(facts, anchor.add(object.refId() * 8L), "doubleBits", object.scalars()[0]);
        }
      }
      for (var function : scope.functionInfos) {
        monitor.checkCancelled();
        if (functions.add(function.refId())) {
          detail(facts, anchor.add(function.refId() * 8L), "functionInfo", function);
        }
      }
      for (var signature : scope.funcTypes) {
        monitor.checkCancelled();
        if (signatures.add(signature.refId)) {
          detail(facts, anchor.add(signature.refId * 8L), "signature", signature);
        }
      }
      for (var type : scope.types) {
        monitor.checkCancelled();
        if (!types.add(type.refId)) continue;
        Integer classRef = scope.classRefByCid.get(scope.typeClassId(type));
        if (classRef != null) {
          Address address = anchor.add(type.refId * 8L);
          detail(facts, address, "typeClassRef", classRef);
          reference(program, address, anchor.add(classRef * 8L));
        }
      }
      for (var entry : scope.instanceSlots.entrySet()) {
        monitor.checkCancelled();
        if (!instances.add(entry.getKey())) continue;
        Address address = anchor.add(entry.getKey() * 8L);
        detail(facts, address, "instanceSlots", entry.getValue());
        detail(facts, address, "immutable", scope.immutableInstances.contains(entry.getKey()));
      }
      for (var field : scope.fields) {
        monitor.checkCancelled();
        if (!fields.add(field.refId)) continue;
        Address address = anchor.add(field.refId * 8L);
        detail(facts, address, "object", field);
        if (field.typeRefId > 0) reference(program, address, anchor.add(field.typeRefId * 8L));
      }
    }
  }

  /** Function/Code relationships also survive when no local body is available. */
  private static void publishFunctionCodes(Program program, Snapshot snapshot, Address anchor,
      TaskMonitor monitor) throws IOException, CancelledException {
    var objects = snapshot.objects();
    var targets = fileTargets(program, snapshot);
    var facts = property(program);
    for (var named : objects.namedObjects) {
      monitor.checkCancelled();
      if (named.cid != objects.profile.cids.function) continue;
      var record = objects.object(named.refId);
      if (record == null || record.scalars().length == 0) continue;
      long index = record.scalars()[0];
      Address address = anchor.add(named.refId * 8L);
      Integer code = objects.codeReference(index, snapshot.table().firstEntryWithCode);
      if (code != null) reference(program, address, anchor.add(code * 8L));
      if (!objects.profile.codeTextOffsetDelta && index == 0) {
        detail(facts, address, "codeRole", "LazyCompile");
      }
      Address target = targets.get(named.refId);
      if (target != null) reference(program, address, target);
    }
    if (objects.header.isLoadingUnit) for (var code : objects.codes) {
      monitor.checkCancelled();
      if (code.refId > objects.header.numBaseObjects) continue;
      var owner = objects.named(code.ownerRef);
      if (owner == null || owner.cid != objects.profile.cids.function) continue;
      Address address = anchor.add(owner.refId * 8L);
      reference(program, address, anchor.add(code.refId * 8L));
      Address target = targets.get(owner.refId);
      if (target != null) reference(program, address, target);
    }
  }

  /** File-backed destinations only; serialized identities are not heap addresses.
   * Function entries and Code payloads may share a destination. A class or arbitrary
   * instance deliberately has none: its serialized fields are not an in-place object.
   */
  public static Map<Integer, Address> fileTargets(Program program, Snapshot snapshot) throws IOException {
    var targets = new LinkedHashMap<Integer, Address>();
    var objects = snapshot.objects();
    if (objects.vm != null && !objects.header.isLoadingUnit) {
      Address vmData = symbol(program, "kDartVmSnapshotData");
      if (vmData != null) for (var string : objects.vm.strings) {
        if (!string.value.isEmpty()) targets.put(string.refId, vmData.add(string.dataOffset));
      }
    }
    for (var string : objects.strings) {
      if (!string.value.isEmpty()) targets.put(string.refId, snapshot.data().add(string.dataOffset));
    }
    var codes = new LinkedHashMap<Integer, Address>();
    for (var code : objects.codes) {
      snapshot.codeTarget(code).ifPresent(target -> {
        codes.put(code.refId, target);
        targets.put(code.refId, target);
        if (objects.header.isLoadingUnit && code.refId <= objects.header.numBaseObjects) {
          var owner = objects.named(code.ownerRef);
          if (owner != null && owner.cid == objects.profile.cids.function) targets.put(owner.refId, target);
        }
      });
    }
    var indices = dispatchTargets(snapshot);
    for (var named : objects.namedObjects) {
      if (named.cid != objects.profile.cids.function) continue;
      var serialized = objects.objects.get(named.refId);
      if (serialized == null || serialized.scalars().length == 0) continue;
      long index = serialized.scalars()[0];
      Integer codeRef = objects.codeReference(index, snapshot.table().firstEntryWithCode);
      Address target = codeRef == null ? null : codes.get(codeRef);
      if (target == null && !objects.profile.codeTextOffsetDelta && index > 0) {
        long localIndex = objects.header.isLoadingUnit ? index - objects.header.numBaseObjects : index;
        if (localIndex > 0) target = indices.get(localIndex);
      }
      if (target != null) targets.put(named.refId, target);
    }
    return targets;
  }

  private static Map<Long, Address> dispatchTargets(Snapshot snapshot) throws IOException {
    var objects = snapshot.objects();
    var targets = new LinkedHashMap<Long, Address>();
    boolean old = objects.profile.codeTextOffsetDelta;
    if (!old) {
      // Discarded Code entries retain their normal entry in InstructionsTable.
      for (int slot = 0; slot < snapshot.table().firstEntryWithCode; slot++) {
        targets.put((long) slot + 1,
            snapshot.instructions().add(snapshot.table().entries.get(slot).pcOffset()));
      }
    }
    Integer nullError = objects.roots.references().get("object_store.dispatch_table_null_error_stub");
    for (var code : objects.codes) {
      var entry = snapshot.codeTarget(code);
      if (entry.isEmpty()) continue;
      Address target = entry.get();
      long index = old ? (long) code.refId - objects.roots.firstCodeRef()
          : (long) code.clusterIndex + snapshot.table().firstEntryWithCode + 1;
      targets.put(index, target);
      if (nullError != null && code.refId == nullError) targets.put(-1L, target);
    }
    // Only merged metadata provides an explicit LazyCompile Code reference.
    if (!old) {
      Integer lazy = objects.codeReference(0, snapshot.table().firstEntryWithCode);
      if (lazy != null) for (var code : objects.codes) {
        if (code.refId == lazy) {
          snapshot.codeTarget(code).ifPresent(target -> targets.put(0L, target));
          break;
        }
      }
    }
    return targets;
  }

  /** Materialize a named root or table slot without pretending it is a runtime address. */
  private static void rootSlot(Program program, StringPropertyMap facts, Address slot,
      Address anchor, String name, long value, Integer dispatchIndex) throws IOException {
    try {
      program.getListing().createData(slot, QWordDataType.dataType);
      program.getMemory().setLong(slot, value);
    } catch (ghidra.program.model.util.CodeUnitInsertionException | MemoryAccessException e) {
      throw new IOException("logical root slot collision", e);
    }
    facts.add(slot, JSON.toJson(dispatchIndex == null
        ? Map.of("kind", "RootReference", "name", name, "value", value)
        : Map.of("kind", "DispatchCodeIndex", "index", dispatchIndex, "name", name, "value", value)));
    program.getListing().setComment(slot, ghidra.program.model.listing.CommentType.EOL, name);
    if (dispatchIndex == null && value > 0) reference(program, slot, anchor.add(value * 8));
  }

  /** Compatibility entry points for existing Ghidra scripts. */
  public static void prepareSnapshotData(Program program, Address start, long extent, TaskMonitor monitor)
      throws CancelledException {
    DartStrings.prepareSnapshotData(program, start, extent, monitor);
  }

  public static boolean defineString(Program program, Address payload, int length, boolean latin1)
      throws IOException {
    return DartStrings.defineString(program, payload, length, latin1);
  }

  /** Keep complementary facts for one serialized identity instead of overwriting them. */
  private static void detail(StringPropertyMap facts, Address address, String name, Object value) {
    String existing = facts.getString(address);
    var record = existing == null ? new com.google.gson.JsonObject()
        : JSON.fromJson(existing, com.google.gson.JsonObject.class);
    record.add(name, JSON.toJsonTree(value));
    facts.add(address, JSON.toJson(record));
  }

  private static StringPropertyMap property(Program program) throws IOException {
    var manager = program.getUsrPropertyManager();
    var existing = manager.getStringPropertyMap(DartObjectGraph.FACTS);
    if (existing != null) return existing;
    try {
      return manager.createStringPropertyMap(DartObjectGraph.FACTS);
    } catch (ghidra.util.exception.DuplicateNameException e) {
      throw new IOException("object property conflict", e);
    }
  }

  private static void reference(Program program, Address from, Address to) {
    DartObjectGraph.link(program, from, to, RefType.DATA);
  }

  static Address symbol(Program program, String name) throws IOException {
    Address result = null;
    for (var symbol : program.getSymbolTable().getAllSymbols(false)) {
      if (!symbol.getName().replaceFirst("^_+", "").equals(name)) continue;
      if (result != null && !result.equals(symbol.getAddress())) throw new IOException("conflicting " + name);
      result = symbol.getAddress();
    }
    return result;
  }

  private static byte[] bytes(Program program, Address start, int length)
      throws IOException, MemoryAccessException {
    if (length <= 0 || !program.getMemory().getLoadedAndInitializedAddressSet()
        .contains(start, start.add(length - 1))) throw new IOException("snapshot image is not fully mapped");
    byte[] bytes = new byte[length];
    if (program.getMemory().getBytes(start, bytes) != length) throw new IOException("truncated snapshot memory");
    return bytes;
  }

  private static MessageDigest digest() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError(e);
    }
  }
}
