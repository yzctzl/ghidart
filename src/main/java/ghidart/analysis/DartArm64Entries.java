package ghidart.analysis;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.List;

/** ARM64 entry points, frame ownership and tail-transfer evidence. */
public final class DartArm64Entries implements DartFunctionAnalyzer.Entries {
  private final Program program;
  private final AddressSet region;
  private final TaskMonitor monitor;

  DartArm64Entries(Program program, AddressSet region, TaskMonitor monitor) {
    this.program = program;
    this.region = region;
    this.monitor = monitor;
  }

  @Override
  public AddressSet prepare(MessageLog log) throws CancelledException {
    return prepareCallbackTables(program, region, monitor, log);
  }

  @Override
  public AddressSet scan() throws CancelledException {
    return scanCandidates(program, region, monitor);
  }

  /** Recognize the SDK's PC-keyed callback table, not arbitrary indirect jumps.
   * SDK 3.9.2 and 3.13.3 both emit ADR x9,self; B shared for each entry.
   * The shared body differs between SDK versions. Its native stack prologue
   * supports identification, but does not prove its ABI or runtime target.
   */
  private static AddressSet prepareCallbackTables(Program program, AddressSet region,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    AddressSet bodies = new AddressSet();
    AddressSet tables = new AddressSet();
    int count = 0;
    long entries = 0;
    for (var range : new AddressSet(region)) {
      long first = (range.getMinAddress().getOffset() + 3) & ~3L;
      for (Address start = range.getMinAddress().getNewAddress(first);
          start.compareTo(range.getMaxAddress()) <= 0; start = start.add(4)) {
        monitor.checkCancelled();
        Address body = callbackTarget(program, region, start);
        if (body == null || body.compareTo(start) <= 0) continue;
        // Never accept a valid suffix of a damaged or partially selected table.
        // Check preceding bytes even when they lie outside the selection.
        try {
          Address previous = start.subtract(8);
          if (program.getMemory().getInt(previous) == 0x10000009) continue;
          int branch = program.getMemory().getInt(previous.add(4));
          if ((branch & 0xfc000000) == 0x14000000
              && previous.add(4).add(((long) (branch << 6) >> 6) * 4).equals(body)) continue;
        } catch (MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException ignored) {
          // A table can begin at the first mapped address.
        }
        long length = body.subtract(start);
        // Require several independent PC keys. No page size, SDK version or
        // platform-specific number of callbacks is built into the recognizer.
        if (length < 64 || length % 8 != 0 || !region.contains(start, body.add(3))) continue;
        Address end = body.subtract(1);
        var nextData = program.getListing().getDefinedDataAfter(start);
        if (program.getListing().getDefinedDataContaining(start) != null) continue;
        if (nextData != null && nextData.getMinAddress().compareTo(end) <= 0) continue;
        if (program.getFunctionManager().getFunctionsOverlapping(
            new AddressSet(start, end)).hasNext()) continue;
        boolean valid = hasNativeCallbackPrologue(program, body);
        for (Address row = start; valid && row.compareTo(body) < 0; row = row.add(8)) {
          monitor.checkCancelled();
          valid = body.equals(callbackTarget(program, region, row));
        }
        if (!valid) continue;
        AddressSet table = new AddressSet(start, end);
        AddressSet starts = new AddressSet();
        for (Address row = start; row.compareTo(body) < 0; row = row.add(8)) {
          monitor.checkCancelled();
          starts.add(row);
          callbackLabel(program, row, "dart_ffi_callback_");
        }
        var command = new DisassembleCommand(starts, table, false);
        command.enableCodeAnalysis(false);
        command.applyTo(program, monitor);
        callbackLabel(program, body, "dart_ffi_callback_shared_");
        program.getBookmarkManager().setBookmark(start, BookmarkType.INFO, "Dart FFI callbacks",
            (length / 8) + " PC-keyed native entries; shared body at " + body
                + ". Runtime callback targets and native ABI are not inferred.");
        tables.add(table);
        bodies.add(body);
        count++;
        entries += length / 8;
        start = end.subtract(3);
      }
    }
    // Exclude table bytes from managed CFG discovery, without resolving any
    // indirect successor or assigning shared code to an arbitrary entry.
    region.delete(tables);
    if (count != 0) {
      log.appendMsg("Dart Machine Code Functions", "Structural FFI callback tables " + count
          + "; native entries " + entries + "; shared bodies " + bodies.getNumAddresses()
          + ". Labeled separately; runtime targets and shared-body CFG remain unresolved.");
    }
    return bodies;
  }

  private static Address callbackTarget(Program program, AddressSetView region, Address row) {
    if (!region.contains(row, row.add(7))) return null;
    try {
      if (program.getMemory().getInt(row) != 0x10000009) return null; // ADR x9, self.
      int branch = program.getMemory().getInt(row.add(4));
      if ((branch & 0xfc000000) != 0x14000000) return null; // B, never BL.
      Address target = row.add(4).add(((long) (branch << 6) >> 6) * 4);
      return region.contains(target) ? target : null;
    } catch (MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException e) {
      return null;
    }
  }

  private static boolean hasNativeCallbackPrologue(Program program, Address body) {
    try {
      // SDKs save LR alongside THR or FP on the native stack. The rest of the
      // body changes across versions and is deliberately left to normal analysis.
      return (program.getMemory().getInt(body) & ~31) == (0xa9bf7bfa & ~31);
    } catch (MemoryAccessException e) {
      return false;
    }
  }

  private static void callbackLabel(Program program, Address address, String prefix) {
    try {
      program.getSymbolTable().createLabel(address, prefix + address, SourceType.ANALYSIS);
    } catch (InvalidInputException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void scanAfterNoReturns(java.util.Set<Address> noReturns, AddressSet candidates) {
    for (Address noReturn : noReturns) {
      var references = program.getReferenceManager().getReferencesTo(noReturn);
      while (references.hasNext()) {
        var reference = references.next();
        if (reference.getReferenceType().isCall()) {
          Address next = reference.getFromAddress().add(4);
          if (region.contains(next, next.add(3))) {
            try {
              int word = program.getMemory().getInt(next);
              // A no-return sentinel is not the next function. The normal
              // terminal scan already resumes after trap/alignment padding.
              if (word != 0 && word != 0xd503201f
                  && (word & 0xffe0001f) != 0xd4200000) candidates.add(next);
            } catch (MemoryAccessException ignored) {
              // The selected region may have become unreadable.
            }
          }
        }
      }
    }
  }

  @Override
  public boolean isFrame(Address entry) {
    var range = region.getRangeContaining(entry);
    if (range == null || range.getMaxAddress().subtract(entry) < 7) {
      return false;
    }
    try {
      int next = program.getMemory().getInt(entry.add(4));
      return program.getMemory().getInt(entry) == 0xa9bf79fd
          && (next == 0xaa0f03fd || next == 0x910001fd);
    } catch (MemoryAccessException e) {
      return false;
    }
  }

  /** assembler_arm64.cc: GenerateMonomorphicCheckedEntryJIT/AOT. */
  @Override
  public Address checkedEntry(Address entry) {
    var range = region.getRangeContaining(entry);
    if (range == null || entry.subtract(range.getMinAddress()) < 8
        || range.getMaxAddress().subtract(entry) < 15) {
      return null;
    }
    var listing = program.getListing();
    var loadMiss = listing.getInstructionAt(entry.subtract(8));
    var miss = listing.getInstructionAt(entry.subtract(4));
    var header = listing.getInstructionAt(entry);
    if (loadMiss == null || miss == null || header == null) {
      return null;
    }
    if (!miss.getMnemonicString().equalsIgnoreCase("br") || !register(miss, 0, "x16")
        || DartRuntimeCalls.threadLoad(program, List.of(loadMiss), "x16") == null) {
      return null;
    }
    boolean receiver = false;
    long displacement = 0;
    for (Object object : header.getOpObjects(1)) {
      if (object instanceof ghidra.program.model.lang.Register value) {
        if (!value.getBaseRegister().equals(program.getRegister("x0"))) {
          return null;
        }
        receiver = true;
      } else if (object instanceof ghidra.program.model.scalar.Scalar value) {
        displacement = value.getSignedValue();
      }
    }
    if (!receiver || !register(header, 0, "x16")) {
      return null;
    }

    // Older LoadClassId reads the 16-bit CID directly. Newer code extracts
    // 20 bits from the header. Both compare the tagged CID with x5 and
    // branch to the same proved THR miss trampoline.
    int compareOffset = 4;
    if (!(header.getMnemonicString().equalsIgnoreCase("ldurh") && displacement == 1)) {
      if (!header.getMnemonicString().equalsIgnoreCase("ldur") || displacement != -1
          || range.getMaxAddress().subtract(entry) < 19) {
        return null;
      }
      var cid = listing.getInstructionAt(entry.add(4));
      if (cid == null || !cid.getMnemonicString().equalsIgnoreCase("ubfx")
          || !register(cid, 0, "x16") || !register(cid, 1, "x16")
          || cid.getScalar(2) == null || cid.getScalar(2).getUnsignedValue() != 12
          || cid.getScalar(3) == null || cid.getScalar(3).getUnsignedValue() != 20) {
        return null;
      }
      compareOffset = 8;
    }
    var compare = listing.getInstructionAt(entry.add(compareOffset));
    var branch = listing.getInstructionAt(entry.add(compareOffset + 4));
    if (compare == null || branch == null
        || !compare.getMnemonicString().equalsIgnoreCase("cmp")
        || !register(compare, 0, "x5") || !register(compare, 1, "x16")
        || !branch.getMnemonicString().equalsIgnoreCase("b.ne")
        || branch.getFlows().length != 1
        || !branch.getFlows()[0].equals(entry.subtract(8))) {
      return null;
    }
    boolean tagged = false;
    for (Object object : compare.getOpObjects(1)) {
      if (object instanceof ghidra.program.model.scalar.Scalar value) {
        tagged = value.getUnsignedValue() == 1;
      }
    }
    try {
      // The composite shifted operand has no getRegister/getScalar result.
      // Check the encoded shift kind as well as the observed shift amount.
      return tagged && (program.getMemory().getInt(compare.getAddress()) & 0x00c00000) == 0
          ? entry.add(compareOffset + 8) : null;
    } catch (MemoryAccessException e) {
      return null;
    }
  }

  private boolean register(Instruction instruction, int operand, String name) {
    boolean found = false;
    for (Object object : instruction.getOpObjects(operand)) {
      if (object instanceof ghidra.program.model.lang.Register value) {
        if (!value.getBaseRegister().equals(program.getRegister(name))) {
          return false;
        }
        found = true;
      }
    }
    return found;
  }

  /** A cold/exception block can restore an already established FP without
   * any incoming machine-code edge. It is not an independent entry merely
   * because it follows RET/B. Explicit calls/seeds take precedence; weak
   * candidates must not consume a frame that they have not established.
   */
  @Override
  public boolean requiresCallerFrame(Address entry, java.util.Set<Address> entries) throws CancelledException {
    if (isFrame(entry)) {
      return false;
    }
    var frame = program.getRegister("x29");
    var pending = new ArrayDeque<Address>();
    var seen = new java.util.HashSet<Address>();
    pending.add(entry);
    while (!pending.isEmpty() && seen.size() < 256) {
      monitor.checkCancelled();
      Address cursor = pending.removeFirst();
      if (!seen.add(cursor) || !region.contains(cursor)
          || !cursor.equals(entry) && entries.contains(cursor)) continue;
      // Frameless fast paths may enter a real frame only in their cold
      // boxing/throw path. Saving FP there is not an inherited-frame read.
      if (isFrame(cursor)) continue;
      var instruction = program.getListing().getInstructionAt(cursor);
      if (instruction == null) continue;
      boolean established = false;
      for (var op : instruction.getPcode()) {
        for (int i = 0; i < op.getNumInputs(); i++) {
          // Saving the caller's FP as a value is normal EnterFrame behavior;
          // using it to address a local/restore VMSP needs an inherited frame.
          if (op.getOpcode() == PcodeOp.STORE && i == 2) continue;
          var input = op.getInput(i);
          if (input.isRegister() && input.getAddress().equals(frame.getAddress())) return true;
        }
        var output = op.getOutput();
        established |= output != null && output.isRegister()
            && output.getAddress().equals(frame.getAddress());
      }
      if (established) continue;
      if (instruction.getFlowType().isJump()) {
        for (Address target : instruction.getFlows()) pending.add(target);
      }
      if (instruction.getFallThrough() != null) pending.add(instruction.getFallThrough());
    }
    return false;
  }

  @Override
  public Address allocationThunk(Address entry) throws CancelledException {
    Address cursor = entry;
    ghidra.program.model.lang.Register materialized = null;
    for (int count = 0; count < 8; count++) {
      monitor.checkCancelled();
      Instruction instruction = program.getListing().getInstructionAt(cursor);
      if (instruction == null) {
        return null;
      }
      var flow = instruction.getFlowType();
      if (flow.isJump()) {
        Address[] targets = instruction.getFlows();
        if (materialized == null || flow.isComputed() || flow.isConditional()
            || targets.length != 1 || !region.contains(targets[0])) {
          return null;
        }
        return allocationHelper(targets[0], materialized) ? targets[0] : null;
      }
      if (flow.isCall() || flow.isTerminal()) {
        return null;
      }
      for (var op : instruction.getPcode()) {
        switch (op.getOpcode()) {
          case PcodeOp.LOAD, PcodeOp.STORE, PcodeOp.CALL, PcodeOp.CALLIND,
              PcodeOp.CALLOTHER, PcodeOp.RETURN -> {
            return null;
          }
        }
        if (writesFrame(op)) {
          return null;
        }
        for (var input : op.getInputs()) {
          if (input.isRegister()) {
            var register = program.getRegister(input);
            if (register == null || materialized == null
                || !register.getBaseRegister().equals(materialized)) {
              return null;
            }
          }
        }
        var output = op.getOutput();
        if (output != null && output.isRegister()) {
          var physical = program.getRegister(output);
          if (physical == null) {
            return null;
          }
          var register = physical.getBaseRegister();
          if (materialized != null && !materialized.equals(register)) {
            return null;
          }
          materialized = register;
        }
      }
      if (instruction.getFallThrough() == null) {
        return null;
      }
      cursor = instruction.getFallThrough();
    }
    return null;
  }

  /** Prove a constant-tag allocation wrapper, not an arbitrary branch/join.
   * SDK GenerateAllocateObjectHelper extracts size from that tag, loads
   * Thread::top into x0 and stores the advanced pointer into the same slot.
   * No Thread offset, CID, object size or app-specific immediate is assumed.
   */
  private boolean allocationHelper(Address target,
      ghidra.program.model.lang.Register tags) throws CancelledException {
    var prefix = new java.util.ArrayList<Instruction>();
    Address cursor = target;
    Long top = null;
    var tagValues = new java.util.HashSet<ghidra.program.model.lang.Register>();
    tagValues.add(tags.getBaseRegister());
    ghidra.program.model.lang.Register advanced = null;
    for (int count = 0; count < 12; count++) {
      monitor.checkCancelled();
      Instruction instruction = program.getListing().getInstructionAt(cursor);
      if (instruction == null) {
        return false;
      }
      if (count == 0 && !java.util.Arrays.asList(instruction.getInputObjects()).contains(tags)) {
        return false;
      }
      // Track size derived from the wrapper's tag register. The new top
      // must actually be x0 + that size, not an arbitrary value stored in THR.
      boolean derivesTag = false;
      for (Object input : instruction.getInputObjects()) {
        if (input instanceof ghidra.program.model.lang.Register register) {
          derivesTag |= tagValues.contains(register.getBaseRegister());
        }
      }
      var destination = instruction.getRegister(0);
      var size = instruction.getNumOperands() > 2 ? instruction.getRegister(2) : null;
      boolean advancesTop = top != null && instruction.getMnemonicString().equalsIgnoreCase("add")
          && register(instruction, 1, "x0") && size != null
          && tagValues.contains(size.getBaseRegister());
      for (Object output : instruction.getResultObjects()) {
        if (output instanceof ghidra.program.model.lang.Register register) {
          var base = register.getBaseRegister();
          tagValues.remove(base);
          if (base.equals(advanced)) advanced = null;
          if (derivesTag) tagValues.add(base);
        }
      }
      if (advancesTop && destination != null) advanced = destination.getBaseRegister();
      prefix.add(instruction);
      if (top == null) top = DartRuntimeCalls.threadLoad(program, prefix, "x0");
      if (top != null) {
        for (var op : instruction.getPcode()) {
          if (op.getOpcode() != PcodeOp.STORE || op.getInput(2).getSize() != 8) {
            continue;
          }
          var objects = instruction.getOpObjects(instruction.getNumOperands() - 1);
          Long offset = null;
          boolean thread = false;
          boolean otherRegister = false;
          for (Object object : objects) {
            if (object instanceof ghidra.program.model.lang.Register register) {
              thread |= register.equals(program.getRegister("THR"));
              otherRegister |= !register.equals(program.getRegister("THR"));
            } else if (object instanceof ghidra.program.model.scalar.Scalar scalar) {
              offset = scalar.getSignedValue();
            }
          }
          var stored = instruction.getRegister(0);
          if (thread && !otherRegister && top.equals(offset) && advanced != null
              && stored != null && stored.getBaseRegister().equals(advanced)) {
            return true;
          }
        }
      }
      if (instruction.getFallThrough() == null || instruction.getFlowType().isCall()) {
        return false;
      }
      cursor = instruction.getFallThrough();
    }
    return false;
  }

  private boolean writesFrame(PcodeOp op) {
    var output = op.getOutput();
    if (output == null || !output.isRegister()) {
      return false;
    }
    for (String name : new String[] {"x15", "x29", "x30", "sp"}) {
      var register = program.getRegister(name);
      if (new AddressSet(output.getAddress(), output.getAddress().add(output.getSize() - 1))
          .intersects(register.getAddress(), register.getAddress().add(register.getNumBytes() - 1))) {
        return true;
      }
    }
    return false;
  }

  @Override
  public boolean frameFree(AddressSetView body) throws CancelledException {
    var instructions = program.getListing().getInstructions(body, true);
    while (instructions.hasNext()) {
      monitor.checkCancelled();
      for (var op : instructions.next().getPcode()) {
        if (writesFrame(op)) {
          return false;
        }
      }
    }
    return true;
  }

  @Override
  public boolean threadTails(AddressSetView body, AddressSetView switchBranches) throws CancelledException {
    var instructions = program.getListing().getInstructions(body, true);
    boolean found = false;
    boolean frameless = frameFree(body);
    while (instructions.hasNext()) {
      monitor.checkCancelled();
      Instruction instruction = instructions.next();
      if (instruction.getFlowType().isJump() && instruction.getFlowType().isComputed()
          && !switchBranches.contains(instruction.getAddress())
          && !instruction.getMnemonicString().equalsIgnoreCase("brk")) {
        if (balancedTail(instruction, body)) {
          found = true;
          continue;
        }
        if (!frameless) {
          return false;
        }
        var target = instruction.getRegister(0);
        var previous = instruction.getPrevious();
        if (target == null || previous == null || !body.contains(previous.getAddress())
            || !instruction.getAddress().equals(previous.getFallThrough())) {
          return false;
        }
        var refs = program.getReferenceManager().getReferencesTo(instruction.getAddress());
        while (refs.hasNext()) {
          if (refs.next().getReferenceType().isFlow()) {
            return false;
          }
        }
        if (DartRuntimeCalls.threadLoad(program, List.of(previous), target.getName()) == null
            && !poolTail(previous, target, body)) {
          return false;
        }
        found = true;
      }
    }
    return found;
  }

  /** AOT code-object tail entry: PP -> CODE_REG -> one of Code's four
   * cached entry-point words. This proves a call role, never the callee's
   * address/signature. Normal/monomorphic/unchecked fields share this ABI;
   * pool indices and target registers are not tied to an application.
   */
  private boolean poolTail(Instruction load, ghidra.program.model.lang.Register target,
      AddressSetView body) {
    var result = load.getRegister(0);
    if (!load.getMnemonicString().equalsIgnoreCase("ldur") || result == null
        || result.getNumBytes() != 8 || !result.equals(target)) return false;
    boolean code = false;
    boolean entry = false;
    for (Object object : load.getOpObjects(1)) {
      if (object instanceof ghidra.program.model.lang.Register register) {
        if (!register.equals(program.getRegister("x24"))) return false;
        code = true;
      } else if (object instanceof ghidra.program.model.scalar.Scalar value) {
        // UntaggedCode: header then four target-word entry caches; tagged base.
        long offset = value.getSignedValue();
        entry = offset >= 7 && offset <= 31 && (offset & 7) == 7;
      }
    }
    return code && entry && DartRuntimeCalls.poolLoad(program,
        DartRuntimeCalls.blockBefore(program, body, load), "x24") != null;
  }

  /** LeaveFrame before BR proves a tail transfer, even when its target is
   * dynamic. Keep CALLIND, not an invented concrete callee or return value.
   * A jump table inside a live frame does not satisfy this epilogue proof.
   */
  private boolean balancedTail(Instruction branch, AddressSetView body) {
    if (!isFrame(body.getMinAddress())) {
      return false;
    }
    var pop = branch.getPrevious();
    var restore = pop == null ? null : pop.getPrevious();
    if (restore == null || !body.contains(restore.getAddress())
        || !branch.getAddress().equals(pop.getFallThrough())
        || !pop.getAddress().equals(restore.getFallThrough())) {
      return false;
    }
    try {
      // Official ARM64 LDP FP,LR,[VMSP],#16, paired with the SDK frame save.
      if (program.getMemory().getInt(pop.getAddress()) != 0xa8c179fd) {
        return false;
      }
    } catch (MemoryAccessException e) {
      return false;
    }
    var operations = restore.getPcode();
    if (operations.length != 1 || operations[0].getOpcode() != PcodeOp.COPY
        || !register(restore, 0, "x15") || !register(restore, 1, "x29")) {
      return false;
    }
    for (Instruction instruction : List.of(pop, branch)) {
      var references = program.getReferenceManager().getReferencesTo(instruction.getAddress());
      while (references.hasNext()) {
        if (references.next().getReferenceType().isFlow()) {
          return false;
        }
      }
    }
    return true;
  }

  /** Recover the ordinary ARM64 entry before disassembly when Code.payloadInfo
   * is unavailable. MonomorphicCheckedEntryAOT branches back to the THR miss
   * trampoline. A bare THR tail call is itself a valid, different function. */
  public static int normalEntryOffset(ByteBuffer text, int pc, int size, int normal) {
    if (size <= normal) return 0;
    int first = text.getInt(pc);
    int second = text.getInt(pc + 4);
    int checked = text.getInt(pc + 8);
    if ((first & 0xffc003ff) == 0xf9400350 && second == 0xd61f0200) { // ldr x16,[THR]; br x16
      int cmp;
      if (normal == 20 && checked == 0x78401010) { // ldurh w16,[x0,#1]
        cmp = 12;
      } else if (normal == 24 && checked == 0xf85ff010 && text.getInt(pc + 12) == 0xd34c7e10) {
        cmp = 16; // ldur x16,[x0,#-1]; ubfx x16,x16,#12,#20
      } else {
        return 0;
      }
      int branch = 0x54000001 | ((-(cmp + 4) / 4 & 0x7ffff) << 5);
      if ((text.getInt(pc + cmp) & 0x7fffffff) == 0x6b1004bf
          && text.getInt(pc + cmp + 4) == branch) return cmp + 8;
    }
    // GenerateFixCallersTargetStub uses BranchOnMonomorphicCheckedEntryJIT:
    // BRK padding surrounds a single forward branch to the alternate body.
    if (first == 0xd4200000 && second == first && (checked & 0xfc000000) == 0x14000000) {
      int target = 8 + (checked & 0x03ffffff) * 4;
      // The JIT padding can extend past the entry cached by the AOT reader.
      for (int offset = 12; offset < normal; offset += 4) {
        if (text.getInt(pc + offset) != first) return 0;
      }
      if (target > normal && target < size) return normal;
    }
    return 0;
  }

  private static AddressSet scanCandidates(Program program, AddressSetView region,
      TaskMonitor monitor) throws CancelledException {
    AddressSet result = new AddressSet();
    for (var range : region) {
      long length = range.getLength();
      long offset = (4 - (range.getMinAddress().getOffset() & 3)) & 3;
      boolean afterTerminal = false;
      while (offset + 4 <= length) {
        monitor.checkCancelled();
        int size = (int) Math.min(65544, length - offset);
        byte[] bytes = new byte[size];
        try {
          program.getMemory().getBytes(range.getMinAddress().add(offset), bytes);
        } catch (MemoryAccessException e) {
          break;
        }
        var buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int step = Math.min(65536, size - size % 4);
        for (int i = 0; i < step; i += 4) {
          int word = buffer.getInt(i);
          Address address = range.getMinAddress().add(offset + i);
          boolean padding = word == 0 || word == 0xd503201f || (word & 0xffe0001f) == 0xd4200000;
          if (afterTerminal && !padding) {
            result.add(address);
            afterTerminal = false;
          }
          // SDK Assembler::EnterFrame: stp FP,LR,[VMSP,#-16]!; mov FP,VMSP.
          // The two MOV encodings are architecture equivalents, not SDK versions.
          if (word == 0xa9bf79fd && i + 8 <= size) {
            int next = buffer.getInt(i + 4);
            if (next == 0xaa0f03fd || next == 0x910001fd) {
              result.add(address);
            }
          }
          // These encodings are only candidate anchors. The official decoder
          // supplies all subsequent control-flow and instruction semantics.
          afterTerminal |= (word & 0xfffffc1f) == 0xd65f0000
              || (word & 0xffe0001f) == 0xd4200000 || (word & 0xfc000000) == 0x14000000
              || (word & 0xfffffc1f) == 0xd61f0000
              || (word & 0xff00001e) == 0x5400000e;
        }
        offset += step;
      }
    }
    return result;
  }
}
