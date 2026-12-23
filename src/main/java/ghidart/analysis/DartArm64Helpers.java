/**
 * Recover helper call effects from ARM64 code, independently of AOT metadata.
 *
 * Direct shared helpers must exhibit their actual saves, frame, runtime call,
 * result-slot update and restores. Indirect calls require the complete local
 * stack-check or write-barrier idiom emitted by the Dart compiler. These are
 * bounded codegen recognizers, not assumptions about a Thread field number.
 * An ABI contract never creates a destination address for an indirect call.
 * Snapshot hashes, feature strings, image headers and SDK layouts are unused.
 * L2 callers may supply independently decoded shared-helper roles and dispatch
 * selectors; these supplement the same ABI models and ownership checks. Machine
 * helper recognition remains usable without any snapshot metadata.
 */
package ghidart.analysis;

import ghidart.analysis.DartStubContracts.Role;
import ghidart.analysis.DartThreadCalls.Contract;
import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

public final class DartArm64Helpers implements DartThreadCalls.Helpers {
  private final Program program;
  private final TaskMonitor monitor;
  private final Map<Address, Contract> targets = new HashMap<>();

  DartArm64Helpers(Program program, TaskMonitor monitor, Map<Address, DartStubContracts.Role> roles) {
    this.program = program;
    this.monitor = monitor;
    for (var entry : roles.entrySet()) {
      Address target = entry.getKey();
      Contract contract = switch (entry.getValue()) {
        case STATIC_INIT -> staticInitializer(program, target);
        case ARRAY_BARRIER -> null; // Require the store and slot register at the call site.
        default -> fixed(entry.getValue());
      };
      if (contract != null) targets.put(target, contract);
    }
  }

  private static Address overrideCallTarget(Instruction call) {
    Address found = null;
    for (var ref : call.getReferencesFrom()) {
      if (ref.getReferenceType() != ghidra.program.model.symbol.RefType.CALL_OVERRIDE_UNCONDITIONAL) continue;
      if (found != null && !found.equals(ref.getToAddress())) return null;
      found = ref.getToAddress();
    }
    return found;
  }

  private static DartStubContracts.Fixed fixed(Role role) {
    return DartStubContracts.fixed(DartTarget.ARM64, role);
  }

  @Override
  public boolean isSharedTail(Function tail) {
    return suspendReturn(program, tail) != null;
  }

  @Override
  public Contract recognize(Function caller, Instruction call) throws CancelledException {
    Contract contract = null;
    Address target = !call.getFlowType().isComputed() && call.getFlows().length == 1
        ? call.getFlows()[0] : overrideCallTarget(call);
    if (target != null) {
      if (!targets.containsKey(target)) {
        var callee = program.getFunctionManager().getFunctionAt(target);
        var effect = callee == null ? null : frameEffect(program, callee);
        DartThreadCalls.updateFrameFixup(program, callee, effect == null ? null : effect.slot());
        targets.put(target, effect == null ? sharedAt(program, target, monitor)
            : effect.contract());
      }
      contract = targets.get(target);
    }
    boolean threadCall =
        call.getFlowType().isComputed() && targetSlot(program, caller, call) != null;
    if (contract == null && (!call.getFlowType().isComputed() || threadCall)) {
      contract = barrierAt(program, caller, call);
      if (contract == null && threadCall) {
        contract = guardAt(program, caller, call, monitor);
      }
    }
    if (contract == null && call.getFlowType().isComputed()) {
      var owner = program.getFunctionManager().getFunctionContaining(call.getAddress());
      contract = owner == null ? null : suspendReturn(program, owner);
      if (contract == null) contract = DartLeafCalls.recognize(program, caller, call);
      if (contract == null) contract = unlinkedIndex(program, caller, call);
    }
    return contract;
  }

  /** Older SDKs pass Field in x0, newer SDKs in x2. The validated root
   * establishes the helper kind; its straight-line setup establishes storage.
   * Do not choose a historical ABI from a hash or a function's display name.
   */
  private static Contract staticInitializer(Program program, Address target) {
    var function = program.getFunctionManager().getFunctionAt(target);
    if (function == null) return null;
    var written = new HashSet<String>();
    var incoming = new HashSet<String>();
    int count = 0;
    for (var instruction : program.getListing().getInstructions(function.getBody(), true)) {
      if (++count > 64 || instruction.getFlowType().isCall()
          || instruction.getFlowType().isJump() || instruction.getFlowType().isTerminal()) break;
      for (var input : instruction.getInputObjects()) {
        if (!(input instanceof Register register)) continue;
        String name = register.getBaseRegister().getName();
        if ((name.equals("x0") || name.equals("x2")) && !written.contains(name)) incoming.add(name);
      }
      for (var output : instruction.getResultObjects()) {
        if (output instanceof Register register) {
          written.add(register.getBaseRegister().getName());
        }
      }
    }
    if (incoming.size() != 1) return null;
    String input = incoming.iterator().next();
    return new Managed("__dart_call_static_init_" + input, List.of(input));
  }

  private record Managed(String name, List<String> inputs) implements Contract {
    public String prototype(Program program) { return managedPrototype(program, name, inputs); }
    public boolean noReturn() { return false; }
    public DataType returnType() { return UnsignedLongLongDataType.dataType; }

    public List<String> parameters() {
      return switch (name) {
        case "__dart_call_suspend_return" -> List.of("suspend_state", "completion_value");
        case "__dart_call_index" -> List.of("receiver", "index");
        default -> inputs;
      };
    }
  }

  private record Save(List<Register> registers, int bytes) {}

  // AddAllNonReservedRegisters in the ARM64 SDK. Roles, not Thread offsets.
  private static final int[] AVAILABLE = {
      0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 19, 20, 23, 24, 25};

  // The object register varies by call site. LeafRuntimeScope saves all
  // allocatable FPU registers except FpuTMP. See WriteBarrierWrappers.
  private record Barrier(int object) implements Contract {
    public String name() { return "__dart_barrier_x" + object; }
    public List<String> parameters() { return List.of("value", "object"); }
    public boolean noReturn() { return false; }
    public DataType returnType() { return VoidDataType.dataType; }

    public String prototype(Program program) {
      var xml = new StringBuilder("<prototype name=\"").append(name())
          .append("\" extrapop=\"0\" stackshift=\"0\"><input>");
      for (int register : new int[] {0, object}) {
        xml.append("<pentry minsize=\"1\" maxsize=\"8\"><register name=\"x")
            .append(register).append("\"/></pentry>");
      }
      xml.append("<pentry minsize=\"1\" maxsize=\"500\" align=\"8\">")
          .append("<addr offset=\"0\" space=\"stack\"/></pentry></input><output></output><unaffected>");
      for (int i = 0; i < 31; i++) {
        if (i != 16 && i != 17) xml.append("<register name=\"x").append(i).append("\"/>");
      }
      xml.append("<register name=\"sp\"/>");
      for (int i = 0; i < 31; i++) xml.append("<register name=\"q").append(i).append("\"/>");
      return xml.append("</unaffected><killedbycall><register name=\"x16\"/><register name=\"x17\"/>")
          .append("<register name=\"q31\"/></killedbycall></prototype>").toString();
    }
  }

  /** Explicit dispatcher/core-library inputs still use the ordinary Dart save
   * set, including the separate heap register in the older compiler model.
   * These calls are not guards that preserve every allocatable register.
   */
  private static String managedPrototype(Program program, String name, List<String> inputs) {
    var xml = new StringBuilder("<prototype name=\"").append(name)
        .append("\" extrapop=\"0\" stackshift=\"0\"><input>");
    for (String offset : inputs) {
      xml.append("<pentry minsize=\"8\" maxsize=\"8\">");
      if (offset.startsWith("x")) xml.append("<register name=\"").append(offset).append("\"/>");
      else xml.append("<addr space=\"stack\" offset=\"").append(offset).append("\"/>");
      xml.append("</pentry>");
    }
    xml.append("</input><output><pentry minsize=\"8\" maxsize=\"8\"><register name=\"x0\"/>")
        .append("</pentry></output><unaffected>");
    for (var value : program.getCompilerSpec().getDefaultCallingConvention().getUnaffectedList()) {
      var register = program.getRegister(value.getAddress(), value.getSize());
      xml.append("<register name=\"").append(register.getName()).append("\"/>");
    }
    return xml.append("</unaffected></prototype>").toString();
  }

  record FrameEffect(long slot, boolean init, boolean typed) {
    // Compiler models are global to the program. Both Await stubs may be
    // present, and older databases can bind either shape to __dart_call_suspend.
    Contract contract() {
      if (typed) return new Managed("__dart_call_suspend_typed", List.of("x0", "x1"));
      return new Managed(init ? "__dart_call_init" : "__dart_call_suspend_value", List.of("x0"));
    }
  }

  /** Identify caller-frame writes independently of THR offsets and heap layout.
   * Init is a complete straight-line helper. Suspend also has the frame-size
   * calculation, saved-parent-FP write and two-frame return emitted by the SDK;
   * allocation/GC paths and object field offsets are deliberately not decoded.
   */
  static FrameEffect frameEffect(Program program, Function function) {
    long size = function.getBody().getNumAddresses();
    if (size > 4096) return null;
    var first = program.getListing().getInstructionAt(function.getEntryPoint());
    boolean init = size == 40 && mnemonic(first, "stp");
    boolean suspend = mnemonic(first, "ldur") && registerOperand(first, 0, program, "x3")
        && program.getRegister("FP").equals(memoryBase(first, 1));
    if (!init && !suspend) return null;
    var code = new ArrayList<Instruction>();
    for (var instruction : program.getListing().getInstructions(function.getBody(), true)) code.add(instruction);
    var frame = List.of(program.getRegister("FP"), program.getRegister("LR"));
    if (code.size() == 10 && stackSave(program, code.get(0), frame, true)
        && DartRuntimeCalls.copy(program, code.get(1), "x29", "x15")
        && mnemonic(code.get(2), "ldr") && registerOperand(code.get(2), 0, program, "x4")
        && program.getRegister("PP").equals(memoryBase(code.get(2), 1))
        && stackSave(program, code.get(3), List.of(program.getRegister("x0")), true)
        && DartRuntimeCalls.threadLoad(program, code.subList(4, 6), "pc") != null
        && DartRuntimeCalls.copy(program, code.get(6), "x15", "x29")
        && stackSave(program, code.get(7), frame, false)
        && returnsToLr(program, code.get(9))) {
      var store = code.get(8);
      Long slot = displacement(store, 1);
      if (mnemonic(store, "stur") && registerOperand(store, 0, program, "x0")
          && program.getRegister("FP").equals(memoryBase(store, 1))
          && slot != null && slot < 0 && slot % 8 == 0) return new FrameEffect(slot, true, false);
    }
    if (code.size() < 15) return null;
    var load = code.get(0);
    Long slot = displacement(load, 1);
    if (!mnemonic(load, "ldur") || !registerOperand(load, 0, program, "x3")
        || !program.getRegister("FP").equals(memoryBase(load, 1))
        || slot == null || slot >= 0 || slot % 8 != 0
        || !DartRuntimeCalls.copy(program, code.get(1), "x2", "x29")
        || !mnemonic(code.get(2), "sub") || !registerOperand(code.get(2), 0, program, "x2")
        || !registerOperand(code.get(2), 1, program, "x2")
        || !registerOperand(code.get(2), 2, program, "x15")
        || !stackSave(program, code.get(3), frame, true)
        || !DartRuntimeCalls.copy(program, code.get(4), "x29", "x15")) return null;
    boolean write = false, leave = false;
    for (int i = 5; i + 1 < code.size(); i++) {
      var parent = code.get(i);
      var store = code.get(i + 1);
      write |= mnemonic(parent, "ldr") && registerOperand(parent, 0, program, "x1")
          && program.getRegister("FP").equals(memoryBase(parent, 1))
          && Long.valueOf(0).equals(displacement(parent, 1))
          && mnemonic(store, "stur") && registerOperand(store, 0, program, "x3")
          && program.getRegister("x1").equals(memoryBase(store, 1))
          && slot.equals(displacement(store, 1)) && contiguous(parent, store);
      if (i + 4 < code.size()) leave |= DartRuntimeCalls.copy(program, parent, "x15", "x29")
          && stackSave(program, store, frame, false)
          && DartRuntimeCalls.copy(program, code.get(i + 2), "x15", "x29")
          && stackSave(program, code.get(i + 3), frame, false) && returnsToLr(program, code.get(i + 4));
    }
    boolean typed = mnemonic(code.get(5), "str") && registerOperand(code.get(5), 0, program, "x1")
        && stackSave(program, code.get(5), List.of(program.getRegister("x1")), true);
    return write && leave ? new FrameEffect(slot, false, typed) : null;
  }

  /** GenerateReturnStub: read caller state, leave its frame, then pass
   * [value,state] to the core completion function. No Thread offset is assumed.
   */
  private static Contract suspendReturn(Program program, Function function) {
    if (function.getBody().getNumAddresses() != 44) return null;
    var body = new ArrayList<Instruction>();
    for (var instruction : program.getListing().getInstructions(function.getBody(), true)) body.add(instruction);
    if (body.size() != 11) return null;
    var state = body.get(0);
    if (!mnemonic(state, "ldur") && !mnemonic(state, "ldr")) return null;
    if (!registerOperand(state, 0, program, "x2")
        || !program.getRegister("FP").equals(memoryBase(state, 1))) return null;
    Long slot = displacement(state, 1);
    if (slot == null || slot >= 0 || slot % 8 != 0) return null;
    var frame = List.of(program.getRegister("FP"), program.getRegister("LR"));
    if (!DartRuntimeCalls.copy(program, body.get(1), "x15", "x29")
        || !stackSave(program, body.get(2), frame, false)
        || !stackSave(program, body.get(3), frame, true)
        || !DartRuntimeCalls.copy(program, body.get(4), "x29", "x15")) return null;
    if (!stackSave(program, body.get(5), List.of(program.getRegister("x0"), program.getRegister("x2")), true)) return null;
    if (DartRuntimeCalls.threadLoad(program, body.subList(6, 8), "pc") == null) return null;
    if (!DartRuntimeCalls.copy(program, body.get(8), "x15", "x29")
        || !stackSave(program, body.get(9), frame, false) || !returnsToLr(program, body.get(10))) return null;
    return new Managed("__dart_call_suspend_return", List.of("8", "0"));
  }

  /** UnlinkedCall's [] selector proves two stack arguments (receiver, index).
   * The paired PP load and receiver reload prove the physical dispatch ABI;
   * nearby strings and logical method counts never establish it.
   */
  private static Contract unlinkedIndex(Program program, Function caller, Instruction call) {
    var pair = program.getListing().getInstructionBefore(call.getAddress());
    if (!mnemonic(pair, "ldp") || !pair.getMaxAddress().add(1).equals(call.getAddress())) return null;
    var target = call.getRegister(0);
    if (target == null || !target.equals(pair.getRegister(0))
        || !registerOperand(pair, 1, program, "x5")) return null;
    var block = DartRuntimeCalls.blockBefore(program, caller.getBody(), call);
    boolean receiver = false, descriptor = false;
    for (int i = block.size() - 1; i >= 0; i--) {
      var instruction = block.get(i);
      if (!receiver && writesRegister(instruction, program.getRegister("x0"))) {
        if (!mnemonic(instruction, "ldr") || !registerOperand(instruction, 0, program, "x0")
            || !program.getRegister("VMSP").equals(memoryBase(instruction, 1))
            || !Long.valueOf(8).equals(displacement(instruction, 1))) return null;
        receiver = true;
      }
      if (!descriptor && writesRegister(instruction, program.getRegister("ARGS"))) {
        if (!zero(program, instruction, "x4")) return null;
        descriptor = true;
      }
      if (receiver && descriptor) break;
    }
    if (!receiver || !descriptor) return null;
    var facts = program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    if (facts == null) return null;
    for (var edge : ghidart.snapshot.DartObjectGraph.from(program, pair.getAddress())) {
      if (edge.getReferenceType() != ghidra.program.model.symbol.RefType.READ) continue;
      for (var value : ghidart.snapshot.DartObjectGraph.from(program, edge.getToAddress())) {
        String raw = facts.getString(value.getToAddress());
        if (raw == null || !raw.contains("\"callSite\"")) continue;
        var info = com.google.gson.JsonParser.parseString(raw).getAsJsonObject().getAsJsonObject("callSite");
        if (!"UnlinkedCall".equals(info.get("kind").getAsString())) continue;
        if (java.util.Set.of("[]", "dyn:[]").contains(info.get("selector").getAsString())) {
          return new Managed("__dart_call_index", List.of("8", "0"));
        }
      }
    }
    return null;
  }

  private static Long targetSlot(Program program, Function function, Instruction call) {
    return DartRuntimeCalls.threadLoad(
        program, DartRuntimeCalls.blockBefore(program, function.getBody(), call), "pc");
  }

  /**
   * StoreBarrier / ArrayStoreBarrier in assembler_arm64.cc.
   * The tag-byte overlap test and x28 mask must guard this exact call. The
   * preceding store identifies the object and distinguishes the array slot;
   * the displacement used to fetch the helper is deliberately irrelevant.
   */
  private static Contract barrierAt(Program program, Function caller, Instruction call) {
    Instruction branch = call.getPrevious();
    for (int distance = 0; distance < 4 && branch != null; distance++) {
      if (mnemonic(branch, "b.eq")) {
        break;
      }
      if (branch.getFlowType().isCall() || branch.getFlowType().isJump()
          || branch.getFlowType().isTerminal()) {
        return null;
      }
      branch = branch.getPrevious();
    }
    if (!mnemonic(branch, "b.eq") || branch.getFlows().length != 1) {
      return null;
    }
    Address done = branch.getFlows()[0];
    // The bypass must land just after CALL (and optional LR restore).
    if (done.compareTo(call.getAddress()) <= 0 || done.subtract(call.getAddress()) > 8) {
      return null;
    }
    var test = branch.getPrevious();
    var overlap = test == null ? null : test.getPrevious();
    var valueTag = overlap == null ? null : overlap.getPrevious();
    var objectTag = valueTag == null ? null : valueTag.getPrevious();
    var store = objectTag == null ? null : objectTag.getPrevious();
    var beforeTags = store;
    Register object = tagBase(objectTag);
    if (object == null || !program.getRegister("x0").equals(tagBase(valueTag))) {
      return null;
    }
    // BranchIfSmi is optional, but must test the stored value and bypass this
    // very call. It cannot be skipped as an arbitrary intervening instruction.
    if (mnemonic(store, "tbz")) {
      if (!registerOperand(store, 0, program, "x0")
          || !Long.valueOf(0).equals(displacement(store, 1)) || store.getFlows().length != 1
          || !done.equals(store.getFlows()[0]) || hasIncoming(program, store)) {
        return null;
      }
      store = store.getPrevious();
    }
    if (store == null
        || !(store == beforeTags ? contiguous(store, objectTag)
                                 : contiguous(store, beforeTags, objectTag))
        || !contiguous(objectTag, valueTag, overlap, test, branch)
        || !caller.getBody().contains(store.getAddress())) {
      return null;
    }
    for (var instruction : List.of(objectTag, valueTag, overlap, test, branch)) {
      if (hasIncoming(program, instruction)) {
        return null;
      }
    }
    if (!mnemonic(overlap, "and") || !sameRegister(overlap, 0, objectTag, 0)
        || !sameRegister(overlap, 1, valueTag, 0) || !sameRegister(overlap, 2, objectTag, 0)
        || !rightShift(overlap, objectTag.getRegister(0).getBaseRegister(), 2)) {
      return null;
    }
    if (!mnemonic(test, "tst") || !sameRegister(test, 0, overlap, 0)
        || !barrierMask(test, program.getRegister("HBS"))) {
      return null;
    }
    Register base = pointerStoreBase(program, store, object);
    if (!isStore(store) || !registerOperand(store, 0, program, "x0")
        || (base != null && writesRegister(store, base))) {
      return null;
    }
    boolean array =
        program.getRegister("x25").equals(base) && program.getRegister("x1").equals(object);
    if (!array && !object.equals(base)) {
      return null;
    }
    // Nothing between the conditional and CALL may shuffle object/value or
    // create another entry into the slow path. Support the compiler's optional
    // LR spill, followed by the helper-address load, rather than arbitrary code.
    boolean spilledLr = false;
    boolean loadedTarget = false;
    var cursor = branch.getNext();
    while (cursor != null && !cursor.getAddress().equals(call.getAddress())) {
      if (hasIncoming(program, cursor) || !caller.getBody().contains(cursor.getAddress())) {
        return null;
      }
      boolean load = DartRuntimeCalls.threadLoad(program, List.of(cursor), "x30") != null;
      if (load) {
        loadedTarget = true;
      } else {
        if (loadedTarget || spilledLr
            || !stackSave(program, cursor, List.of(program.getRegister("LR")), true)) {
          return null;
        }
        spilledLr = true;
      }
      cursor = cursor.getNext();
    }
    if (cursor == null || hasIncoming(program, call)) {
      return null;
    }
    if (spilledLr != (done.subtract(call.getAddress()) == 8)) {
      return null;
    }
    if (spilledLr
        && !stackSave(program, call.getNext(), List.of(program.getRegister("LR")), false)) {
      return null;
    }
    int index = -1;
    for (int candidate : AVAILABLE) {
      if (program.getRegister("x" + candidate).equals(object)) {
        index = candidate;
      }
    }
    if (index <= 0 || object.equals(ghidart.target.DartTarget.heapBase(program))) {
      return null;
    }
    return array ? fixed(Role.ARRAY_BARRIER) : new Barrier(index);
  }

  /**
   * CheckStackOverflowInstr + its shared slow path in il_arm64.cc.
   * Identify the guard edge and its exact continuation, not a known THR slot.
   * The compiler chooses the FPU-saving variant whenever FPU values are live,
   * so this call-site contract preserves live FPU values for either variant.
   */
  private record StackOverflowSlow(Instruction entry, Instruction ldrLr, Instruction call,
      Address resume) {}

  /** Match a Dart ARM64 CheckStackOverflowSlowPath starting at {@code entry}:
   * either direct framed {@code (bl stub | ldr LR,[THR,#off]; blr LR); b resume}
   * or frameless {@code stp FP,LR,[VMSP,#-16]!; mov FP,VMSP; (bl|ldr+blr); [mov VMSP,FP;] ldp FP,LR,[VMSP],#16; b resume}.
   */
  private static StackOverflowSlow matchStackOverflowSlow(Program program, Instruction entry,
      Function optionalCaller) {
    if (entry == null) return null;
    if (optionalCaller != null && !optionalCaller.getBody().contains(entry.getAddress())) return null;
    var frame = List.of(program.getRegister("FP"), program.getRegister("LR"));
    boolean frameless = false;
    Instruction cur = entry;
    if (mnemonic(cur, "stp") && stackSave(program, cur, frame, true)) {
      var movFp = cur.getNext();
      if (!contiguous(cur, movFp) || hasIncoming(program, movFp)
          || !DartRuntimeCalls.copy(program, movFp, "x29", "x15")) return null;
      cur = movFp.getNext();
      if (!contiguous(movFp, cur) || hasIncoming(program, cur)) return null;
      frameless = true;
    }
    Instruction ldrLr = null;
    Instruction call;
    if (mnemonic(cur, "ldr") && DartRuntimeCalls.threadLoad(program, List.of(cur), "x30") != null) {
      ldrLr = cur;
      call = cur.getNext();
      if (!contiguous(ldrLr, call) || hasIncoming(program, call)
          || !mnemonic(call, "blr") || !registerOperand(call, 0, program, "x30")) return null;
    } else if (mnemonic(cur, "bl") && !cur.getFlowType().isComputed() && cur.getFlows().length == 1) {
      call = cur;
    } else {
      return null;
    }
    Instruction after = call.getNext();
    if (!contiguous(call, after)) return null;
    if (frameless) {
      if (DartRuntimeCalls.copy(program, after, "x15", "x29")) {
        var next = after.getNext();
        if (!contiguous(after, next) || hasIncoming(program, next)) return null;
        after = next;
      }
      if (!mnemonic(after, "ldp") || !stackSave(program, after, frame, false)) return null;
      var next = after.getNext();
      if (!contiguous(after, next) || hasIncoming(program, next)) return null;
      after = next;
    }
    if (!mnemonic(after, "b") || after.getFlows().length != 1) return null;
    Address resume = after.getFlows()[0];
    if (optionalCaller != null
        && (!optionalCaller.getBody().contains(call.getAddress())
            || !optionalCaller.getBody().contains(after.getAddress())
            || !optionalCaller.getBody().contains(resume))) return null;
    return new StackOverflowSlow(entry, ldrLr, call, resume);
  }

  /** Find the slow-path entry wrapping an indirect {@code ldr LR,[THR,#off]; blr LR} stack guard. */
  private static StackOverflowSlow slowFromIndirectCall(Program program, Instruction call,
      Function optionalCaller) {
    var ldrLr = call.getPrevious();
    if (ldrLr == null || !contiguous(ldrLr, call) || hasIncoming(program, call)
        || DartRuntimeCalls.threadLoad(program, List.of(ldrLr), "x30") == null) return null;
    var entry = ldrLr;
    if (ldrLr.getFallFrom() != null) {
      var movFp = ldrLr.getPrevious();
      var stp = movFp == null ? null : movFp.getPrevious();
      if (stp != null && contiguous(stp, movFp, ldrLr)
          && mnemonic(stp, "stp") && DartRuntimeCalls.copy(program, movFp, "x29", "x15")) {
        entry = stp;
      }
    }
    var slow = matchStackOverflowSlow(program, entry, optionalCaller);
    return slow != null && slow.call().getAddress().equals(call.getAddress()) ? slow : null;
  }

  /** True iff {@code cmpAddr} is a proved ARM64 {@code ldr TMP,[THR,#off]; cmp VMSP,TMP; b.ls slow}
   * stack-overflow check whose slow path calls a stack-overflow stub and rejoins {@code b.ls}'s fallthrough.
   */
  public static boolean isProvedStackLimitCompare(Program program, Address cmpAddr) {
    if (program == null || cmpAddr == null) return false;
    var cmp = program.getListing().getInstructionAt(cmpAddr);
    if (cmp == null || !mnemonic(cmp, "cmp") || !registerOperand(cmp, 0, program, "x15")) return false;
    var limit = cmp.getRegister(1);
    if (limit == null) return false;
    var load = cmp.getPrevious();
    var branch = cmp.getNext();
    if (!contiguous(load, cmp, branch) || !mnemonic(branch, "b.ls")
        || branch.getFlows().length != 1 || branch.getFallThrough() == null) return false;
    if (!limit.equals(load.getRegister(0))
        || DartRuntimeCalls.threadLoad(program, List.of(load), limit.getName()) == null) return false;
    var slow = matchStackOverflowSlow(program,
        program.getListing().getInstructionAt(branch.getFlows()[0]), null);
    return slow != null && branch.getFallThrough().equals(slow.resume());
  }

  private static Contract guardAt(Program program, Function caller, Instruction call,
      TaskMonitor monitor) throws CancelledException {
    var slow = slowFromIndirectCall(program, call, caller);
    if (slow == null) return null;
    var incoming = program.getListing().getInstructions(caller.getBody(), true);
    boolean found = false;
    while (incoming.hasNext()) {
      monitor.checkCancelled();
      var branch = incoming.next();
      if (!List.of(branch.getFlows()).contains(slow.entry().getAddress())) {
        continue;
      }
      if (!mnemonic(branch, "b.ls") || !slow.resume().equals(branch.getFallThrough())) {
        return null;
      }
      var compare = branch.getPrevious();
      if (!mnemonic(compare, "cmp") || !registerOperand(compare, 0, program, "x15")) {
        return null;
      }
      var limit = compare.getRegister(1);
      var load = compare.getPrevious();
      if (limit == null || !contiguous(load, compare, branch) || !limit.equals(load.getRegister(0))
          || DartRuntimeCalls.threadLoad(program, List.of(load), limit.getName()) == null) {
        return null;
      }
      found = true;
    }
    return found ? fixed(Role.GUARD_FPU) : null;
  }

  /**
   * GenerateSharedStubGeneric / GenerateSharedStub in stub_code_compiler_arm64.cc.
   * Match actual stack transfers, allowing register-pair order and equivalent
   * addressing encodings; never use a CODE slot to stand in for this proof.
   */
  private static Contract sharedAt(Program program, Address entry, TaskMonitor monitor)
      throws CancelledException {
    try {
      var decoder = new ghidra.app.util.PseudoDisassembler(program);
      var first = decoder.disassemble(entry);
      if (mnemonic(first, "ldp")) {
        Address slow = allocationSlowPath(program, entry, decoder, monitor);
        if (slow == null) {
          return null;
        }
        var contract = sharedBody(program, slow, monitor);
        return contract != null && (contract.role() == Role.MINT || contract.role() == Role.MINT_FPU)
            ? contract : null;
      }
      return sharedBody(program, entry, monitor);
    } catch (ghidra.program.model.lang.InsufficientBytesException
        | ghidra.program.model.lang.UnknownInstructionException
        | ghidra.program.model.lang.UnknownContextException | IndexOutOfBoundsException e) {
      // A truncated prefix/body is unsupported; no contract is published.
      return null;
    }
  }

  /**
   * TryAllocate followed by GenerateSharedStub. Validate both paths, including
   * the same THR top slot and tagged result. No class ID or Thread offset is
   * assumed. The combined Mint model kills x1 as well as returning x0: the
   * allocation fast path uses x1 even though the slow path restores it.
   */
  private static Address allocationSlowPath(Program program, Address entry,
      ghidra.app.util.PseudoDisassembler decoder, TaskMonitor monitor)
      throws ghidra.program.model.lang.InsufficientBytesException,
             ghidra.program.model.lang.UnknownInstructionException,
             ghidra.program.model.lang.UnknownContextException, CancelledException {
    var code = new ArrayList<Instruction>();
    var block = program.getMemory().getBlock(entry);
    Address cursor = entry;
    for (int count = 0; count < 20 && block != null && block.contains(cursor); count++) {
      monitor.checkCancelled();
      var instruction = decoder.disassemble(cursor);
      if (instruction == null) {
        return null;
      }
      code.add(instruction);
      if (mnemonic(instruction, "ret")) {
        break;
      }
      cursor = cursor.add(instruction.getLength());
    }
    if (code.size() < 9 || !returnsToLr(program, code.getLast())) {
      return null;
    }
    var load = code.get(0);
    var advance = code.get(1);
    // Older TryAllocate keeps x0 untagged until after the header store,
    // advances top in x1 and uses TMP for the limit/header. Newer code
    // advances x0 itself, then subtracts size - tag before initialization.
    boolean untagged = registerOperand(advance, 0, program, "x1");
    String limit = untagged ? "x16" : "x1";
    String top = untagged ? "x1" : "x0";
    String tags = untagged ? "x16" : "x1";
    if (!mnemonic(load, "ldp") || !registerOperand(load, 0, program, "x0")
        || !registerOperand(load, 1, program, limit)
        || !program.getRegister("THR").equals(memoryBase(load, 2))
        || !mnemonic(advance, "add") || !registerOperand(advance, 0, program, top)
        || !registerOperand(advance, 1, program, "x0")
        || advance.getOpObjects(2).length != 1
        || !(advance.getOpObjects(2)[0] instanceof Scalar sizeValue)) {
      return null;
    }
    long size = sizeValue.getSignedValue();
    if (size <= 0 || size % 8 != 0) return null;
    var compare = code.get(2);
    var branch = code.get(3);
    Address slow = code.getLast().getAddress().add(4);
    if (!mnemonic(compare, "cmp") || !registerOperand(compare, 0, program, limit)
        || !registerOperand(compare, 1, program, top) || !mnemonic(branch, "b.ls")
        || branch.getFlows().length != 1 || !slow.equals(branch.getFlows()[0])
        || !block.contains(slow)) {
      return null;
    }
    var store = code.get(4);
    if (!mnemonic(store, "str") || !registerOperand(store, 0, program, top)
        || !program.getRegister("THR").equals(memoryBase(store, 1))
        || !java.util.Objects.equals(displacement(load, 2), displacement(store, 1))) {
      return null;
    }
    for (var instruction : List.of(load, store)) {
      if (writesRegister(instruction, program.getRegister("THR"))) {
        return null;
      }
    }
    int index = 5;
    if (!untagged && !Long.valueOf(size - 1).equals(
        immediateArithmetic(program, code.get(index++), "sub", "x0"))) {
      return null;
    }
    // Header construction can use one or several MOV/MOVK immediates; the
    // particular tag word belongs to the object layout, not the ABI proof.
    if (!mnemonic(code.get(index), "mov")) {
      return null;
    }
    while (index < code.size()
        && (mnemonic(code.get(index), "mov") || mnemonic(code.get(index), "movk"))) {
      var instruction = code.get(index++);
      if (!registerOperand(instruction, 0, program, tags) || instruction.getOpObjects(1).length != 1
          || !(instruction.getOpObjects(1)[0] instanceof Scalar)) {
        return null;
      }
    }
    var header = code.get(index++);
    if (!(mnemonic(header, "str") || mnemonic(header, "stur"))
        || !registerOperand(header, 0, program, tags)
        || !program.getRegister("x0").equals(memoryBase(header, 1))
        || writesRegister(header, program.getRegister("x0"))
        || !Long.valueOf(untagged ? 0 : -1).equals(displacement(header, 1))) {
      return null;
    }
    if (mnemonic(code.get(index), "dmb")) {
      index++;
    }
    if (untagged && !Long.valueOf(1).equals(
        immediateArithmetic(program, code.get(index++), "add", "x0"))) {
      return null;
    }
    return index + 1 == code.size() ? slow : null;
  }

  private static Long immediateArithmetic(
      Program program, Instruction instruction, String operation, String register) {
    if (!mnemonic(instruction, operation) || !registerOperand(instruction, 0, program, register)
        || !registerOperand(instruction, 1, program, register)
        || instruction.getOpObjects(2).length != 1
        || !(instruction.getOpObjects(2)[0] instanceof Scalar scalar)) {
      return null;
    }
    return scalar.getSignedValue();
  }

  /** SDK large offsets and release stores materialize their address in TMP2. */
  private static Register pointerStoreBase(
      Program program, Instruction instruction, Register object) {
    Register base = memoryBase(instruction, 1);
    if (mnemonic(instruction, "stlr") && program.getRegister("TMP2").equals(base)) {
      var address = instruction.getPrevious();
      if (!contiguous(address, instruction) || hasIncoming(program, instruction)
          || !mnemonic(address, "add") || !registerOperand(address, 0, program, "x17")
          || !object.equals(address.getRegister(1)) || address.getOpObjects(2).length != 1
          || !(address.getOpObjects(2)[0] instanceof Scalar)) {
        return null;
      }
      return object;
    }
    if (base != null || !isStore(instruction)) {
      return base;
    }
    var registers = new ArrayList<Register>();
    for (var operand : instruction.getOpObjects(1)) {
      if (operand instanceof Register register) {
        registers.add(register);
      }
    }
    return registers.size() == 2 && program.getRegister("TMP2").equals(registers.get(1))
        ? registers.getFirst()
        : null;
  }

  private static DartStubContracts.Fixed sharedBody(Program program, Address entry, TaskMonitor monitor)
      throws CancelledException {
    var block = program.getMemory().getBlock(entry);
    if (block == null || !block.isExecute() || !block.isInitialized()) {
      return null;
    }
    var body = new ArrayList<Instruction>();
    var decoder = new ghidra.app.util.PseudoDisassembler(program);
    Address address = entry;
    try {
      for (int count = 0; count < 128 && block.contains(address); count++) {
        monitor.checkCancelled();
        var instruction = decoder.disassemble(address);
        if (instruction == null
            || instruction.getFlowType().isJump() && !mnemonic(instruction, "ret")
                && !mnemonic(instruction, "brk")) {
          return null;
        }
        if (mnemonic(instruction, "brk")) {
          body.add(instruction);
          break;
        }
        for (var op : instruction.getPcode()) {
          if (DartPcodeInjectLibrary.isPoolIdentity(program, op)) continue;
          if (op.getOpcode() == PcodeOp.CALLOTHER) {
            return null;
          }
        }
        body.add(instruction);
        if (instruction.getFlowType().isTerminal()) {
          break;
        }
        address = address.add(instruction.getLength());
      }
    } catch (ghidra.program.model.lang.InsufficientBytesException
        | ghidra.program.model.lang.UnknownInstructionException
        | ghidra.program.model.lang.UnknownContextException e) {
      return null;
    }
    if (body.isEmpty() || !(returnsToLr(program, body.getLast())
        || mnemonic(body.getLast(), "brk"))) {
      return null;
    }
    int index = 0;
    if (!stackSave(program, body.get(index++), List.of(program.getRegister("LR")), true)) {
      return null;
    }
    var saves = new ArrayList<Save>();
    var saved = new java.util.HashSet<Register>();
    int bytes = 0;
    while (index < body.size()) {
      var instruction = body.get(index);
      // Older PushRegisters emits individual Q saves; odd CPU sets also
      // have a single leftover save. Newer SDKs pair the Q registers.
      // Keep the same exact saved set, writeback and inverse-restore proof.
      var first = instruction.getRegister(0);
      List<Register> registers;
      if (mnemonic(instruction, "str") && first != null
          && (first.getNumBytes() == 8 || first.getNumBytes() == 16)) {
        registers = List.of(first);
      } else if (mnemonic(instruction, "stp")) {
        var second = instruction.getRegister(1);
        if (first == null || second == null) return null;
        registers = List.of(first, second);
      } else {
        break;
      }
      if (!stackSave(program, instruction, registers, true)) {
        return null;
      }
      for (var register : registers) {
        if (!saved.add(register)) {
          return null;
        }
      }
      int size = registers.stream().mapToInt(Register::getNumBytes).sum();
      saves.add(new Save(registers, size));
      bytes += size;
      index++;
    }
    var expected = new java.util.HashSet<Register>();
    for (int register : AVAILABLE) {
      expected.add(program.getRegister("x" + register));
    }
    // The separate-heap-base compiler model reserves x23. Its odd CPU set
    // also accounts for the SDK's final single-register push/pop.
    expected.remove(ghidart.target.DartTarget.heapBase(program));
    boolean fpu = saved.contains(program.getRegister("q0"));
    if (fpu) {
      for (int register = 0; register < 32; register ++) {
        expected.add(program.getRegister("q" + register));
      }
    }
    if (!saved.equals(expected) || body.size() - index < 8) {
      return null;
    }
    if (DartRuntimeCalls.threadLoad(program, List.of(body.get(index++)), "x24") == null) {
      return null;
    }
    var frame = List.of(program.getRegister("FP"), program.getRegister("LR"));
    if (!stackSave(program, body.get(index++), frame, true)
        || !DartRuntimeCalls.copy(program, body.get(index++), "x29", "x15")) {
      return null;
    }
    boolean result = stackSave(program, body.get(index), List.of(program.getRegister("NULL")), true);
    if (result) {
      index++;
    }
    if (DartRuntimeCalls.threadLoad(program, List.of(body.get(index++)), "x5") == null
        || !zero(program, body.get(index++), "x4")) {
      return null;
    }
    var load = body.get(index++);
    var call = body.get(index++);
    if (!call.getFlowType().isCall() || !call.getFlowType().isComputed()
        || DartRuntimeCalls.threadLoad(program, List.of(load, call), "pc") == null) {
      return null;
    }
    // GenerateSharedStub's allow_return=false arm: saved registers are GC
    // roots, not Dart arguments. Reuse the zero-input model only after the
    // same full save/frame/zero-argc/runtime-call proof as returning guards.
    // No-return control flow itself is established independently by the CFG.
    if (!result && index + 1 == body.size() && mnemonic(body.get(index), "brk")) {
      return fixed(Role.NULL_ERROR);
    }
    // Returning helpers must still have the result transfer (when present),
    // frame teardown, inverse register restores, LR pop and RET.
    int remaining = (result ? 2 : 0) + 2 + saves.size() + 2;
    if (body.size() - index != remaining) return null;
    if (result) {
      if (!stackSave(program, body.get(index++), List.of(program.getRegister("x0")), false)) {
        return null;
      }
      var store = body.get(index++);
      // Locate saved x0 from the actual prefix order. FP is 16 bytes below it.
      int consumed = 0;
      Long resultOffset = null;
      for (var save : saves) {
        consumed += save.bytes();
        for (int i = 0; i < save.registers().size(); i++) {
          if (save.registers().get(i).equals(program.getRegister("x0"))) {
            resultOffset = (long) bytes - consumed + i * 8 + 16;
          }
        }
      }
      if (!mnemonic(store, "str") || !registerOperand(store, 0, program, "x0")
          || !program.getRegister("FP").equals(memoryBase(store, 1))
          || !java.util.Objects.equals(resultOffset, displacement(store, 1))) {
        return null;
      }
    }
    if (!DartRuntimeCalls.copy(program, body.get(index++), "x15", "x29")
        || !stackSave(program, body.get(index++), frame, false)) {
      return null;
    }
    for (int i = saves.size() - 1; i >= 0; i--) {
      if (index >= body.size()
          || !stackSave(program, body.get(index++), saves.get(i).registers(), false)) {
        return null;
      }
    }
    if (index + 2 != body.size() || !stackChange(program, body.get(index++), 8)) {
      return null;
    }
    if (result) return fixed(fpu ? Role.MINT_FPU : Role.MINT);
    return fixed(fpu ? Role.GUARD_FPU : Role.GUARD);
  }

  private static boolean writesRegister(Instruction instruction, Register register) {
    for (var operation : instruction.getPcode()) {
      var output = operation.getOutput();
      if (output != null && output.getAddress().equals(register.getAddress())) {
        return true;
      }
    }
    return false;
  }

  private static boolean returnsToLr(Program program, Instruction instruction) {
    // The official decoder omits the implicit x30 operand of the usual RET.
    return mnemonic(instruction, "ret")
        && (instruction.getNumOperands() == 0 || registerOperand(instruction, 0, program, "x30"));
  }

  /** Structurally prove ARM64 THR slot roles from machine code alone. */
  public static String proveThreadRole(Instruction ins, long offset) {
    if (ins == null || offset < 0) return null;
    var program = ins.getProgram();
    if (mnemonic(ins, "ldp")) {
      return proveArm64BumpPair(program, ins, offset);
    }
    if (!mnemonic(ins, "ldr")) return null;
    var dst = ins.getRegister(0);
    if (dst == null) return null;
    var next = ins.getNext();
    if (program.getRegister("LR").equals(dst) && mnemonic(next, "blr")
        && next.getAddress().equals(ins.getFallThrough())
        && program.getRegister("LR").equals(next.getRegister(0))) {
      if (isArm64StackOverflowLoad(program, ins, next)) return "stack_overflow_stub";
      if (isArm64WriteBarrierWrapperLoad(program, ins, next)) return "write_barrier_entry";
    }
    if (dst.getMinimumByteSize() == 8 && mnemonic(next, "cmp")
        && next.getAddress().equals(ins.getFallThrough())
        && registerOperand(next, 0, program, "x15") && dst.equals(next.getRegister(1))) {
      var branch = next.getNext();
      if (mnemonic(branch, "b.ls") && branch.getAddress().equals(next.getFallThrough())) {
        return "stack_limit";
      }
    }
    if (isSentinelLoad(program, ins)) {
      return "sentinel";
    }
    if (dst.getMinimumByteSize() == 8 && next != null && next.getAddress().equals(ins.getFallThrough())) {
      // Static field table load: ldr table, [THR, #off]; (optional add hi); ldr val, [table, #disp];
      // (optional spill); ldr tmp, [THR, #sentinel]; cmp val, tmp; ...
      var load = next;
      Register base = dst;
      if (mnemonic(load, "add") && load.getRegister(0) != null
          && dst.equals(load.getRegister(1)) && load.getScalar(2) != null) {
        base = load.getRegister(0);
        load = load.getNext();
      }
      if (mnemonic(load, "ldr") && base.equals(memoryBase(load, 1)) && load.getRegister(0) != null) {
        var valBase = load.getRegister(0).getBaseRegister();
        var check = load.getNext();
        if (check != null && check.getAddress().equals(load.getFallThrough())
            && (mnemonic(check, "stur") || mnemonic(check, "str"))
            && check.getRegister(0) != null
            && valBase.equals(check.getRegister(0).getBaseRegister())) {
          check = check.getNext();
        }
        if (check != null && mnemonic(check, "ldr")
            && program.getRegister("THR").equals(memoryBase(check, 1))
            && isSentinelLoad(program, check)) {
          return "field_table_values";
        }
      }
    }
    return null;
  }

  private static boolean isArm64StackOverflowLoad(Program program, Instruction ldr, Instruction blr) {
    var slow = slowFromIndirectCall(program, blr, null);
    if (slow == null || slow.ldrLr() == null || !slow.ldrLr().getAddress().equals(ldr.getAddress())) {
      return false;
    }
    var refs = program.getReferenceManager().getReferencesTo(slow.entry().getAddress());
    if (!refs.hasNext() || slow.entry().getFallFrom() != null) return false;
    var listing = program.getListing();
    var branch = listing.getInstructionAt(refs.next().getFromAddress());
    if (refs.hasNext() || !mnemonic(branch, "b.ls")
        || !slow.resume().equals(branch.getFallThrough())) return false;
    var cmp = branch.getPrevious();
    var limLoad = cmp == null ? null : cmp.getPrevious();
    if (!contiguous(limLoad, cmp, branch) || !mnemonic(cmp, "cmp")
        || !registerOperand(cmp, 0, program, "x15")) return false;
    var lim = cmp.getRegister(1);
    return lim != null && lim.equals(limLoad.getRegister(0))
        && DartRuntimeCalls.threadLoad(program, List.of(limLoad), lim.getName()) != null;
  }

  private static boolean isArm64WriteBarrierWrapperLoad(Program program, Instruction ldr, Instruction blr) {
    var lr = program.getRegister("LR");
    var mov = ldr.getPrevious();
    if (!contiguous(mov, ldr, blr) || !mnemonic(mov, "mov")) return false;
    Register obj = mov.getRegister(0);
    Register src = mov.getRegister(1);
    if (obj == null || src == null || obj.getMinimumByteSize() != 8 || src.getMinimumByteSize() != 8) {
      return false;
    }
    var save1 = mov.getPrevious();
    if (save1 == null || !contiguous(save1, mov)) return false;
    boolean paired;
    if (stackSave(program, save1, List.of(obj), true)) {
      var save0 = save1.getPrevious();
      if (!contiguous(save0, save1) || !stackSave(program, save0, List.of(lr), true)) return false;
      paired = false;
    } else if (stackSave(program, save1, List.of(obj, lr), true)) {
      paired = true;
    } else {
      return false;
    }
    var rest0 = blr.getNext();
    if (paired) {
      var ret = rest0 == null ? null : rest0.getNext();
      return contiguous(blr, rest0, ret)
          && stackSave(program, rest0, List.of(obj, lr), false) && returnsToLr(program, ret);
    }
    var rest1 = rest0 == null ? null : rest0.getNext();
    var ret = rest1 == null ? null : rest1.getNext();
    return contiguous(blr, rest0, rest1, ret)
        && stackSave(program, rest0, List.of(obj), false)
        && stackSave(program, rest1, List.of(lr), false)
        && returnsToLr(program, ret);
  }

  private static String proveArm64BumpPair(Program program, Instruction ldp, long offset) {
    if (!program.getRegister("THR").equals(memoryBase(ldp, 2))) return null;
    Long baseOff = displacement(ldp, 2);
    if (baseOff == null || baseOff < 0 || (offset != baseOff && offset != baseOff + 8)) return null;
    Register top = ldp.getRegister(0);
    Register limit = ldp.getRegister(1);
    if (top == null || limit == null || top.getMinimumByteSize() != 8 || limit.getMinimumByteSize() != 8) {
      return null;
    }
    var adv = ldp.getNext();
    var cmp = adv == null ? null : adv.getNext();
    var br = cmp == null ? null : cmp.getNext();
    var store = br == null ? null : br.getNext();
    if (!contiguous(ldp, adv, cmp, br, store)) return null;
    if (!mnemonic(adv, "add") || adv.getRegister(0) == null || !top.equals(adv.getRegister(1))) return null;
    Register next = adv.getRegister(0);
    if (!mnemonic(cmp, "cmp") || !limit.equals(cmp.getRegister(0)) || !next.equals(cmp.getRegister(1))) {
      return null;
    }
    if (!mnemonic(br, "b.ls") || !mnemonic(store, "str") || !next.equals(store.getRegister(0))
        || !program.getRegister("THR").equals(memoryBase(store, 1))
        || !baseOff.equals(displacement(store, 1))) return null;
    return offset == baseOff ? "top" : "end";
  }

  private static boolean isSentinelLoad(Program program, Instruction ldr) {
    if (!mnemonic(ldr, "ldr")) return false;
    var tmp = ldr.getRegister(0);
    if (tmp == null) return false;
    var tmpBase = tmp.getBaseRegister();
    var cmp = ldr.getNext();
    if (!mnemonic(cmp, "cmp") || !cmp.getAddress().equals(ldr.getFallThrough())) return false;
    var cmp0 = cmp.getRegister(0);
    var cmp1 = cmp.getRegister(1);
    if (!((cmp1 != null && tmpBase.equals(cmp1.getBaseRegister()))
        || (cmp0 != null && tmpBase.equals(cmp0.getBaseRegister())))) return false;
    var branch = cmp.getNext();
    if (branch == null || !branch.getAddress().equals(cmp.getFallThrough())) return false;
    var listing = program.getListing();
    Instruction slow = null;
    if (mnemonic(branch, "b.ne") && branch.getFallThrough() != null) {
      slow = listing.getInstructionAt(branch.getFallThrough());
    } else if (mnemonic(branch, "b.eq") && branch.getFlows().length == 1) {
      slow = listing.getInstructionAt(branch.getFlows()[0]);
    }
    if (slow == null) return false;
    var pp = program.getRegister("PP");
    Register ppBase = pp;
    var fieldLoad = slow;
    if (mnemonic(fieldLoad, "add") && fieldLoad.getRegister(0) != null
        && pp.equals(fieldLoad.getRegister(1)) && fieldLoad.getScalar(2) != null) {
      ppBase = fieldLoad.getRegister(0);
      fieldLoad = fieldLoad.getNext();
    }
    if (!mnemonic(fieldLoad, "ldr") || !ppBase.equals(memoryBase(fieldLoad, 1))
        || fieldLoad.getFallThrough() == null) return false;
    var fieldReg = fieldLoad.getRegister(0);
    if (fieldReg == null) return false;
    String regName = fieldReg.getBaseRegister().getName();
    var call = listing.getInstructionAt(fieldLoad.getFallThrough());
    if (!mnemonic(call, "bl") || call.getFlows().length != 1) return false;
    if (regName.equals("x9")) return true;
    if (regName.equals("x2") || regName.equals("x0")) {
      return readsIncomingReg(program, call.getFlows()[0], regName);
    }
    return false;
  }

  private static boolean readsIncomingReg(Program program, Address entry, String expected) {
    var written = new HashSet<String>();
    var ins = program.getListing().getInstructionAt(entry);
    for (int i = 0; i < 16 && ins != null; i++) {
      if (ins.getFlowType().isCall() || ins.getFlowType().isJump() || ins.getFlowType().isTerminal()) break;
      for (var input : ins.getInputObjects()) {
        if (input instanceof Register reg
            && expected.equals(reg.getBaseRegister().getName())
            && !written.contains(expected)) {
          return true;
        }
      }
      for (var output : ins.getResultObjects()) {
        if (output instanceof Register reg) written.add(reg.getBaseRegister().getName());
      }
      if (ins.getFallThrough() == null) break;
      ins = program.getListing().getInstructionAt(ins.getFallThrough());
    }
    return false;
  }

  private static boolean mnemonic(Instruction instruction, String name) {
    return instruction != null && instruction.getMnemonicString().equalsIgnoreCase(name);
  }

  private static boolean registerOperand(
      Instruction instruction, int operand, Program program, String register) {
    var actual = instruction == null ? null : instruction.getRegister(operand);
    return actual != null
        && actual.getBaseRegister().equals(program.getRegister(register).getBaseRegister());
  }

  private static boolean sameRegister(Instruction left, int a, Instruction right, int b) {
    var register = memoryBase(left, a);
    var other = memoryBase(right, b);
    return register != null && other != null
        && register.getBaseRegister().equals(other.getBaseRegister());
  }

  private static Register memoryBase(Instruction instruction, int operand) {
    if (instruction == null || operand >= instruction.getNumOperands()) {
      return null;
    }
    Register base = null;
    for (var object : instruction.getOpObjects(operand)) {
      if (object instanceof Register register) {
        if (base != null) {
          return null;
        }
        base = register;
      }
    }
    return base;
  }

  private static Long displacement(Instruction instruction, int operand) {
    if (instruction == null) {
      return null;
    }
    Long value = 0L;
    for (var object : instruction.getOpObjects(operand)) {
      if (object instanceof Scalar scalar) {
        value = scalar.getSignedValue();
      }
    }
    return value;
  }

  private static Register tagBase(Instruction instruction) {
    if (!mnemonic(instruction, "ldurb") && !mnemonic(instruction, "ldrb")) {
      return null;
    }
    return Long.valueOf(-1).equals(displacement(instruction, 1)) ? memoryBase(instruction, 1)
                                                                 : null;
  }

  private static boolean isStore(Instruction instruction) {
    return mnemonic(instruction, "str") || mnemonic(instruction, "stur")
        || mnemonic(instruction, "stlr");
  }

  /**
   * With a separate barrier mask, BARRIER_MASK was the complete x28 value;
   * newer code uses its upper word in packed HEAP_BITS. Accept these actual
   * arithmetic forms independently of SDK metadata, not arbitrary shifts.
   */
  private static boolean barrierMask(Instruction test, Register mask) {
    if (rightShift(test, mask, 32)) return true;
    for (var op : test.getPcode()) {
      if (op.getOpcode() != PcodeOp.INT_AND) continue;
      for (var input : op.getInputs()) {
        if (input.isRegister() && input.getSize() == 8
            && input.getAddress().equals(mask.getAddress())) return true;
      }
    }
    return false;
  }

  private static boolean rightShift(Instruction instruction, Register register, long amount) {
    if (instruction == null) {
      return false;
    }
    for (var op : instruction.getPcode()) {
      if (op.getOpcode() == PcodeOp.INT_RIGHT && op.getInput(0).isRegister()
          && op.getInput(0).getAddress().equals(register.getAddress())
          && op.getInput(1).isConstant() && op.getInput(1).getOffset() == amount) {
        return true;
      }
    }
    return false;
  }

  private static boolean hasIncoming(Program program, Instruction instruction) {
    var refs = program.getReferenceManager().getReferencesTo(instruction.getAddress());
    while (refs.hasNext()) {
      if (refs.next().getReferenceType().isFlow()) {
        return true;
      }
    }
    return false;
  }

  private static boolean zero(Program program, Instruction instruction, String register) {
    var ops = instruction.getPcode();
    return ops.length == 1 && ops[0].getOpcode() == PcodeOp.COPY
        && ops[0].getOutput().getAddress().equals(program.getRegister(register).getAddress())
        && ops[0].getInput(0).isConstant() && ops[0].getInput(0).getOffset() == 0;
  }

  private static boolean stackSave(
      Program program, Instruction instruction, List<Register> registers, boolean push) {
    if (instruction == null || registers.stream().anyMatch(java.util.Objects::isNull)) {
      return false;
    }
    String name = registers.size() == 2 ? (push ? "stp" : "ldp") : (push ? "str" : "ldr");
    if (!mnemonic(instruction, name)) {
      return false;
    }
    int bytes = 0;
    for (int i = 0; i < registers.size(); i++) {
      if (!registers.get(i).equals(instruction.getRegister(i))) {
        return false;
      }
      bytes += registers.get(i).getNumBytes();
    }
    if (!program.getRegister("VMSP").equals(memoryBase(instruction, registers.size()))) {
      return false;
    }
    return stackChange(program, instruction, push ? -bytes : bytes, registers, push);
  }

  private static boolean contiguous(Instruction... instructions) {
    for (int i = 0; i < instructions.length; i++) {
      if (instructions[i] == null) {
        return false;
      }
      if (i > 0 && !instructions[i].getAddress().equals(instructions[i - 1].getFallThrough())) {
        return false;
      }
    }
    return true;
  }

  /**
   * Interpret only the instruction's constant VMSP writeback. The official
   * p-code already distinguishes pre/post-index addressing and subregisters.
   */
  private static boolean stackChange(Program program, Instruction instruction, long expected) {
    return mnemonic(instruction, "add") && registerOperand(instruction, 0, program, "x15")
        && registerOperand(instruction, 1, program, "x15")
        && stackChange(program, instruction, expected, List.of(), false);
  }

  private static boolean stackChange(Program program, Instruction instruction, long expected,
      List<Register> registers, boolean push) {
    if (instruction == null) {
      return false;
    }
    var stack = program.getRegister("VMSP");
    var values = new java.util.HashMap<ghidra.program.model.pcode.Varnode, Long>();
    var root = new ghidra.program.model.pcode.Varnode(stack.getAddress(), 8);
    values.put(root, 0L);
    var sources =
        new java.util
            .HashMap<ghidra.program.model.pcode.Varnode, ghidra.program.model.pcode.Varnode>();
    boolean written = false;
    int accesses = 0;
    long offset = push ? expected : 0;
    for (var op : instruction.getPcode()) {
      if (DartPcodeInjectLibrary.isPoolIdentity(program, op)) {
        continue;
      }
      if (op.getOpcode() == PcodeOp.STORE || op.getOpcode() == PcodeOp.LOAD) {
        if (accesses >= registers.size() || push != (op.getOpcode() == PcodeOp.STORE)
            || !Long.valueOf(offset).equals(values.get(op.getInput(1)))) {
          return false;
        }
        var register = registers.get(accesses++);
        var data = push ? op.getInput(2) : op.getOutput();
        if (data.getSize() != register.getNumBytes()) {
          return false;
        }
        // STORE must save the named register, not an unrelated value. LOAD
        // destinations may be decoder temporaries before their final COPY.
        if (push && !sources.getOrDefault(data, data).getAddress().equals(register.getAddress())) {
          return false;
        }
        offset += data.getSize();
      }
      var output = op.getOutput();
      if (output == null) {
        continue;
      }
      if (op.getOpcode() == PcodeOp.COPY) {
        sources.put(output, sources.getOrDefault(op.getInput(0), op.getInput(0)));
      } else {
        sources.remove(output);
      }
      Long value = null;
      if (op.getOpcode() == PcodeOp.COPY) {
        value = constantOrOffset(values, op.getInput(0));
      }
      if (op.getOpcode() == PcodeOp.INT_ADD) {
        Long base = constantOrOffset(values, op.getInput(0));
        Long delta = constantOrOffset(values, op.getInput(1));
        if (base != null && delta != null) {
          value = base + delta;
        }
      }
      values.put(output, value);
      written |= output.equals(root);
    }
    return written && accesses == registers.size()
        && Long.valueOf(expected).equals(values.get(root));
  }

  /** Decode GenerateWriteBarrierWrappersStub on ARM64: consecutive mini-stubs
   * saving LR and objectReg onto VMSP, moving srcReg into objectReg, calling
   * [THR + off] via LR, restoring objectReg and LR, and returning.
   */
  static List<DartStubContracts.WrapperEntry> writeBarrierWrappers(
      Program program, Address start, Address end) {
    return writeBarrierWrappers(program, start, end, 2);
  }

  static String writeBarrierWrapperRegister(Program program, Function function) {
    if (function == null || function.getBody() == null
        || function.getBody().getNumAddressRanges() != 1) return null;
    var entries = writeBarrierWrappers(program,
        function.getBody().getMinAddress(), function.getBody().getMaxAddress(), 1);
    return entries.size() == 1 ? entries.getFirst().register() : null;
  }

  private static List<DartStubContracts.WrapperEntry> writeBarrierWrappers(
      Program program, Address start, Address end, int minEntries) {
    var block = program.getMemory().getBlock(start);
    if (block == null || !block.isExecute() || !block.isInitialized()
        || !block.contains(end) || end.subtract(start) > 4096) {
      return List.of();
    }
    var decoder = new ghidra.app.util.PseudoDisassembler(program);
    var lr = program.getRegister("LR");
    var entries = new ArrayList<DartStubContracts.WrapperEntry>();
    var seenRegs = new HashSet<String>();
    Register sharedObj = null;
    long sharedOff = -1;
    Address cur = start;
    try {
      while (cur.compareTo(end) <= 0) {
        var i0 = decoder.disassemble(cur);
        if (i0 == null) return List.of();
        if (isArm64Padding(i0)) {
          cur = cur.add(i0.getLength());
          while (cur.compareTo(end) <= 0) {
            var pad = decoder.disassemble(cur);
            if (pad == null || !isArm64Padding(pad)) return List.of();
            cur = cur.add(pad.getLength());
          }
          break;
        }
        // Variant A (8 insns): str LR,[VMSP,#-8]!; str obj,[VMSP,#-8]!; mov obj,src;
        //   ldr LR,[THR,#off]; blr LR; ldr obj,[VMSP],#8; ldr LR,[VMSP],#8; ret
        // Variant B (6 insns): stp obj,LR,[VMSP,#-16]!; mov obj,src;
        //   ldr LR,[THR,#off]; blr LR; ldp obj,LR,[VMSP],#16; ret
        Register obj;
        boolean paired;
        Instruction mov;
        if (stackSave(program, i0, List.of(lr), true)) {
          var i1 = nextArm64(decoder, i0, end);
          obj = i1 == null ? null : i1.getRegister(0);
          if (obj == null || obj.getMinimumByteSize() != 8
              || !stackSave(program, i1, List.of(obj), true)) return List.of();
          paired = false;
          mov = nextArm64(decoder, i1, end);
        } else if (mnemonic(i0, "stp")) {
          obj = i0.getRegister(0);
          if (obj == null || obj.getMinimumByteSize() != 8
              || !stackSave(program, i0, List.of(obj, lr), true)) return List.of();
          paired = true;
          mov = nextArm64(decoder, i0, end);
        } else {
          return List.of();
        }
        if (mov == null || !mnemonic(mov, "mov") || !obj.equals(mov.getRegister(0))) return List.of();
        Register src = mov.getRegister(1);
        if (src == null || src.getMinimumByteSize() != 8) return List.of();
        var ldr = nextArm64(decoder, mov, end);
        Long off = ldr == null ? null : DartRuntimeCalls.threadLoad(program, List.of(ldr), "x30");
        if (off == null || off < 0) return List.of();
        var blr = nextArm64(decoder, ldr, end);
        if (blr == null || !mnemonic(blr, "blr") || !lr.equals(blr.getRegister(0))) return List.of();
        Instruction ret;
        if (paired) {
          var ldp = nextArm64(decoder, blr, end);
          if (ldp == null || !stackSave(program, ldp, List.of(obj, lr), false)) return List.of();
          ret = nextArm64(decoder, ldp, end);
        } else {
          var popObj = nextArm64(decoder, blr, end);
          if (popObj == null || !stackSave(program, popObj, List.of(obj), false)) return List.of();
          var popLr = nextArm64(decoder, popObj, end);
          if (popLr == null || !stackSave(program, popLr, List.of(lr), false)) return List.of();
          ret = nextArm64(decoder, popLr, end);
        }
        if (ret == null || !returnsToLr(program, ret)) return List.of();
        if (sharedObj == null) {
          sharedObj = obj;
          sharedOff = off;
        } else if (!sharedObj.equals(obj) || sharedOff != off) {
          return List.of();
        }
        if (!seenRegs.add(src.getName())) return List.of();
        Address entryEnd = ret.getMaxAddress();
        if (entryEnd.compareTo(end) > 0) return List.of();
        entries.add(new DartStubContracts.WrapperEntry(cur, entryEnd, src.getName(), off));
        cur = entryEnd.add(1);
      }
    } catch (ghidra.program.model.lang.InsufficientBytesException
        | ghidra.program.model.lang.UnknownInstructionException
        | ghidra.program.model.lang.UnknownContextException e) {
      return List.of();
    }
    return entries.size() >= minEntries ? List.copyOf(entries) : List.of();
  }

  private static Instruction nextArm64(ghidra.app.util.PseudoDisassembler decoder,
      Instruction prev, Address end)
      throws ghidra.program.model.lang.InsufficientBytesException,
             ghidra.program.model.lang.UnknownInstructionException,
             ghidra.program.model.lang.UnknownContextException {
    if (prev == null) return null;
    Address next = prev.getMaxAddress().add(1);
    return next.compareTo(end) > 0 ? null : decoder.disassemble(next);
  }

  private static boolean isArm64Padding(Instruction ins) {
    return mnemonic(ins, "nop") || mnemonic(ins, "udf") || mnemonic(ins, "brk");
  }

  private static Long constantOrOffset(
      java.util.Map<ghidra.program.model.pcode.Varnode, Long> values,
      ghidra.program.model.pcode.Varnode node) {
    return node.isConstant() ? Long.valueOf(node.getOffset()) : values.get(node);
  }
}
