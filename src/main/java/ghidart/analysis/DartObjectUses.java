package ghidart.analysis;

import ghidart.analysis.DartObjectIndex.Receiver;
import ghidart.analysis.DartValueAnalyzer.ObjectUse;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerTypedef;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Selected-function object provenance, without inventing a native heap image.
 *
 * <p>Seeds come from validated pool instance identities, Class allocation
 * stubs, and proved method receiver physical entry storage. An SSA value carries
 * one known implementation layout or a bounded set of candidate layouts. Only
 * copies, constant address arithmetic and unanimous merges preserve that fact.
 * Field relationships denote retained declarations, never physical heap storage.
 * Physical ABI storage stays unchanged. Whole SSA locals, proved receivers and
 * returns of one full-width tagged Class may use native shifted-pointer types.
 * Compressed values remain integers; no runtime heap address is fabricated.
 */
final class DartObjectUses {
  record Result(List<ObjectUse> uses, Map<Varnode, String> names, Map<Varnode, DataType> types) {}
  // displacement is relative to the untagged object base. Runtime object values
  // carry kHeapObjectTag=1; adding an encoded field displacement removes it.
  private record ObjectValue(Address type, Set<Address> candidates, long displacement, Address instance,
      boolean compressed) {
    ObjectValue(Address type, Set<Address> candidates, long displacement, Address instance) {
      this(type, candidates, displacement, instance, false);
    }
    @SuppressWarnings("unused")
    ObjectValue(Address type, long displacement) {
      this(type, type == null ? Set.of() : Set.of(type), displacement, null);
    }
    ObjectValue(Address type, long displacement, Address instance) {
      this(type, type == null ? Set.of() : Set.of(type), displacement, instance);
    }
    @SuppressWarnings("unused")
    ObjectValue(Set<Address> candidates, long displacement) {
      this(candidates.size() == 1 ? candidates.iterator().next() : null, candidates, displacement, null);
    }
  }

  private static final ObjectValue CYCLE = new ObjectValue(null, Set.of(), 0, null);
  private static final class Values extends IdentityHashMap<Varnode, ObjectValue> {
    boolean cyclic;
    int remaining = 100_000;
  }

  private final Program program;
  private final DartObjectIndex index;

  DartObjectUses(Program program, DartObjectIndex index) {
    this.program = program;
    this.index = index;
  }

  /** Match a complete recovered physical prototype to a required-argument entry.
   * ARM64 Dart register arguments start at x1, not the result register x0.
   * Stack-only entries reverse logical arguments; this is the highest slot.
   * The independent x4 arguments descriptor is not a positional slot. Missing
   * inputs, optional stack copies and user/imported prototypes remain unknown.
   * The owner proves an implementation layout, not exact runtime subtype.
   */
  private Address receiverStorage(Function function, Receiver receiver) {
    if (receiver == null || receiver.parameters() < 1
        || function.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS)) return null;
    Address register = null;
    int positional = 0;
    var stack = new HashMap<Long, Integer>();
    for (var parameter : function.getParameters()) {
      if (parameter.getSource().isHigherPriorityThan(SourceType.ANALYSIS)) return null;
      var storage = parameter.getVariableStorage().getVarnodes();
      if (storage.length != 1 || storage[0].getSize() != 8 && storage[0].getSize() != 4) return null;
      var node = storage[0];
      // ARGS_DESC_REG (x4) is a separate SDK calling-convention input,
      // not a Dart positional argument. Keep it in the physical prototype,
      // but do not let its liveness invalidate an otherwise exact receiver.
      if (node.isRegister() && node.getAddress().equals(program.getRegister("x4").getAddress())) {
        if (node.getSize() != 8) return null;
        continue;
      }
      positional++;
      if (node.isRegister()) {
        // Native recovery can expose only the used 32 bits of another input.
        // It still occupies one ARM64 argument slot. The receiver itself must
        // remain a complete tagged pointer; never promote w1 to an object.
        var reg = program.getRegister(node.getAddress(), 8);
        if (reg == null || !Set.of("x1", "x2", "x3", "x5", "x6", "x7",
            "d0", "d1", "d2", "d3", "d4", "d5").contains(reg.getName())) return null;
        if (reg.equals(program.getRegister("x1"))) {
          if (node.getSize() != 8) return null;
          register = node.getAddress();
        }
      } else if (node.getAddress().isStackAddress() && node.getOffset() >= 0) {
        stack.put(node.getOffset(), node.getSize());
      } else return null;
    }
    if (receiver.optional() > 0) {
      // SDK Function::MaxNumberOfParametersInRegisters assigns fixed arguments
      // first, so a register-CC receiver is still x1 with optional parameters.
      // Stack-only optional entries instead move by the runtime argument count;
      // a recovered highest stack slot cannot prove their receiver location.
      return !receiver.stackOnly() && register != null
              && positional >= receiver.parameters()
              && positional <= receiver.parameters() + receiver.optional()
          ? register : null;
    }
    if (positional != receiver.parameters()) return null;
    if (!receiver.stackOnly() && register != null) return register;
    if (stack.size() != receiver.parameters()) return null;
    for (int i = 0; i < receiver.parameters(); i++) if (!stack.containsKey(i * 8L)) return null;
    long receiverSlot = (receiver.parameters() - 1) * 8L;
    return stack.get(receiverSlot) == 8
        ? program.getAddressFactory().getStackSpace().getAddress(receiverSlot) : null;
  }

  /** COPY-only leaf summary, expressed as a physical formal-parameter index.
   * Arithmetic and loads invalidate an identity even when they read x0/x1.
   * Branching, gaps, calls and unknown exits are deliberately not summarized.
   */
  private int forwardedParameter(Function callee) {
    if (callee == null || callee.isExternal() || callee.hasNoReturn()
        || callee.getBody().getNumAddresses() > 64) return -1;
    var returned = callee.getReturn().getVariableStorage().getVarnodes();
    if (returned.length != 1 || returned[0].getSize() != 8) return -1;
    record Storage(Address address, int size) {}
    var origins = new HashMap<Storage, Integer>();
    for (var parameter : callee.getParameters()) {
      var storage = parameter.getVariableStorage().getVarnodes();
      if (storage.length == 1 && storage[0].getSize() == 8 && storage[0].isRegister()) {
        origins.put(new Storage(storage[0].getAddress(), 8), parameter.getOrdinal());
      }
    }
    Address next = callee.getEntryPoint();
    for (var it = program.getListing().getInstructions(callee.getBody(), true); it.hasNext();) {
      var instruction = it.next();
      if (!instruction.getAddress().equals(next) || instruction.getFlowType().isCall()
          || instruction.getFlowType().isJump()) return -1;
      for (var op : instruction.getPcode()) {
        if (op.getOpcode() == PcodeOp.RETURN) {
          if (it.hasNext() || !instruction.getMaxAddress().equals(callee.getBody().getMaxAddress())) return -1;
          return origins.getOrDefault(new Storage(returned[0].getAddress(), 8), -1);
        }
        if (op.getOpcode() == PcodeOp.CALLOTHER || op.getOpcode() == PcodeOp.BRANCH
            || op.getOpcode() == PcodeOp.CBRANCH || op.getOpcode() == PcodeOp.BRANCHIND
            || op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) return -1;
        var output = op.getOutput();
        if (output == null) continue;
        Integer origin = op.getOpcode() == PcodeOp.COPY && output.getSize() == 8
            ? origins.get(new Storage(op.getInput(0).getAddress(), op.getInput(0).getSize())) : null;
        // A partial write also destroys a prior full-register identity.
        origins.keySet().removeIf(key -> key.address().getAddressSpace().equals(output.getAddress().getAddressSpace())
            && key.address().getOffset() < output.getOffset() + output.getSize()
            && output.getOffset() < key.address().getOffset() + key.size());
        if (origin != null) origins.put(new Storage(output.getAddress(), output.getSize()), origin);
      }
      if (instruction.getFlowType().isTerminal()) return -1;
      next = instruction.getFallThrough();
    }
    return -1;
  }

  /** Carry a proved caller layout through a saved parameter-return summary.
   * Unlike the raw COPY-only leaf shortcut, this also handles framed functions
   * and unanimous branch returns. A field read is not a parameter identity and
   * cannot borrow the receiver's Class. No heap value is guessed here.
   */
  private ObjectValue returnedParameter(Function callee, PcodeOp call, HighFunction high,
      Values cache, Set<Varnode> active, int depth, TaskMonitor monitor) throws CancelledException {
    if (call.getNumInputs() != callee.getParameterCount() + 1) return null;
    var returned = DartFunctionFacts.values(program, callee).returns();
    if (returned.isEmpty()) return null;
    ObjectValue common = null;
    for (var item : returned) {
      if (item.width() != 8 || !DartFunctionFacts.contract(callee).equals(item.contract())) return null;
      var incoming = summaryParameter(item.tree(), callee, call, high, cache, active, depth, monitor);
      if (incoming == null || incoming == CYCLE || incoming.compressed || incoming.displacement != 1) return null;
      if (common == null) common = incoming;
      else if (!common.candidates.equals(incoming.candidates)) return null;
      else if (!java.util.Objects.equals(common.instance, incoming.instance))
        common = new ObjectValue(common.type, common.candidates, 1, null);
    }
    return common;
  }

  private ObjectValue summaryParameter(DartValueAnalyzer.ValueExpression tree, Function callee,
      PcodeOp call, HighFunction high, Values cache, Set<Varnode> active, int depth,
      TaskMonitor monitor) throws CancelledException {
    if (tree == null || tree.width() != 8 || depth >= 64) return null;
    if (tree.kind().equals("parameter")) {
      int separator = tree.value().indexOf(':');
      int ordinal = Integer.parseInt(tree.value().substring(0, separator));
      var parameter = callee.getParameter(ordinal);
      if (parameter == null || !parameter.getVariableStorage().getSerializationString()
          .equals(tree.value().substring(separator + 1)) || call.getInput(ordinal + 1).getSize() != 8) return null;
      return value(call.getInput(ordinal + 1), high, cache, active, depth + 1, monitor);
    }
    if (!tree.kind().equals("alternatives")) return null;
    ObjectValue common = null;
    for (var branch : tree.inputs()) {
      var incoming = summaryParameter(branch, callee, call, high, cache, active, depth + 1, monitor);
      if (incoming == null || incoming == CYCLE) return null;
      if (common == null) common = incoming;
      else if (!common.candidates.equals(incoming.candidates) || common.displacement != incoming.displacement
          || common.compressed != incoming.compressed) return null;
      else if (!java.util.Objects.equals(common.instance, incoming.instance))
        common = new ObjectValue(common.type, common.candidates, common.displacement, null, common.compressed);
    }
    return common;
  }

  private boolean hasCallOverride(Function caller, Address site) {
    var space = HighFunction.findOverrideSpace(caller);
    if (space == null) return false;
    for (var symbol : program.getSymbolTable().getSymbols(space)) {
      if (symbol.getAddress().equals(site)
          && ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol) != null) return true;
    }
    return false;
  }

  Result collect(Function function, HighFunction high, TaskMonitor monitor) throws CancelledException {
    var uses = new ArrayList<ObjectUse>();
    var names = new IdentityHashMap<Varnode, String>();
    var values = new Values();
    var active = Collections.newSetFromMap(new IdentityHashMap<Varnode, Boolean>());
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      Address site = op.getSeqnum().getTarget();
      if (!function.getBody().contains(site)) continue;
      if (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) {
        var object = value(op.getInput(1), high, values, active, 0, monitor);
        if (object == null || object.compressed || object.candidates.isEmpty()) continue;
        int width = op.getOpcode() == PcodeOp.LOAD ? op.getOutput().getSize() : op.getInput(2).getSize();

        Address commonField = index.commonField(object.candidates, object.displacement, width);
        if (commonField != null) {
          String kind = op.getOpcode() == PcodeOp.LOAD ? "field-read" : "field-write";
          uses.add(new ObjectUse(site.toString(), kind, commonField.toString(), ""));
          if (op.getOpcode() == PcodeOp.LOAD) {
            names.put(op.getOutput(), "field_" + name(commonField));
            if (object.instance != null) {
              var fact = index.instance(object.instance);
              if (fact != null && fact.isImmutable()) {
                var slot = fact.slots().get(object.displacement);
                if (slot != null && slot.targetAddress() != null) {
                  Address payload = index.characters(slot.targetAddress());
                  if (payload != null) {
                    uses.add(new ObjectUse(site.toString(), "string-read", payload.toString(), ""));
                  }
                }
              }
            }
          }
        }
      } else if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) {
        var result = value(op.getOutput(), high, values, active, 0, monitor);
        if (result != null && result.type != null && op.getOpcode() == PcodeOp.CALL
            && index.allocation(op.getInput(0).getAddress()) != null) {
          uses.add(new ObjectUse(site.toString(), "allocation", result.type.toString(), ""));
          names.put(op.getOutput(), "new_" + name(result.type));
        }
        if (result != null && result != CYCLE && result.type != null
            && result.displacement == 1 && !result.compressed) {
          uses.add(new ObjectUse(site.toString(), "call-result", result.type.toString(), ""));
          names.putIfAbsent(op.getOutput(), "object_" + name(result.type));
        }
        for (int input = 1; input < op.getNumInputs(); input++) {
          var argument = value(op.getInput(input), high, values, active, 0, monitor);
          if (argument != null && argument.displacement == 1 && !argument.compressed && argument.type != null) {
            uses.add(new ObjectUse(site.toString(), "call-argument", argument.type.toString(), Integer.toString(input - 1)));
          }
        }
      } else if (op.getOpcode() == PcodeOp.RETURN) {
        for (int input = 1; input < op.getNumInputs(); input++) {
          var result = value(op.getInput(input), high, values, active, 0, monitor);
          if (result != null && result.displacement == 1 && !result.compressed && result.type != null) {
            uses.add(new ObjectUse(site.toString(), "return", result.type.toString(), ""));
          }
        }
      }
    }
    // Pool loads and PHIs can already have a proved Class without being an
    // allocation or a field result. Deliver that fact to the native local as
    // well: otherwise a returned const instance remains undefined8 forever.
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      if (!function.getBody().contains(op.getSeqnum().getTarget()) || op.getOutput() == null
          || (op.getOpcode() != PcodeOp.LOAD && op.getOpcode() != PcodeOp.MULTIEQUAL)) continue;
      var object = value(op.getOutput(), high, values, active, 0, monitor);
      if (object != null && object != CYCLE && object.displacement == 1
          && !object.compressed && object.type != null) {
        names.putIfAbsent(op.getOutput(), "object_" + name(object.type));
      }
    }
    // Physical receiver inputs and returned objects need native prototype
    // types too; they are not local-variable renames.
    for (var it = high.getLocalSymbolMap().getSymbols(); it.hasNext();) {
      var symbol = it.next();
      if (!symbol.isParameter() || symbol.getHighVariable() == null) continue;
      var node = symbol.getHighVariable().getRepresentative();
      var object = value(node, high, values, active, 0, monitor);
      if (object != null && object != CYCLE && object.type != null) names.putIfAbsent(node, "receiver_" + name(object.type));
    }
    for (var it = high.getPcodeOps(); it.hasNext();) {
      var op = it.next();
      if (op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() != 2) continue;
      var node = op.getInput(1);
      var object = value(node, high, values, active, 0, monitor);
      if (object != null && object != CYCLE && object.type != null) names.putIfAbsent(node, "object_" + name(object.type));
    }
    var types = new IdentityHashMap<Varnode, DataType>();
    for (var node : names.keySet()) {
      var object = value(node, high, values, active, 0, monitor);
      if (object == null || object == CYCLE || object.displacement != 1 || object.compressed || object.type == null || node.getHigh() == null) continue;
      // One HighVariable can contain several SSA definitions. Typing only the
      // allocation result would incorrectly type unrelated register reuses or
      // mixed-class merges that Ghidra grouped into the same local. Different
      // instances of the same Class share a type, not an object identity.
      var receiver = index.receiver(function.getEntryPoint());
      var inputStorage = receiverStorage(function, receiver);
      boolean entryReceiver = node.isInput()
          && node.getHigh() instanceof ghidra.program.model.pcode.HighParam
          && node.getAddress().equals(inputStorage) && object.type.equals(receiver.owner());
      // A proved entry receiver is an input contract, not a statement about
      // every later memory version that Ghidra merges with its HighParam.
      // Publish that native parameter type even when an unknown call models a
      // stack clobber. Locals and return values still require whole-SSA proof.
      boolean exact = true;
      if (!entryReceiver) {
        for (var instance : node.getHigh().getInstances()) {
          var incoming = value(instance, high, values, active, 0, monitor);
          if (incoming == null || incoming == CYCLE || incoming.compressed
              || incoming.displacement != 1 || !object.type.equals(incoming.type)) {
            exact = false;
            break;
          }
        }
      }
      if (!exact) continue;
      var cls = index.layout(object.type);
      if (cls == null || cls.typePath() == null) continue;
      var manager = program.getDataTypeManager();
      var layout = manager.getDataType(cls.typePath());
      if (!(layout instanceof Structure) || layout.getLength() != cls.size()) continue;
      // The pointer holds the real tagged address: one byte into the untagged
      // layout. Ghidra's native pointer-relative model displays ADJ(p)->field,
      // preserving tag arithmetic instead of pretending p is an ordinary ptr.
      var pointer = new PointerTypedef("Tagged_" + layout.getName(),
          layout, 8, manager, 1L);
      var old = manager.getDataType(pointer.getCategoryPath(), pointer.getName());
      if (old != null && !old.isEquivalent(pointer)) continue; // Preserve edited types.
      types.put(node, old == null ? manager.addDataType(pointer, null) : old);
    }
    var receiver = index.receiver(function.getEntryPoint());
    var input = receiverStorage(function, receiver);
    if (input != null) {
      var reg = program.getRegister(input, 8);
      uses.add(new ObjectUse(function.getEntryPoint().toString(), "receiver-input",
          receiver.owner().toString(), reg == null ? input.toString() : reg.getName()));
    }
    return new Result(List.copyOf(uses), names, types);
  }

  private String name(Address identity) {
    String text = ghidart.snapshot.DartObjectGraph.name(program, identity);
    if (text == null) text = ghidart.snapshot.DartObjectGraph.describe(program, identity);
    text = text.replaceFirst("^(Class|Field|Function|Code) ", "");
    int scope = text.lastIndexOf("::");
    if (scope >= 0) text = text.substring(scope + 2);
    text = SymbolUtilities.replaceInvalidChars(text, true);
    return text.length() > 80 ? text.substring(0, 80) : text;
  }

  /** Only the SDK's actual heap-base arithmetic restores a native pointer.
   * A zero-extended compressed reference alone remains a numeric tagged value.
   */
  private boolean heapBase(Varnode node, int depth) {
    if (node == null || depth > 8) return false;
    var op = node.getDef();
    if (op == null) return false;
    if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST) {
      return heapBase(op.getInput(0), depth + 1);
    }
    if (op.getOpcode() != PcodeOp.INT_LEFT || !op.getInput(1).isConstant()
        || op.getInput(1).getOffset() != 32) return false;
    var base = op.getInput(0);
    String name = program.getCompilerSpec().getCompilerSpecID().toString().equals("dart-r23") ? "x23" : "x28";
    var register = program.getRegister(name);
    return register != null && base.getSize() == 8 && base.getDef() == null
        && base.getAddress().equals(register.getAddress());
  }

  private ObjectValue value(Varnode node, HighFunction high, Values cache,
      Set<Varnode> active, int depth, TaskMonitor monitor) throws CancelledException {
    monitor.checkCancelled();
    if (node == null || depth >= 64 || --cache.remaining < 0 || (node.getSize() != 8 && node.getSize() != 4)) return null;
    if (cache.containsKey(node)) return cache.get(node);
    if (!active.add(node)) {
      // Intermediate answers inside a mutually recursive PHI are contextual.
      // Do not memoize them as facts before all external inputs are checked.
      cache.cyclic = true;
      return CYCLE;
    }
    ObjectValue result = null;
    try {
      if (node.isInput()) {
        var function = high.getFunction();
        var receiver = index.receiver(function.getEntryPoint());
        var storage = receiverStorage(function, receiver);
        if (storage != null && node.getSize() == 8 && node.getAddress().equals(storage)) {
          result = new ObjectValue(receiver.owner(), 1, null);
        }
      } else {
        var op = node.getDef();
        if (op != null) {
          switch (op.getOpcode()) {
            case PcodeOp.LOAD -> {
              var stored = DartSsaValues.storedValue(op);
              if (stored != null) {
                result = value(stored.getInput(2), high, cache, active, depth + 1, monitor);
                break;
              }
              // 1. PP slot load
              int loads = 0;
              var instructions = op.getParent().getIterator();
              while (instructions.hasNext()) {
                var other = instructions.next();
                if (other.getOpcode() == PcodeOp.LOAD && other.getSeqnum().getTarget().equals(op.getSeqnum().getTarget())) loads++;
              }
              if (loads == 1 && node.getSize() == 8) {
                var pool = index.poolValue(op.getSeqnum().getTarget());
                if (pool != null) {
                  result = new ObjectValue(pool.type(), 1, pool.instance());
                  break;
                }
              }

              // 2. Field load on immutable instance
              var base = value(op.getInput(1), high, cache, active, depth + 1, monitor);
              if (base != null && base != CYCLE && base.instance != null
                  && !base.compressed && base.type != null && index.layout(base.type).word() == node.getSize()) {
                var fact = index.instance(base.instance);
                if (fact != null && fact.isImmutable()) {
                  var slot = fact.slots().get(base.displacement);
                  if (slot != null && slot.targetAddress() != null) {
                    Address targetType = index.instanceType(slot.targetAddress());
                    if (targetType != null) {
                      boolean targetImm = index.immutable(slot.targetAddress());
                      result = new ObjectValue(targetType, Set.of(targetType), 1,
                          targetImm ? slot.targetAddress() : null, node.getSize() == 4);
                    }
                  }
                }
              }
            }
            case PcodeOp.CALL -> {
              if (node.getSize() != 8) break;
              if (hasCallOverride(high.getFunction(), op.getSeqnum().getTarget())) break;
              Address target = op.getInput(0).getAddress();
              Address type = index.allocation(target);
              var callee = program.getFunctionManager().getFunctionAt(target);
              if (type != null && callee != null
                  && callee.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
                  && callee.getReturn().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) {
                var storage = callee.getReturn().getVariableStorage().getVarnodes();
                if (storage.length == 1 && storage[0].getSize() == 8
                    && storage[0].getAddress().equals(program.getRegister("x0").getAddress())) {
                  result = new ObjectValue(type, 1, null);
                }
              } else if (callee != null) {
                // Native return types published from whole-value evidence also
                // reach callers. Keep physical storage and the +1 tag contract;
                // a similarly named integer typedef is not an object pointer.
                var returned = callee.getReturnType();
                var plain = returned;
                while (plain instanceof ghidra.program.model.data.TypeDef alias) plain = alias.getDataType();
                var storage = callee.getReturn().getVariableStorage();
                if (DartTypeContracts.ownsReturn(callee)
                    && plain instanceof ghidra.program.model.data.Pointer pointer
                    && pointer.getDataType() != null
                    && ghidra.program.model.data.ComponentOffsetSettingsDefinition.DEF.getValue(returned.getDefaultSettings()) == 1
                    && storage.isRegisterStorage() && storage.size() == 8
                    && storage.getRegister().equals(program.getRegister("x0"))) {
                  Address declaredClass = index.nativeClass(pointer.getDataType().getPathName());
                  if (declaredClass != null) {
                    result = new ObjectValue(declaredClass, 1, null);
                    break;
                  }
                }
                int parameter = forwardedParameter(callee);
                if (parameter >= 0 && op.getNumInputs() == callee.getParameterCount() + 1) {
                  result = value(op.getInput(parameter + 1), high, cache, active, depth + 1, monitor);
                } else {
                  result = returnedParameter(callee, op, high, cache, active, depth + 1, monitor);
                }
              }
            }
            case PcodeOp.SUBPIECE -> {
              if (node.getSize() != 4 || op.getInput(0).getSize() != 8
                  || !op.getInput(1).isConstant() || op.getInput(1).getOffset() != 0) break;
              var input = value(op.getInput(0), high, cache, active, depth + 1, monitor);
              if (input != null && input != CYCLE && !input.compressed && input.displacement == 1)
                result = new ObjectValue(input.type, input.candidates, 1, input.instance, true);
            }
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> {
              var input = value(op.getInput(0), high, cache, active, depth + 1, monitor);
              if (input != null && input != CYCLE
                  && (op.getInput(0).getSize() == node.getSize() || input.compressed)) result = input;
            }
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.PTRADD, PcodeOp.PTRSUB -> {
              var a = op.getInput(0);
              var b = op.getInput(1);
              if (op.getOpcode() == PcodeOp.INT_ADD && node.getSize() == 8) {
                var pointer = value(a, high, cache, active, depth + 1, monitor);
                if (pointer != null && pointer != CYCLE && pointer.compressed && heapBase(b, 0)) {
                  result = new ObjectValue(pointer.type, pointer.candidates, pointer.displacement, pointer.instance);
                  break;
                }
                pointer = value(b, high, cache, active, depth + 1, monitor);
                if (pointer != null && pointer != CYCLE && pointer.compressed && heapBase(a, 0)) {
                  result = new ObjectValue(pointer.type, pointer.candidates, pointer.displacement, pointer.instance);
                  break;
                }
              }
              if (a.isConstant() && op.getOpcode() == PcodeOp.INT_ADD) { var swap = a; a = b; b = swap; }
              if (b.isConstant()) {
                var base = value(a, high, cache, active, depth + 1, monitor);
                if (base != null && base != CYCLE && !base.candidates.isEmpty()) {
                  long offset = b.getOffset();
                  if (op.getOpcode() == PcodeOp.INT_SUB) offset = -offset;
                  if (op.getOpcode() == PcodeOp.PTRADD) {
                    if (!op.getInput(2).isConstant()) break;
                    try { offset = Math.multiplyExact(offset, op.getInput(2).getOffset()); }
                    catch (ArithmeticException e) { break; }
                  }
                  long displacement;
                  try { displacement = Math.addExact(base.displacement, offset); }
                  catch (ArithmeticException e) { break; }
                  boolean inBounds = true;
                  for (var cand : base.candidates) {
                    var cls = index.layout(cand);
                    if (cls == null || displacement < 0 || displacement >= cls.size()) {
                      inBounds = false;
                      break;
                    }
                  }
                  if (inBounds) {
                    result = new ObjectValue(base.type, base.candidates, displacement, base.instance, base.compressed);
                  }
                }
              }
            }
            case PcodeOp.INDIRECT -> {
              // Only a caller-local spill across an owned helper is type-preserving.
              // Pointer bits can move during GC; arbitrary memory effects still stop.
              if (node.getAddress().isStackAddress() && node.getOffset() < 0
                  && op.getInput(1).isConstant()) {
                var effect = high.getOpRef((int) op.getInput(1).getOffset());
                if (effect != null && (effect.getOpcode() == PcodeOp.CALL || effect.getOpcode() == PcodeOp.CALLIND)
                    && DartThreadCalls.preservesSpilledObjectType(program, high.getFunction(), effect.getSeqnum().getTarget())) {
                  var input = value(op.getInput(0), high, cache, active, depth + 1, monitor);
                  if (input != null && input != CYCLE
                      && (node.getSize() == op.getInput(0).getSize() || input.compressed)) result = input;
                }
              }
            }
            case PcodeOp.MULTIEQUAL -> {
              long commonDisp = -1;
              Set<Address> mergedCandidates = new HashSet<>();
              Address commonInstance = null;
              boolean firstInstance = true;
              boolean valid = true;
              Boolean compressed = null;
              for (var input : op.getInputs()) {
                var incoming = value(input, high, cache, active, depth + 1, monitor);
                if (incoming == CYCLE) continue;
                if (incoming == null || incoming.candidates.isEmpty()) {
                  valid = false;
                  break;
                }
                if (compressed != null && compressed != incoming.compressed) { valid = false; break; }
                compressed = incoming.compressed;
                if (commonDisp == -1) {
                  commonDisp = incoming.displacement;
                } else if (commonDisp != incoming.displacement) {
                  valid = false;
                  break;
                }
                mergedCandidates.addAll(incoming.candidates);
                if (mergedCandidates.size() > 4) {
                  valid = false;
                  break;
                }
                if (firstInstance) {
                  commonInstance = incoming.instance;
                  firstInstance = false;
                } else if (commonInstance != null && !commonInstance.equals(incoming.instance)) {
                  commonInstance = null;
                }
              }
              if (valid && !mergedCandidates.isEmpty()) {
                if (mergedCandidates.size() == 1) {
                  result = new ObjectValue(mergedCandidates.iterator().next(), Set.copyOf(mergedCandidates),
                      commonDisp, commonInstance, Boolean.TRUE.equals(compressed));
                } else {
                  result = new ObjectValue(null, Set.copyOf(mergedCandidates), commonDisp, null,
                      Boolean.TRUE.equals(compressed));
                }
              }
            }
          }
        }
      }
    } finally {
      active.remove(node);
      if (!cache.cyclic && result != CYCLE) cache.put(node, result);
    }
    return depth == 0 && result == CYCLE ? null : result;
  }
}
