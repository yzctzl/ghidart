package ghidart.analysis;

import ghidart.target.DartTarget;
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
  record Result(List<ObjectUse> uses, Map<Varnode, String> names, Map<Varnode, DataType> types,
      Set<Varnode> splitLocals, List<ghidra.program.model.pcode.HighSymbol> mixedStackLocals) {
    // Ghidra may reuse one register for the object and the field loaded from
    // it. Prefer the proved object type over a cosmetic field name. Break
    // ties in instruction order, independent of Varnode identity hash codes.
    void publishNames(DartFunctionFacts writer, HighFunction high) {
      for (var stackSlot : mixedStackLocals) {
        writer.guardMixedStackLocal(stackSlot);
      }
      var locals = new ArrayList<>(names.keySet());
      locals.removeIf(node -> node.isInput() || node.getDef() == null);
      locals.sort(java.util.Comparator.comparing((Varnode node) -> !types.containsKey(node))
          .thenComparing(node -> node.getDef().getSeqnum()));
      for (var node : locals) {
        writer.name(high, node, names.get(node), types.get(node), splitLocals.contains(node));
      }
    }
  }

  // displacement is relative to the untagged object base. Runtime object values
  // carry kHeapObjectTag=1; adding an encoded field displacement removes it.
  // An implementation owner proves which fields exist, but a subclass can
  // dispatch elsewhere. Only allocations and concrete objects prove a CID.
  private record ObjectValue(Set<Address> candidates, long displacement, Set<Address> instances,
      boolean compressed, boolean exact) {
    ObjectValue(Address type, Address instance, boolean exact) {
      this(Set.of(type), 1, instance == null ? Set.of() : Set.of(instance), false, exact);
    }

    Address type() {
      return candidates.size() == 1 ? candidates.iterator().next() : null;
    }

    ObjectValue at(long offset, boolean narrow) {
      return new ObjectValue(candidates, offset, instances, narrow, exact);
    }

    // The same join applies to SSA merges, multiple returns and saved PHIs.
    // Distinct instances still share a layout. Never retain one branch's identity.
    ObjectValue merge(ObjectValue other) {
      if (displacement != other.displacement || compressed != other.compressed) return null;
      var types = new HashSet<>(candidates);
      types.addAll(other.candidates);
      if (types.size() > 4) return null;
      // A missing identity on either path rules out reading a constant field.
      Set<Address> objects = Set.of();
      if (!instances.isEmpty() && !other.instances.isEmpty()) {
        var union = new HashSet<>(instances);
        union.addAll(other.instances);
        if (union.size() <= DartSsaValues.ALTERNATIVES) objects = Set.copyOf(union);
      }
      return new ObjectValue(Set.copyOf(types), displacement, objects, compressed, exact && other.exact);
    }
  }

  private static final ObjectValue CYCLE = new ObjectValue(Set.of(), 0, Set.of(), false, false);
  static final class Values {
    final Map<Varnode, ObjectValue> objects = new IdentityHashMap<>();
    final DartSsaValues.Loads loads = new DartSsaValues.Loads();
    final Map<Address, ObjectValue> dispatchResults = new HashMap<>();
    final Set<Varnode> active = Collections.newSetFromMap(new IdentityHashMap<>());
    final DartDispatchCalls dispatch;
    final DartSsaValues ssa;

    Values(DartDispatchCalls dispatch, DartSsaValues ssa) {
      this.ssa = ssa;
      this.dispatch = dispatch;
    }

    boolean cyclic;
    int remaining = 100_000;
  }

  private final Program program;
  private final DartObjectIndex index;
  private final DartTarget.ManagedAbi abi;
  private final ghidra.program.model.listing.VariableStorage wordResult;

  DartObjectUses(Program program, DartObjectIndex index) {
    this.program = program;
    this.index = index;
    this.abi = DartTarget.of(program).abi();
    wordResult = DartTarget.wordResult(program);
  }

  /** Match entry storage to an instance method.
   * The first CPU argument is x1 on ARM64 and RDI on x64.
   * Stack-only entries reverse logical arguments; this is the highest slot.
   * The independent arguments descriptor is not a positional slot. Missing
   * inputs, optional stack copies and user/imported prototypes remain unknown.
   * The owner proves an implementation layout, not exact runtime subtype.
   */
  private Address receiverStorage(Function function, Receiver receiver) {
    if (receiver == null
        || function.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS)) return null;
    Address register = null;
    int positional = 0;
    var stack = new HashMap<Long, Integer>();
    for (var parameter : function.getParameters()) {
      if (parameter.getSource().isHigherPriorityThan(SourceType.ANALYSIS)) return null;
      var storage = parameter.getVariableStorage().getVarnodes();
      if (storage.length != 1 || storage[0].getSize() > 8) return null;
      var node = storage[0];
      // ARGS_DESC_REG (x4) is a separate SDK calling-convention input,
      // not a Dart positional argument. Keep it in the physical prototype,
      // but do not let its liveness invalidate an otherwise exact receiver.
      if (node.isRegister() && node.getAddress().equals(program.getRegister("ARGS").getAddress())) {
        if (node.getSize() != 8) return null;
        continue;
      }
      positional++;
      if (node.isRegister()) {
        // Another argument may only use a low byte (e.g. TEST SIL, 0x10).
        // It still occupies one argument slot. The receiver itself must
        // remain a complete tagged pointer.
        var reg = program.getRegister(node.getAddress(), 8);
        if (reg == null || !abi.positional().contains(reg.getName())) return null;
        if (reg.equals(program.getRegister(abi.receiver()))) {
          if (node.getSize() != 8) return null;
          register = node.getAddress();
        }
      } else if (node.getAddress().isStackAddress() && node.getOffset() >= 0) {
        stack.put(node.getOffset(), node.getSize());
      } else return null;
    }
    // MaxNumberOfParametersInRegisters and dart_calling_conventions.cc:
    // a tagged instance receiver takes the first CPU register whenever
    // register arguments are used. Never infer the arity from live slots.
    if (receiver.parameters() == null) return register;
    if (receiver.optional() > 0) {
      // SDK Function::MaxNumberOfParametersInRegisters assigns fixed arguments
      // first, so optional parameters do not move the receiver register.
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
    for (int i = 0; i < receiver.parameters(); i++) if (!stack.containsKey(abi.stackStart() + i * 8L)) return null;
    long receiverSlot = abi.stackStart() + (receiver.parameters() - 1) * 8L;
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
        if (DartPcodeInjectLibrary.isPoolIdentity(program, op)) continue;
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

  /** Bind verified parameter and stable pool returns to this call. A field
   * or arbitrary memory read cannot borrow the class of its base pointer. */
  private ObjectValue returnedObject(Function callee, PcodeOp call, HighFunction high,
      Values cache, int depth, TaskMonitor monitor) throws CancelledException {
    if (call.getNumInputs() != callee.getParameterCount() + 1) return null;
    var returned = DartFunctionFacts.values(program, callee).returns();
    if (returned.isEmpty()) return null;
    ObjectValue common = null;
    for (var item : returned) {
      if (item.width() != 8 || !DartFunctionFacts.contract(callee).equals(item.contract())) return null;
      var incoming = summaryObject(item.tree(), callee, call, high, cache, depth, monitor);
      if (incoming == null || incoming == CYCLE || incoming.compressed || incoming.displacement != 1) return null;
      common = common == null ? incoming : common.merge(incoming);
      if (common == null) return null;
    }
    return common;
  }

  private ObjectValue summaryObject(DartValueAnalyzer.ValueExpression tree, Function callee,
      PcodeOp call, HighFunction high, Values cache, int depth,
      TaskMonitor monitor) throws CancelledException {
    if (tree == null || tree.width() != 8 || depth >= 64) return null;
    if (tree.kind().equals("load") || tree.kind().equals("cpool")) {
      Address site = program.getAddressFactory().getAddress(tree.site());
      if (site == null || !callee.getBody().contains(site)) return null;
      var instruction = program.getListing().getInstructionAt(site);
      if (instruction == null) return null;
      int loads = 0;
      for (var op : instruction.getPcode()) if (op.getOpcode() == PcodeOp.LOAD) loads++;
      return loads == 1 ? poolObject(site) : null;
    }
    if (tree.kind().equals("parameter")) {
      int separator = tree.value().indexOf(':');
      int ordinal = Integer.parseInt(tree.value().substring(0, separator));
      var parameter = callee.getParameter(ordinal);
      if (parameter == null || !parameter.getVariableStorage().getSerializationString()
          .equals(tree.value().substring(separator + 1)) || call.getInput(ordinal + 1).getSize() != 8) return null;
      return value(call.getInput(ordinal + 1), high, cache, depth + 1, monitor);
    }
    if (!tree.kind().equals("alternatives")) return null;
    ObjectValue common = null;
    for (var branch : tree.inputs()) {
      var incoming = summaryObject(branch, callee, call, high, cache, depth + 1, monitor);
      if (incoming == null || incoming == CYCLE) return null;
      common = common == null ? incoming : common.merge(incoming);
      if (common == null) return null;
    }
    return common;
  }

  // A PP reference belongs to a machine instruction. Do not assign it to
  // either SSA value if the instruction performs more than one load.
  private static boolean singleLoad(HighFunction high, PcodeOp load) {
    var ops = high.getPcodeOps(load.getSeqnum().getTarget());
    while (ops.hasNext()) {
      var other = ops.next();
      if (other != load && other.getOpcode() == PcodeOp.LOAD) return false;
    }
    return true;
  }

  private ObjectValue poolObject(Address site) {
    var pool = index.poolValue(site);
    return pool == null ? null : new ObjectValue(pool.type(), pool.instance(), true);
  }

  /** Follow every immutable alternative at the same physical offset. A
   * mutable instance or an unboxed slot invalidates the whole lookup. */
  private Set<Address> fieldTargets(ObjectValue base, int width) {
    if (base.compressed || base.instances.isEmpty()) return Set.of();
    var targets = new HashSet<Address>();
    for (var address : base.instances) {
      var instance = index.instance(address);
      if (instance == null || !instance.isImmutable()
          || index.layout(instance.type()).word() != width) return Set.of();
      var slot = instance.slots().get(base.displacement);
      if (slot == null || slot.targetAddress() == null || slot.unboxed() != null) return Set.of();
      targets.add(slot.targetAddress());
    }
    return targets;
  }

  private ObjectValue fieldValue(ObjectValue base, int width) {
    ObjectValue common = null;
    for (var target : fieldTargets(base, width)) {
      var type = index.instanceType(target);
      if (type == null) return null;
      var object = new ObjectValue(type, index.immutable(target) ? target : null, true);
      common = common == null ? object : common.merge(object);
      if (common == null) return null;
    }
    if (common != null) return common.at(1, width == 4);
    if (base.compressed || base.candidates.isEmpty()) return null;
    // Closed-world runtime field layout propagation: when every candidate
    // shares one non-unboxed field whose declared Class is not implemented via
    // `implements` (or a VM-internal Context.parent / fixed Closure.context),
    // every non-null runtime value preserves that Class's prefix layout
    // (exact=false so virtual dispatch is never narrowed falsely).
    Address declared = index.fieldLayoutClass(base.candidates, base.displacement, width);
    return declared == null ? null : new ObjectValue(Set.of(declared), 1, Set.of(), width == 4, false);
  }

  // A receiver can itself be the result of a previous dispatch. Resolve its
  // header on demand in the same SSA graph, independent of block order.
  Values analyze(HighFunction high, DartSsaValues values, DartDispatchCalls dispatch,
      int bits, TaskMonitor monitor) {
    var cache = new Values(dispatch, values);
    if (bits > 0 && bits < Integer.SIZE)
      values.resolveClassIdsWith(bits, mask -> classIds(mask, bits, high, cache, monitor));
    return cache;
  }

  private Set<Integer> classIds(PcodeOp mask, int bits, HighFunction high, Values cache,
      TaskMonitor monitor) throws CancelledException {
    var load = DartSsaValues.classIdLoad(mask, bits);
    if (load == null) return Set.of();
    var base = value(load.getInput(1), high, cache, 0, monitor);
    if (base == null || !base.exact || base.compressed || base.displacement != 0) return Set.of();
    var ids = new HashSet<Integer>();
    for (var type : base.candidates) ids.add(index.layout(type).cid());
    return ids;
  }

  /** Read the actual output of each target. A target may ignore its receiver,
   * so its recovered formal ordinals need not match the indirect call's inputs.
   * Do not bind parameters by ordinal across this edge. */
  private ObjectValue dispatchResult(HighFunction high, TaskMonitor monitor) throws CancelledException {
    if (!wordResult.equals(high.getFunctionPrototype().getReturnStorage())) return null;
    var cache = new Values(null, null);
    ObjectValue common = null;
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      if (op.getOpcode() != PcodeOp.RETURN) continue;
      if (op.getNumInputs() != 2 || op.getInput(1).getSize() != 8) return null;
      var object = value(op.getInput(1), high, cache, 0, monitor);
      if (object == null || object.displacement != 1 || object.compressed) return null;
      common = common == null ? object : common.merge(object);
      if (common == null) return null;
    }
    return common;
  }

  private ObjectValue indirectResult(Values cache, PcodeOp call, TaskMonitor monitor)
      throws CancelledException {
    if (cache.dispatch == null || !cache.dispatch.accepts(call.getSeqnum().getTarget())) return null;
    var targets = cache.ssa.knownFunctions(cache.ssa.read(call.getInput(0)));
    ObjectValue common = null;
    for (var entry : targets) {
      if (!cache.dispatchResults.containsKey(entry)) {
        var body = cache.dispatch.decompile(entry);
        cache.dispatchResults.put(entry, body == null ? null : dispatchResult(body, monitor));
      }
      var result = cache.dispatchResults.get(entry);
      if (result == null) return null;
      common = common == null ? result : common.merge(result);
      if (common == null) return null;
    }
    return common;
  }

  Result collect(Function function, HighFunction high, Values values, TaskMonitor monitor)
      throws CancelledException {
    var uses = new ArrayList<ObjectUse>();
    var names = new IdentityHashMap<Varnode, String>();
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      Address site = op.getSeqnum().getTarget();
      if (!function.getBody().contains(site)) continue;
      if (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE) {
        var object = value(op.getInput(1), high, values, 0, monitor);
        if (object == null || object.compressed || object.candidates.isEmpty()) continue;
        int width = op.getOpcode() == PcodeOp.LOAD ? op.getOutput().getSize() : op.getInput(2).getSize();

        Address commonField = index.commonField(object.candidates, object.displacement, width);
        if (commonField != null) {
          String kind = op.getOpcode() == PcodeOp.LOAD ? "field-read" : "field-write";
          uses.add(new ObjectUse(site.toString(), kind, commonField.toString(), ""));
          if (op.getOpcode() == PcodeOp.LOAD) {
            names.put(op.getOutput(), "field_" + name(commonField));
            var targets = fieldTargets(object, width);
            if (targets.size() == 1) {
              var payload = index.characters(targets.iterator().next());
              if (payload != null)
                uses.add(new ObjectUse(site.toString(), "string-read", payload.toString(), ""));
            }
          }
        }
      } else if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) {
        var result = value(op.getOutput(), high, values, 0, monitor);
        if (result != null && result.type() != null && op.getOpcode() == PcodeOp.CALL
            && index.allocation(op.getInput(0).getAddress()) != null) {
          uses.add(new ObjectUse(site.toString(), "allocation", result.type().toString(), ""));
          names.put(op.getOutput(), "new_" + name(result.type()));
        }
        if (result != null && result != CYCLE && result.type() != null
            && result.displacement == 1 && !result.compressed) {
          uses.add(new ObjectUse(site.toString(), "call-result", result.type().toString(), ""));
          names.putIfAbsent(op.getOutput(), "object_" + name(result.type()));
        }
        for (int input = 1; input < op.getNumInputs(); input++) {
          var argument = value(op.getInput(input), high, values, 0, monitor);
          if (argument != null && argument.displacement == 1 && !argument.compressed && argument.type() != null) {
            uses.add(new ObjectUse(site.toString(), "call-argument", argument.type().toString(), Integer.toString(input - 1)));
          }
        }
      } else if (op.getOpcode() == PcodeOp.RETURN) {
        for (int input = 1; input < op.getNumInputs(); input++) {
          var result = value(op.getInput(input), high, values, 0, monitor);
          if (result != null && result.displacement == 1 && !result.compressed && result.type() != null) {
            uses.add(new ObjectUse(site.toString(), "return", result.type().toString(), ""));
          }
        }
      }
    }
    // Pool loads, decompressed compressed-pointer adds, and PHIs can already
    // have a proved Class without being an allocation or a field result.
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      if (!function.getBody().contains(op.getSeqnum().getTarget()) || op.getOutput() == null
          || (op.getOpcode() != PcodeOp.LOAD && op.getOpcode() != PcodeOp.INT_ADD
              && op.getOpcode() != PcodeOp.MULTIEQUAL)) continue;
      var object = value(op.getOutput(), high, values, 0, monitor);
      if (object != null && object != CYCLE && object.displacement == 1
          && !object.compressed && object.type() != null) {
        names.putIfAbsent(op.getOutput(), "object_" + name(object.type()));
      }
    }
    // Physical receiver inputs and returned objects need native prototype
    // types too; they are not local-variable renames.
    for (var it = high.getLocalSymbolMap().getSymbols(); it.hasNext();) {
      var symbol = it.next();
      if (!symbol.isParameter() || symbol.getHighVariable() == null) continue;
      var node = symbol.getHighVariable().getRepresentative();
      var object = value(node, high, values, 0, monitor);
      if (object != null && object != CYCLE && object.type() != null) names.putIfAbsent(node, "receiver_" + name(object.type()));
    }
    for (var it = high.getPcodeOps(); it.hasNext();) {
      var op = it.next();
      if (op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() != 2) continue;
      var node = op.getInput(1);
      var object = value(node, high, values, 0, monitor);
      if (object != null && object != CYCLE && object.type() != null) names.putIfAbsent(node, "object_" + name(object.type()));
    }
    var types = new IdentityHashMap<Varnode, DataType>();
    var splitLocals = Collections.<Varnode>newSetFromMap(new IdentityHashMap<>());
    for (var node : names.keySet()) {
      var object = value(node, high, values, 0, monitor);
      if (object == null || object == CYCLE || object.displacement != 1 || object.compressed || object.type() == null || node.getHigh() == null) continue;
      // One HighVariable can contain several SSA definitions. Typing only the
      // allocation result would incorrectly type unrelated register reuses or
      // mixed-class merges that Ghidra grouped into the same local. Different
      // instances of the same Class share a type, not an object identity.
      var receiver = index.receiver(function.getEntryPoint());
      var inputStorage = receiverStorage(function, receiver);
      boolean entryReceiver = node.isInput()
          && node.getHigh() instanceof ghidra.program.model.pcode.HighParam
          && node.getAddress().equals(inputStorage) && object.type().equals(receiver.owner());
      // A proved entry receiver is an input contract, not a statement about
      // every later memory version that Ghidra merges with its HighParam.
      // Publish that native parameter type even when an unknown call models a
      // stack clobber. Locals and return values still require whole-SSA proof,
      // or exact merge-group proof when DynamicHash isolation splits a mixed local.
      boolean wholeHigh = true;
      boolean groupExact = true;
      short mergeGroup = node.getMergeGroup();
      if (!entryReceiver) {
        for (var instance : node.getHigh().getInstances()) {
          var incoming = value(instance, high, values, 0, monitor);
          boolean matches = incoming != null && incoming != CYCLE && !incoming.compressed
              && incoming.displacement == 1 && object.type().equals(incoming.type());
          if (!matches) {
            wholeHigh = false;
            if (instance.getMergeGroup() == mergeGroup) {
              groupExact = false;
              break;
            }
          }
        }
      }
      boolean needsSplit = !entryReceiver && !wholeHigh;
      if (needsSplit && (!groupExact || !DartFunctionFacts.canSplitTypedLocal(node))) continue;
      if (!needsSplit && !wholeHigh && !entryReceiver) continue;
      var cls = index.layout(object.type());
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
      if (needsSplit) splitLocals.add(node);
    }
    var mixedStackLocals = new ArrayList<ghidra.program.model.pcode.HighSymbol>();
    if (!types.isEmpty()) {
      for (var it = high.getLocalSymbolMap().getSymbols(); it.hasNext();) {
        var symbol = it.next();
        if (symbol.isParameter() || symbol.isGlobal() || symbol.getSize() != 8) continue;
        var highVar = symbol.getHighVariable();
        if (highVar == null || highVar.getInstances().length < 2) continue;
        var storage = symbol.getStorage();
        if (storage == null || !storage.isStackStorage() || storage.getStackOffset() >= 0) continue;
        if (symbol.isTypeLocked()
            || symbol.getDataType() instanceof ghidra.program.model.data.TypeDef) continue;
        Address provedClass = null;
        boolean hasProved = false;
        boolean hasMismatch = false;
        for (var instance : highVar.getInstances()) {
          var obj = value(instance, high, values, 0, monitor);
          Address cls = (obj != null && obj != CYCLE && !obj.compressed && obj.displacement == 1)
              ? obj.type() : null;
          if (cls != null) {
            if (provedClass == null) provedClass = cls;
            else if (!provedClass.equals(cls)) hasMismatch = true;
            hasProved = true;
          } else {
            hasMismatch = true;
          }
        }
        if (hasProved && hasMismatch) mixedStackLocals.add(symbol);
      }
    }
    var receiver = index.receiver(function.getEntryPoint());
    var input = receiverStorage(function, receiver);
    if (input != null) {
      var reg = program.getRegister(input, 8);
      uses.add(new ObjectUse(function.getEntryPoint().toString(), "receiver-input",
          receiver.owner().toString(), reg == null ? input.toString() : reg.getName()));
    }
    return new Result(List.copyOf(uses), names, types, splitLocals, List.copyOf(mixedStackLocals));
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
  private boolean heapBase(PcodeOp add, Varnode node, int depth) {
    if (node == null || depth > 8) return false;
    var op = node.getDef();
    if (op == null) return false;
    if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST) {
      return heapBase(add, op.getInput(0), depth + 1);
    }
    if (DartTarget.of(program) == DartTarget.X64) {
      // Assembler::DecompressPointer adds a Thread word directly to the
      // proven compressed reference, or reuses a loop-hoisted load from the
      // structurally proved THR heap_base slot.
      if (op.getOpcode() != PcodeOp.LOAD || node.getSize() != 8) return false;
      var ins = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
      if (ins == null) return false;
      if (op.getSeqnum().getTarget().equals(add.getSeqnum().getTarget())) {
        return "ADD".equals(ins.getMnemonicString())
            && DartX64Helpers.threadOffset(ins, 1) >= 0;
      }
      long heapBase = DartThreadAnalyzer.provedThreadOffset(program, "heap_base");
      return heapBase >= 0 && "MOV".equals(ins.getMnemonicString())
          && DartX64Helpers.threadOffset(ins, 1) == heapBase;
    }
    return DartSsaValues.isHeapBase(program, op);
  }

  /**
   * Proved upper-bound Dart classes for {@code node} (for GDT selector
   * narrowing). Includes interface/declared types that cannot be used for raw
   * struct field layout, while remaining sound under {@code extends} +
   * {@code implements}.
   */
  Set<Address> upperBoundClasses(Varnode node, HighFunction high, Values cache,
      TaskMonitor monitor) throws CancelledException {
    return upperBoundClasses(node, high, cache, 0, monitor);
  }

  private Set<Address> upperBoundClasses(Varnode node, HighFunction high, Values cache,
      int depth, TaskMonitor monitor) throws CancelledException {
    monitor.checkCancelled();
    if (node == null || depth >= 16 || (node.getSize() != 8 && node.getSize() != 4)) return Set.of();
    var obj = value(node, high, cache, 0, monitor);
    if (obj != null && obj != CYCLE && !obj.compressed && obj.displacement == 1
        && !obj.candidates.isEmpty()) {
      return obj.candidates;
    }
    if (node.isInput()) {
      Address paramCls = declaredParamClassForInput(high.getFunction(), node, false);
      return paramCls == null ? Set.of() : Set.of(paramCls);
    }
    var op = node.getDef();
    if (op == null) return Set.of();
    return switch (op.getOpcode()) {
      case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT ->
          upperBoundClasses(op.getInput(0), high, cache, depth + 1, monitor);
      case PcodeOp.LOAD -> {
        var stored = cache.loads.storedValue(op);
        if (stored != null) {
          yield upperBoundClasses(stored.getInput(2), high, cache, depth + 1, monitor);
        }
        var base = value(op.getInput(1), high, cache, 0, monitor);
        if (base != null && base != CYCLE && !base.compressed && !base.candidates.isEmpty()) {
          Address fieldCls = index.fieldDeclaredClass(base.candidates, base.displacement, node.getSize());
          if (fieldCls != null) yield Set.of(fieldCls);
        }
        yield Set.of();
      }
      case PcodeOp.CALL -> {
        if (node.getSize() != 8) yield Set.of();
        if (DartThreadCalls.blocksResult(program, high.getFunction(), op.getSeqnum().getTarget())) {
          yield Set.of();
        }
        Address target = op.getInput(0).getAddress();
        var callee = program.getFunctionManager().getFunctionAt(target);
        if (callee == null || !wordResult.equals(callee.getReturn().getVariableStorage())) {
          yield Set.of();
        }
        Address lateField = lateFieldRecord(op, high);
        if (lateField != null) {
          Address fieldCls = index.fieldDeclaredClass(lateField);
          if (fieldCls != null) yield Set.of(fieldCls);
        }
        Address retCls = index.declaredReturnClass(target);
        yield retCls == null ? Set.of() : Set.of(retCls);
      }
      case PcodeOp.INDIRECT -> {
        if (node.getAddress().isStackAddress() && node.getOffset() < 0
            && op.getInput(1).isConstant()) {
          var effect = high.getOpRef((int) op.getInput(1).getOffset());
          boolean preserves = effect != null
              && (effect.getOpcode() == PcodeOp.CALL || effect.getOpcode() == PcodeOp.CALLIND)
              && (DartThreadCalls.preservesSpilledObjectType(
                      program, high.getFunction(), effect.getSeqnum().getTarget())
                  || (effect.getOpcode() == PcodeOp.CALL
                      && index.isAllocator(effect.getInput(0).getAddress())));
          if (preserves) {
            yield upperBoundClasses(op.getInput(0), high, cache, depth + 1, monitor);
          }
        }
        yield Set.of();
      }
      case PcodeOp.MULTIEQUAL -> {
        var union = new HashSet<Address>();
        for (var input : op.getInputs()) {
          var part = upperBoundClasses(input, high, cache, depth + 1, monitor);
          if (part.isEmpty()) yield Set.of();
          union.addAll(part);
          if (union.size() > 4) yield Set.of();
        }
        yield Set.copyOf(union);
      }
      default -> Set.of();
    };
  }

  /**
   * Map a physical entry parameter input Varnode to its declared Dart parameter
   * Class when the function's physical positional parameter list matches its
   * L2 FunctionType fixed parameter count (no optional/named ambiguity).
   */
  private Address declaredParamClassForInput(Function function, Varnode node, boolean layoutOnly) {
    if (function == null || node == null || !node.isInput() || node.getSize() != 8) return null;
    var declared = layoutOnly ? index.declaredParamLayoutClasses(function.getEntryPoint())
        : index.declaredParamClasses(function.getEntryPoint());
    if (declared == null || declared.isEmpty()) return null;
    if (function.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS)) return null;
    var cpuRegs = abi.cpuPositional();
    int regCount = 0;
    int stackCount = 0;
    int matchedOrdinal = -1;
    var argsReg = program.getRegister("ARGS");
    for (var param : function.getParameters()) {
      var vs = param.getVariableStorage().getVarnodes();
      if (vs.length != 1 || vs[0].getSize() > 8) return null;
      var vn = vs[0];
      if (vn.isRegister() && argsReg != null && vn.getAddress().equals(argsReg.getAddress())) {
        continue;
      }
      int posIndex;
      if (vn.isRegister()) {
        var reg = program.getRegister(vn.getAddress(), 8);
        if (reg == null) return null;
        int regIdx = cpuRegs.indexOf(reg.getName());
        if (regIdx < 0) return null;
        posIndex = regIdx;
        regCount++;
      } else if (vn.getAddress().isStackAddress() && vn.getOffset() >= abi.stackStart()
          && (vn.getOffset() - abi.stackStart()) % 8 == 0) {
        stackCount++;
        // Stack-only arguments are pushed in logical order (highest slot = param 0).
        int slotFromTop = (int) ((vn.getOffset() - abi.stackStart()) / 8);
        posIndex = declared.size() - 1 - slotFromTop;
      } else {
        return null;
      }
      if (vn.getAddress().equals(node.getAddress()) && vn.getSize() == 8) {
        matchedOrdinal = posIndex;
      }
    }
    // Require exact arity match (either all-register or all-stack matching declared.size()).
    if (regCount > 0 && stackCount > 0) return null;
    int total = regCount + stackCount;
    if (total != declared.size() || matchedOrdinal < 0 || matchedOrdinal >= declared.size()) {
      return null;
    }
    return declared.get(matchedOrdinal);
  }

  private Address lateFieldRecord(PcodeOp call, HighFunction high) {
    if (call == null || call.getOpcode() != PcodeOp.CALL) return null;
    Address target = call.getInput(0).getAddress();
    if (!index.isLateFieldInitStub(target)) return null;
    for (int i = 1; i < call.getNumInputs(); i++) {
      Varnode arg = call.getInput(i);
      for (int step = 0; arg != null && step < 4; step++) {
        var def = arg.getDef();
        if (def == null) break;
        if (def.getOpcode() == PcodeOp.COPY || def.getOpcode() == PcodeOp.CAST) {
          arg = def.getInput(0);
          continue;
        }
        if (def.getOpcode() == PcodeOp.CPOOLREF
            || (def.getOpcode() == PcodeOp.LOAD && singleLoad(high, def))) {
          Address field = index.fieldRecordAtSite(def.getSeqnum().getTarget());
          if (field != null) return field;
        }
        break;
      }
    }
    return null;
  }

  private ObjectValue value(Varnode node, HighFunction high, Values cache,
      int depth, TaskMonitor monitor) throws CancelledException {
    monitor.checkCancelled();
    if (node == null || depth >= 64 || --cache.remaining < 0 || (node.getSize() != 8 && node.getSize() != 4)) return null;
    if (cache.objects.containsKey(node)) return cache.objects.get(node);
    if (!cache.active.add(node)) {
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
          result = new ObjectValue(receiver.owner(), null, false);
        } else if (node.getSize() == 8) {
          Address paramLayout = declaredParamClassForInput(function, node, true);
          if (paramLayout != null) {
            result = new ObjectValue(paramLayout, null, false);
          }
        }
      } else {
        var op = node.getDef();
        if (op != null) {
          switch (op.getOpcode()) {
            case PcodeOp.CPOOLREF -> {
              if (node.getSize() == 8) {
                result = poolObject(op.getSeqnum().getTarget());
              }
            }
            case PcodeOp.LOAD -> {
              var stored = cache.loads.storedValue(op);
              if (stored != null) {
                result = value(stored.getInput(2), high, cache, depth + 1, monitor);
                break;
              }
              // 1. PP slot load
              if (node.getSize() == 8 && singleLoad(high, op)) {
                result = poolObject(op.getSeqnum().getTarget());
                if (result != null) break;
              }

              // 2. Field load on immutable instance
              var base = value(op.getInput(1), high, cache, depth + 1, monitor);
              if (base != null) result = fieldValue(base, node.getSize());
            }
            case PcodeOp.CALLIND -> {
              if (DartFunctionFacts.indirectResult(node)
                  && wordResult.getFirstVarnode().getAddress().equals(node.getAddress()))
                result = indirectResult(cache, op, monitor);
            }
            case PcodeOp.CALL -> {
              if (node.getSize() != 8) break;
              if (DartThreadCalls.blocksResult(program, high.getFunction(), op.getSeqnum().getTarget())) break;
              Address target = op.getInput(0).getAddress();
              var ins = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
              if (ins != null && ins.getFlowType().isComputed()
                  && wordResult.getFirstVarnode().getAddress().equals(node.getAddress())) {
                var dispatched = cache.dispatchResults.get(target);
                if (dispatched != null) {
                  result = dispatched;
                  break;
                }
              }
              Address type = index.allocation(target);
              var callee = program.getFunctionManager().getFunctionAt(target);
              // A word-sized floating result or half a joined result cannot
              // carry the identity of a managed object.
              if (callee == null || !wordResult.equals(callee.getReturn().getVariableStorage())) break;
              if (type != null
                  && callee.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
                  && callee.getReturn().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) {
                result = new ObjectValue(type, null, true);
              } else {
                // Native return types published from whole-value evidence also
                // reach callers. Keep physical storage and the +1 tag contract;
                // a similarly named integer typedef is not an object pointer.
                var returned = callee.getReturnType();
                var plain = returned;
                while (plain instanceof ghidra.program.model.data.TypeDef alias) plain = alias.getDataType();
                if (DartTypeContracts.ownsReturn(callee)
                    && plain instanceof ghidra.program.model.data.Pointer pointer
                    && pointer.getDataType() != null
                    && ghidra.program.model.data.ComponentOffsetSettingsDefinition.DEF.getValue(returned.getDefaultSettings()) == 1) {
                  Address declaredClass = index.nativeClass(pointer.getDataType().getPathName());
                  if (declaredClass != null) {
                    result = new ObjectValue(declaredClass, null, false);
                    break;
                  }
                }
                int parameter = forwardedParameter(callee);
                if (parameter >= 0 && op.getNumInputs() == callee.getParameterCount() + 1) {
                  result = value(op.getInput(parameter + 1), high, cache, depth + 1, monitor);
                } else {
                  result = returnedObject(callee, op, high, cache, depth + 1, monitor);
                }
                if (result == null) {
                  Address lateField = lateFieldRecord(op, high);
                  Address retLayout = lateField != null
                      ? index.fieldLayoutClass(lateField)
                      : index.declaredReturnLayoutClass(target);
                  if (retLayout != null) {
                    result = new ObjectValue(retLayout, null, false);
                  }
                }
              }
            }
            case PcodeOp.SUBPIECE -> {
              if (node.getSize() != 4 || op.getInput(0).getSize() != 8
                  || !op.getInput(1).isConstant() || op.getInput(1).getOffset() != 0) break;
              var input = value(op.getInput(0), high, cache, depth + 1, monitor);
              if (input != null && input != CYCLE && !input.compressed && input.displacement == 1)
                result = input.at(1, true);
            }
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT -> {
              var input = value(op.getInput(0), high, cache, depth + 1, monitor);
              if (input != null && input != CYCLE
                  && (op.getInput(0).getSize() == node.getSize() || input.compressed)) result = input;
            }
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.PTRADD, PcodeOp.PTRSUB -> {
              var a = op.getInput(0);
              var b = op.getInput(1);
              if (op.getOpcode() == PcodeOp.INT_ADD && node.getSize() == 8) {
                var pointer = value(a, high, cache, depth + 1, monitor);
                if (pointer != null && pointer != CYCLE && pointer.compressed && heapBase(op, b, 0)) {
                  result = pointer.at(pointer.displacement, false);
                  break;
                }
                pointer = value(b, high, cache, depth + 1, monitor);
                if (pointer != null && pointer != CYCLE && pointer.compressed && heapBase(op, a, 0)) {
                  result = pointer.at(pointer.displacement, false);
                  break;
                }
              }
              if (a.isConstant() && op.getOpcode() == PcodeOp.INT_ADD) { var swap = a; a = b; b = swap; }
              if (b.isConstant()) {
                var base = value(a, high, cache, depth + 1, monitor);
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
                    result = base.at(displacement, base.compressed);
                  }
                }
              }
            }
            case PcodeOp.INDIRECT -> {
              // Only a caller-local spill across an owned helper or a validated
              // VM/Class allocation stub is type-preserving. Pointer bits can
              // move during GC; arbitrary calls and memory effects still stop.
              if (node.getAddress().isStackAddress() && node.getOffset() < 0
                  && op.getInput(1).isConstant()) {
                var effect = high.getOpRef((int) op.getInput(1).getOffset());
                boolean preserves = effect != null
                    && (effect.getOpcode() == PcodeOp.CALL || effect.getOpcode() == PcodeOp.CALLIND)
                    && (DartThreadCalls.preservesSpilledObjectType(
                            program, high.getFunction(), effect.getSeqnum().getTarget())
                        || (effect.getOpcode() == PcodeOp.CALL
                            && index.isAllocator(effect.getInput(0).getAddress())));
                if (preserves) {
                  var input = value(op.getInput(0), high, cache, depth + 1, monitor);
                  if (input != null && input != CYCLE
                      && (node.getSize() == op.getInput(0).getSize() || input.compressed)) result = input;
                }
              }
            }
            case PcodeOp.MULTIEQUAL -> {
              for (var input : op.getInputs()) {
                var incoming = value(input, high, cache, depth + 1, monitor);
                if (incoming == CYCLE) continue;
                if (incoming == null) { result = null; break; }
                result = result == null ? incoming : result.merge(incoming);
                if (result == null) break;
              }
            }
          }
        }
      }
    } finally {
      cache.active.remove(node);
      if (!cache.cyclic && result != CYCLE) cache.objects.put(node, result);
    }
    return depth == 0 && result == CYCLE ? null : result;
  }
}
