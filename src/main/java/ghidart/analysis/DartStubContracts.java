package ghidart.analysis;

import com.google.gson.JsonParser;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Recover SDK helper contracts from retained Code identities before ABI analysis.
 * This pass runs without a decompiled caller or a receiver layout.
 */
final class DartStubContracts {
  private DartStubContracts() {}

  /** L2 root identities and retained Type owners supplement helper ABI when
   * a stub falls outside L1's bounded codegen recognizers. No names from the symbol
   * tree or Thread offsets participate, and L1 needs none of these facts.
   */
  static Map<Address, DartThreadCalls.Contract> helperContracts(Program program,
      List<Function> callers, TaskMonitor monitor) throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var result = new HashMap<Address, DartThreadCalls.Contract>();
    var exported = program.getUsrPropertyManager().getStringPropertyMap(B4aFacts.CODE_FACTS);
    if (facts == null && exported == null) return result;
    var targets = new HashSet<Address>();
    for (var caller : callers) {
      for (var callee : caller.getCalledFunctions(monitor)) {
        if (!callee.isExternal()) targets.add(callee.getEntryPoint());
      }
    }
    for (var target : targets) {
      monitor.checkCancelled();
      DartThreadCalls.Contract agreed = null;
      boolean conflict = false;
      if (exported != null) {
        String evidence = exported.getString(target);
        if (evidence != null && JsonParser.parseString(evidence).getAsJsonObject().has("typeTest")) {
          agreed = typeTest();
        }
      }
      for (var code : DartObjectGraph.to(program, target)) {
        String raw = facts == null ? null : facts.getString(code.getFromAddress());
        if (raw == null || !raw.contains("\"kind\":\"Code\"")) continue;
        // A retained Type owns its generated check stub. This is structural
        // evidence, not a name prefix; ordinary Function-owned code (including
        // InstanceOf methods) must retain its own physical result convention.
        var object = JsonParser.parseString(raw).getAsJsonObject().getAsJsonObject("object");
        if (object != null) {
          Address owner = DartObjectIndex.relative(code.getFromAddress(), object.get("ownerRef").getAsInt(),
              object.get("refId").getAsInt());
          String ownerFact = facts.getString(owner);
          if (ownerFact != null && JsonParser.parseString(ownerFact).getAsJsonObject().has("type")) {
            var contract = typeTest();
            if (agreed != null && !agreed.equals(contract)) conflict = true;
            agreed = contract;
          }
        }
        for (var root : DartObjectGraph.to(program, code.getFromAddress())) {
          raw = facts.getString(root.getFromAddress());
          if (raw == null || !raw.contains("\"kind\":\"RootReference\"")) continue;
          String role = JsonParser.parseString(raw).getAsJsonObject().get("name").getAsString();
          var contract = switch (role) {
            // InitStaticFieldABI returns x0; the decoded input is x0 or x2.
            // These roots prove the helper identity, not the field's live value.
            case "stub.InitStaticField", "stub.InitLateStaticField",
                "stub.InitLateFinalStaticField", "stub.InitSharedLateStaticField",
                "object_store.init_static_field_stub",
                "object_store.init_late_static_field_stub",
                "object_store.init_late_final_static_field_stub",
                "object_store.init_shared_late_static_field_stub" ->
                    staticInitializer(program, target);
            case "stub.StackOverflowSharedWithFPURegs",
                "object_store.stack_overflow_stub_with_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_guard_fpu", List.of(), false, false, 32);
            case "stub.StackOverflowSharedWithoutFPURegs",
                "object_store.stack_overflow_stub_without_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_guard", List.of(), false, false, 0);
            // RangeErrorABI: x0 is length, x1 is index. Shared-stub
            // register saves preserve runtime state, not additional arguments.
            // GenerateRangeError boxes these two values and cannot return.
            case "stub.RangeErrorSharedWithFPURegs",
                "object_store.range_error_shared_with_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_range_error_fpu",
                        List.of("x0", "x1"), false, false, 32, true);
            case "stub.RangeErrorSharedWithoutFPURegs",
                "object_store.range_error_shared_without_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_range_error",
                        List.of("x0", "x1"), false, false, 0, true);
            case "stub.AllocateMintSharedWithFPURegs",
                "object_store.allocate_mint_with_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_mint_fpu", List.of(), true, false, 32);
            case "stub.AllocateMintSharedWithoutFPURegs",
                "object_store.allocate_mint_without_fpu_regs_stub" ->
                    new DartThreadCalls.Contract("__dart_mint", List.of(), true, false, 0);
            default -> null;
          };
          if (contract == null) continue;
          if (agreed != null && !agreed.equals(contract)) conflict = true;
          agreed = contract;
        }
      }
      if (!conflict && agreed != null) result.put(target, agreed);
    }
    return result;
  }

  /** Older SDKs pass Field in x0, newer SDKs in x2. The validated root
   * establishes the helper kind; its straight-line setup establishes storage.
   * Do not choose a historical ABI from a hash or a function's display name.
   */
  private static DartThreadCalls.Contract staticInitializer(Program program, Address target) {
    var function = program.getFunctionManager().getFunctionAt(target);
    if (function == null) return null;
    var written = new HashSet<String>();
    var incoming = new HashSet<String>();
    int count = 0;
    for (var instruction : program.getListing().getInstructions(function.getBody(), true)) {
      if (++count > 64 || instruction.getFlowType().isCall()
          || instruction.getFlowType().isJump() || instruction.getFlowType().isTerminal()) break;
      for (var input : instruction.getInputObjects()) {
        if (!(input instanceof ghidra.program.model.lang.Register register)) continue;
        String name = register.getBaseRegister().getName();
        if ((name.equals("x0") || name.equals("x2")) && !written.contains(name)) incoming.add(name);
      }
      for (var output : instruction.getResultObjects()) {
        if (output instanceof ghidra.program.model.lang.Register register) {
          written.add(register.getBaseRegister().getName());
        }
      }
    }
    if (incoming.size() != 1) return null;
    String input = incoming.iterator().next();
    return new DartThreadCalls.Contract("__dart_call_static_init_" + input,
        List.of(input), true, false, 0);
  }

  private static DartThreadCalls.Contract typeTest() {
    return new DartThreadCalls.Contract("__dart_type_test",
        List.of("x0", "x1", "x2", "x3", "x8"), false, false, 0);
  }

  /** Restore only the SDK allocation result, not a logical Dart signature.
   * Native recovery can otherwise combine stale x0/x1 into a 16-byte return.
   * The same Class-owned Code fact used for provenance proves result x0.
   * L1 alone has no such fact and follows its existing machine-only path.
   */
  static int allocationReturns(Program program, List<Function> functions, TaskMonitor monitor)
      throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var exported = program.getUsrPropertyManager().getStringPropertyMap(B4aFacts.CODE_FACTS);
    if (facts == null && exported == null) return 0;
    int changed = 0;
    for (var function : functions) {
      monitor.checkCancelled();
      if (function.isExternal() || function.hasNoReturn()
          || !function.getSignatureSource().isLowerOrEqualPriorityThan(
              SourceType.ANALYSIS)
          || !function.getReturn().getSource().isLowerOrEqualPriorityThan(
              SourceType.ANALYSIS)) continue;
      String evidence = exported == null ? null : exported.getString(function.getEntryPoint());
      boolean allocation = evidence != null && JsonParser.parseString(evidence).getAsJsonObject().has("allocationCid");
      for (var ref : DartObjectGraph.to(program, function.getEntryPoint())) {
        String json = facts == null ? null : facts.getString(ref.getFromAddress());
        if (json == null || !json.contains("\"kind\":\"Code\"")) continue;
        var code = JsonParser.parseString(json).getAsJsonObject().getAsJsonObject("object");
        if (code == null) continue;
        Address owner = DartObjectIndex.relative(ref.getFromAddress(), code.get("ownerRef").getAsInt(), code.get("refId").getAsInt());
        String declaration = facts.getString(owner);
        allocation |= declaration != null && declaration.contains("\"kind\":\"Class\"");
        // SDK allocation helpers can have null Code.owner (and tail-call a
        // runtime-filled THR target). A validated root role still defines their
        // x0 result; neither a user-visible name nor a guessed THR offset does.
        for (var root : DartObjectGraph.to(program, ref.getFromAddress())) {
          String raw = facts.getString(root.getFromAddress());
          if (raw == null || !raw.contains("\"kind\":\"RootReference\"")) continue;
          String role = JsonParser.parseString(raw).getAsJsonObject().get("name").getAsString();
          // AllocateArrayABI::kResultReg and the ordinary allocation ABI are R0.
          // Shared Mint/FPU helpers have different contracts and are excluded.
          allocation |= Set.of("stub.AllocateArray", "stub.AllocateGrowableArray",
              "object_store.allocate_array_stub").contains(role);
        }
      }
      if (!allocation) continue;
      try {
        var storage = new ghidra.program.model.listing.VariableStorage(program, program.getRegister("x0"));
        if (function.getReturnType().getLength() == 8
            && function.getReturn().getVariableStorage().equals(storage)) continue;
        function.setReturn(ghidra.program.model.data.Undefined8DataType.dataType,
            storage, SourceType.ANALYSIS);
        changed++;
      } catch (ghidra.util.exception.InvalidInputException e) {
        throw new IllegalStateException("Cannot apply proved allocation return at " + function.getEntryPoint(), e);
      }
    }
    return changed;
  }
}
