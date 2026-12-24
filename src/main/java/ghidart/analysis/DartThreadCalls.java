package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Own Ghidra call-site overrides, including shared tails and edited signatures. */
final class DartThreadCalls {
  private DartThreadCalls() {}

  interface Helpers {
    boolean isSharedTail(Function tail);
    default void prepareSharedTail(Function tail) {}
    Contract recognize(Function caller, Instruction call) throws CancelledException;
  }

  interface Contract {
    String name();
    List<String> parameters();
    default List<DataType> parameterTypes() { return null; }
    default String comment() { return null; }
    DataType returnType();
    boolean noReturn();
    String prototype(Program program);
  }

  private static final String HELPER_CALLS = "ghidart.L1.helperCalls";
  private static final String FRAME_HELPERS = "ghidart.L1.frameHelpers";

  static Long frameSlot(Program program, Function function) {
    return switch (DartTarget.of(program)) {
      case X64 -> {
        var effect = DartX64Helpers.frameEffect(program, function);
        yield effect == null ? null : effect.slot();
      }
      case ARM64 -> {
        var effect = DartArm64Helpers.frameEffect(program, function);
        yield effect == null ? null : effect.slot();
      }
    };
  }

  /** True when {@code function} is a structurally proved InitSuspendableFunctionStub
   * (InitAsync / InitAsyncStar / InitSyncStar), whose callers always return a
   * boxed Future/Stream/Iterable word even if their body loops forever.
   */
  static boolean isSuspendInit(Program program, Function function) {
    if (program == null || function == null) return false;
    return switch (DartTarget.of(program)) {
      case X64 -> {
        var effect = DartX64Helpers.frameEffect(program, function);
        yield effect != null && effect.init();
      }
      case ARM64 -> {
        var effect = DartArm64Helpers.frameEffect(program, function);
        yield effect != null && effect.init();
      }
    };
  }

  /** True when {@code function} directly calls a proved InitSuspendableFunctionStub. */
  static boolean callsSuspendInit(Program program, Function function) {
    if (program == null || function == null) return false;
    var manager = program.getFunctionManager();
    for (var ins : program.getListing().getInstructions(function.getBody(), true)) {
      if (!ins.getFlowType().isCall() || ins.getFlowType().isComputed()) continue;
      var flows = ins.getFlows();
      if (flows.length != 1) continue;
      var callee = manager.getFunctionAt(flows[0]);
      if (callee != null && !callee.isExternal() && isSuspendInit(program, callee)) return true;
    }
    return false;
  }

  /** True when {@code function} is a structurally proved SuspendStub (Await /
   * YieldAsyncStar / YieldSyncStar). In hardware it pops both its own frame and
   * its caller's frame and returns the Future/Stream/Iterable directly to the
   * caller's caller, so any function calling it may return even without a `ret`.
   */
  static boolean isSuspendPoint(Program program, Function function) {
    if (program == null || function == null) return false;
    return switch (DartTarget.of(program)) {
      case X64 -> {
        var effect = DartX64Helpers.frameEffect(program, function);
        yield effect != null && !effect.init();
      }
      case ARM64 -> {
        var effect = DartArm64Helpers.frameEffect(program, function);
        yield effect != null && !effect.init();
      }
    };
  }

  /** Reuse the same contracts for independently validated L2 SDK roles. */
  static int recoverContracts(Program program, List<Function> callers, TaskMonitor monitor,
      MessageLog log, Map<Address, DartStubContracts.Role> provedRoles,
      DartArgumentCalls argumentsAtCall) throws CancelledException {
    var properties = program.getUsrPropertyManager();
    var generated = properties.getStringPropertyMap(HELPER_CALLS);
    if (generated == null) {
      try {
        generated = properties.createStringPropertyMap(HELPER_CALLS);
      } catch (ghidra.util.exception.DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    int recovered = 0;
    Helpers helpers = switch (DartTarget.of(program)) {
      case X64 -> new DartX64Helpers(program, provedRoles);
      case ARM64 -> new DartArm64Helpers(program, monitor, provedRoles);
    };
    for (Function caller : callers) {
      if (helpers.isSharedTail(caller)) helpers.prepareSharedTail(caller);
      var callBody = new ghidra.program.model.address.AddressSet(caller.getBody());
      // The decompiler follows shared return tails without transferring body ownership.
      // Apply their call-site ABI in this caller's override namespace too.
      for (var instruction : program.getListing().getInstructions(caller.getBody(), true)) {
        if (!instruction.getFlowType().isJump() || instruction.getFlowType().isConditional()
            || instruction.getFlows().length != 1) continue;
        var tail = program.getFunctionManager().getFunctionAt(instruction.getFlows()[0]);
        if (tail != null && helpers.isSharedTail(tail)) {
          helpers.prepareSharedTail(tail);
          callBody.add(tail.getBody());
        }
      }
      // Body edits and instruction removal can hide old call sites from the
      // instruction iterator. Inspect our namespace facts before visiting code.
      removeOwned(program, caller, generated, (site, signature) ->
          !callBody.contains(site) || program.getListing().getInstructionAt(site) == null);
      var deferredRegisterDispatch = new ArrayList<Instruction>();
      var instructions = program.getListing().getInstructions(callBody, true);
      while (instructions.hasNext()) {
        monitor.checkCancelled();
        Instruction call = instructions.next();
        discardShadowedContract(program, caller, call.getAddress(), generated);
        var existing = DartRuntimeCalls.callSignature(program, caller, call.getAddress());
        boolean owned = existing != null
            && fingerprint(existing).equals(ownedFingerprint(generated, caller, call.getAddress()));
        if (existing != null && !owned) {
          continue;
        }
        if (!call.getFlowType().isCall()) {
          if (owned) {
            clearContract(program, caller, call.getAddress(), generated);
          }
          continue;
        }
        var contract = helpers.recognize(caller, call);
        if (contract == null) contract = argumentsAtCall.recognize(caller, call);
        if (contract == null) {
          if (call.getFlowType().isComputed()) {
            deferredRegisterDispatch.add(call);
          } else if (owned) {
            clearContract(program, caller, call.getAddress(), generated);
          }
          continue;
        }
        if (applyContract(program, caller, call, contract, existing, owned, false, generated, monitor, log)) {
          recovered++;
        }
      }
      // Run register-passed GDT dispatch recovery after all helper contracts in
      // this caller are installed (so stack-overflow slow-path guards at the end
      // of the function already report register preservation to liveness checks).
      for (Instruction call : deferredRegisterDispatch) {
        monitor.checkCancelled();
        var existing = DartRuntimeCalls.callSignature(program, caller, call.getAddress());
        String record = ownedEntry(generated, caller, call.getAddress());
        boolean owned = existing != null && fingerprint(existing).equals(stripTag(record));
        if (existing != null && !owned) continue;
        // Preserve a sharper concrete target signature already upgraded by DartDispatchCalls.
        if (owned && isConcreteTag(record)) continue;
        var contract = argumentsAtCall.registerDispatchContract(caller, call);
        if (contract == null) {
          if (owned) clearContract(program, caller, call.getAddress(), generated);
          continue;
        }
        if (applyContract(program, caller, call, contract, existing, owned, true, generated, monitor, log)) {
          recovered++;
        }
      }
    }
    return recovered;
  }

  private static boolean applyContract(Program program, Function caller, Instruction call,
      Contract contract, ghidra.program.model.listing.FunctionSignature existing, boolean owned,
      boolean heuristicDispatch, ghidra.program.model.util.StringPropertyMap generated,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    String name = contract.name();
    var paramTypes = contract.parameterTypes();
    if (owned && name.equals(existing.getCallingConventionName())
        && isHeuristicTag(ownedEntry(generated, caller, call.getAddress())) == heuristicDispatch
        && contract.parameters().equals(java.util.Arrays.stream(existing.getArguments())
            .map(ghidra.program.model.data.ParameterDefinition::getName).toList())
        && contract.noReturn() == existing.hasNoReturn()
        && sameTypes(existing, contract.returnType(), paramTypes)) {
      applyPreComment(program, call.getAddress(), contract.comment());
      return false;
    }
    if (owned) {
      clearContract(program, caller, call.getAddress(), generated);
    }
    if (!caller.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) {
      return false;
    }
    var arguments = contract.parameters();
    try {
      String xml = contract.prototype(program);
      if (xml != null) {
        var prior = ghidra.program.database.SpecExtension.getCompilerSpecExtension(
            program, ghidra.program.database.SpecExtension.Type.PROTOTYPE_MODEL, name);
        if (prior != null && !prior.equals(xml)) {
          log.appendMsg("Dart ABI", "Existing helper convention differs: " + name);
          return false;
        }
        if (prior == null) {
          new ghidra.program.database.SpecExtension(program).addReplaceCompilerSpecExtension(
              xml, monitor);
        }
      }
      var signature = new ghidra.program.model.data.FunctionDefinitionDataType(
          name, program.getDataTypeManager());
      signature.setCallingConvention(name);
      signature.setNoReturn(contract.noReturn());
      signature.setReturnType(contract.returnType());
      var parameters = new ArrayList<ghidra.program.model.data.ParameterDefinition>();
      for (int i = 0; i < arguments.size(); i++) {
        DataType type = paramTypes != null && i < paramTypes.size()
            ? paramTypes.get(i) : ghidra.program.model.data.Undefined8DataType.dataType;
        parameters.add(new ghidra.program.model.data.ParameterDefinitionImpl(
            arguments.get(i), type, null));
      }
      signature.setArguments(
          parameters.toArray(ghidra.program.model.data.ParameterDefinition[] ::new));
      installWithTag(program, caller, call.getAddress(), signature, heuristicDispatch ? "H:" : "");
      applyPreComment(program, call.getAddress(), contract.comment());
      return true;
    } catch (ghidra.util.exception.InvalidInputException | ghidra.framework.store.LockException
        | org.xml.sax.SAXException | ghidra.xml.XmlParseException e) {
      log.appendMsg("Dart ABI",
          "Helper contract rejected at " + call.getAddress() + ": " + e.getMessage());
      return false;
    }
  }

  private static boolean sameTypes(ghidra.program.model.listing.FunctionSignature existing,
      DataType expectedReturn, List<DataType> expectedParams) {
    if (!sameDataType(existing.getReturnType(), expectedReturn)) return false;
    var actual = existing.getArguments();
    for (int i = 0; i < actual.length; i++) {
      DataType expected = expectedParams != null && i < expectedParams.size()
          ? expectedParams.get(i) : ghidra.program.model.data.Undefined8DataType.dataType;
      if (!sameDataType(actual[i].getDataType(), expected)) return false;
    }
    return true;
  }

  private static boolean sameDataType(DataType a, DataType b) {
    if (a == b) return true;
    if (a == null || b == null) return false;
    return a.isEquivalent(b);
  }

  static void install(Program program, Function caller, Address site,
      ghidra.program.model.data.FunctionDefinitionDataType signature) throws InvalidInputException {
    installWithTag(program, caller, site, signature, "");
  }

  static void installConcreteDispatch(Program program, Function caller, Address site,
      ghidra.program.model.data.FunctionDefinitionDataType signature) throws InvalidInputException {
    installWithTag(program, caller, site, signature, "D:");
  }

  static void installHeuristicDispatch(Program program, Function caller, Address site,
      ghidra.program.model.data.FunctionDefinitionDataType signature) throws InvalidInputException {
    installWithTag(program, caller, site, signature, "H:");
  }

  static boolean isHeuristicDispatch(Program program, Function caller, Address site) {
    var generated = program.getUsrPropertyManager().getStringPropertyMap(HELPER_CALLS);
    String entry = ownedEntry(generated, caller, site);
    if (!isHeuristicTag(entry)) return false;
    var existing = DartRuntimeCalls.callSignature(program, caller, site);
    return existing != null && fingerprint(existing).equals(stripTag(entry));
  }

  private static void installWithTag(Program program, Function caller, Address site,
      ghidra.program.model.data.FunctionDefinitionDataType signature, String tag)
      throws InvalidInputException {
    var generated = program.getUsrPropertyManager().getStringPropertyMap(HELPER_CALLS);
    if (generated == null) {
      try {
        generated = program.getUsrPropertyManager().createStringPropertyMap(HELPER_CALLS);
      } catch (ghidra.util.exception.DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    var existing = DartRuntimeCalls.callSignature(program, caller, site);
    if (existing != null && fingerprint(existing).equals(ownedFingerprint(generated, caller, site))) {
      var old = DartRuntimeCalls.overrideSymbol(program, caller, site);
      if (old != null) old.delete();
    }
    // writeOverride(clearold=true) deletes other functions' symbols at
    // this address. Dart shared tails legitimately have several owners.
    var namespace = ghidra.program.model.pcode.HighFunction.findCreateOverrideSpace(caller);
    new ghidra.program.model.pcode.DataTypeSymbol(signature, "prt",
        ghidra.program.model.pcode.HighFunctionDBUtil.AUTO_CAT).writeSymbol(
            program.getSymbolTable(), site, namespace,
            program.getDataTypeManager(), false);
    var written = DartRuntimeCalls.callSignature(program, caller, site);
    if (written != null) {
      saveFingerprint(generated, caller, site, tag + fingerprint(written));
    }
  }

  // Concrete dispatch contracts depend on the caller's SSA. Withdraw them along
  // with value facts, even if the next run skips the ABI pass, without disturbing
  // L1 machine-level heuristic dispatch overrides owned by DartAbiAnalyzer.
  static void clearDispatch(Program program, Function caller) {
    var generated = program.getUsrPropertyManager().getStringPropertyMap(HELPER_CALLS);
    if (generated == null) return;
    var convention = program.getCompilerSpec().getDefaultCallingConvention().getName();
    removeOwned(program, caller, generated, (site, signature) ->
        !isHeuristicTag(ownedEntry(generated, caller, site))
            && (convention.equals(signature.getCallingConventionName())
                || "__dart_pair".equals(signature.getCallingConventionName())));
  }

  private static void removeOwned(Program program, Function caller,
      ghidra.program.model.util.StringPropertyMap generated,
      java.util.function.BiPredicate<Address, ghidra.program.model.listing.FunctionSignature> stale) {
    var space = ghidra.program.model.pcode.HighFunction.findOverrideSpace(caller);
    if (space == null) return;
    var sites = new java.util.HashSet<Address>();
    for (var symbol : program.getSymbolTable().getSymbols(space)) {
      var site = symbol.getAddress();
      if (ownedFingerprint(generated, caller, site) != null) sites.add(site);
    }
    for (var site : sites) {
      discardShadowedContract(program, caller, site, generated);
      var signature = DartRuntimeCalls.callSignature(program, caller, site);
      if (signature != null && stale.test(site, signature)
          && fingerprint(signature).equals(ownedFingerprint(generated, caller, site))) {
        clearContract(program, caller, site, generated);
      }
    }
  }

  /** A shared tail has one instruction address but several caller namespaces.
   * Keep their ownership independently so reanalyzing one caller cannot orphan
   * another's generated override. Read old single-owner records in place.
   */
  private static String ownedEntry(ghidra.program.model.util.StringPropertyMap map,
      Function caller, Address site) {
    if (map == null) return null;
    String raw = map.getString(site);
    if (raw == null) return null;
    if (!raw.startsWith("{")) return caller.getBody().contains(site) ? raw : null;
    var owners = com.google.gson.JsonParser.parseString(raw).getAsJsonObject();
    var value = owners.get(caller.getEntryPoint().toString());
    return value == null ? null : value.getAsString();
  }

  private static String stripTag(String entry) {
    if (entry == null) return null;
    if (entry.startsWith("H:") || entry.startsWith("D:")) return entry.substring(2);
    return entry;
  }

  private static boolean isConcreteTag(String entry) {
    return entry != null && entry.startsWith("D:");
  }

  private static boolean isHeuristicTag(String entry) {
    return entry != null && entry.startsWith("H:");
  }

  private static String ownedFingerprint(ghidra.program.model.util.StringPropertyMap map,
      Function caller, Address site) {
    return stripTag(ownedEntry(map, caller, site));
  }

  private static void saveFingerprint(ghidra.program.model.util.StringPropertyMap map,
      Function caller, Address site, String fingerprint) {
    String raw = map.getString(site);
    var owners = raw != null && raw.startsWith("{")
        ? com.google.gson.JsonParser.parseString(raw).getAsJsonObject() : new com.google.gson.JsonObject();
    if (raw != null && !raw.startsWith("{")) {
      var owner = caller.getProgram().getFunctionManager().getFunctionContaining(site);
      if (owner != null) owners.addProperty(owner.getEntryPoint().toString(), raw);
    }
    String key = caller.getEntryPoint().toString();
    if (fingerprint == null) owners.remove(key);
    else owners.addProperty(key, fingerprint);
    if (owners.isEmpty()) map.remove(site);
    else map.add(site, owners.toString());
  }

  // A generated input layout says nothing about the returned object. Keep
  // edited and third-party overrides opaque, even with the same convention.
  static boolean blocksResult(Program program, Function caller, Address site) {
    var signature = DartRuntimeCalls.callSignature(program, caller, site);
    return signature != null && blocksResult(program, caller, site, signature);
  }

  static boolean blocksResult(Program program, Function caller, Address site,
      ghidra.program.model.listing.FunctionSignature signature) {
    var owned = program.getUsrPropertyManager().getStringPropertyMap(HELPER_CALLS);
    if (owned == null) return true;
    String entry = ownedEntry(owned, caller, site);
    if (entry == null || !fingerprint(signature).equals(stripTag(entry))) return true;
    if (isHeuristicTag(entry)) return false;
    return !DartArgumentCalls.inputsOnly(signature.getCallingConventionName());
  }

  private static String fingerprint(ghidra.program.model.listing.FunctionSignature signature) {
    return signature.getPrototypeString(true) + (signature.hasNoReturn() ? " [noreturn]" : "");
  }

  /** Recognized guards, barriers and Mint helpers can relocate an object during
   * GC, but do not replace the caller's spilled object with another class.
   * This is a type-preservation fact, not a claim that its pointer bits or heap
   * fields stay unchanged. Only our unchanged contracts from machine evidence
   * or validated L2 roles qualify; arbitrary calls and edited overrides do not.
   */
  static boolean preservesSpilledObjectType(Program program, Function caller, Address site) {
    var owned = program.getUsrPropertyManager().getStringPropertyMap(HELPER_CALLS);
    String saved = owned == null ? null : ownedFingerprint(owned, caller, site);
    if (saved == null) return false;
    var space = ghidra.program.model.pcode.HighFunction.findOverrideSpace(caller);
    int overrides = 0;
    for (var symbol : program.getSymbolTable().getSymbols(site)) {
      if (space != null && symbol.getParentNamespace().equals(space)
          && ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol) != null) overrides++;
    }
    if (overrides != 1) return false;
    var signature = DartRuntimeCalls.callSignature(program, caller, site);
    if (signature == null || signature.hasNoReturn() || !saved.equals(fingerprint(signature))) return false;
    return DartStubContracts.preservesSpill(signature.getCallingConventionName());
  }

  /**
   * Callers of Ghidra's override API may add a second symbol
   * instead of replacing the original. Withdraw only our fingerprinted fact,
   * leaving the other prototype as authoritative rather than choosing by order.
   */
  private static void discardShadowedContract(Program program, Function caller, Address address,
      ghidra.program.model.util.StringPropertyMap generated) {
    String fingerprint = ownedFingerprint(generated, caller, address);
    var space = ghidra.program.model.pcode.HighFunction.findOverrideSpace(caller);
    if (fingerprint == null || space == null) {
      return;
    }
    var owned = new ArrayList<ghidra.program.model.symbol.Symbol>();
    boolean other = false;
    for (var symbol : program.getSymbolTable().getSymbols(address)) {
      if (!symbol.getParentNamespace().equals(space)) {
        continue;
      }
      var value = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (value == null
          || !(value.getDataType()
                   instanceof ghidra.program.model.listing.FunctionSignature signature)) {
        continue;
      }
      if (fingerprint.equals(fingerprint(signature))) {
        owned.add(symbol);
      } else
        other = true;
    }
    if (other) {
      owned.forEach(ghidra.program.model.symbol.Symbol::delete);
      saveFingerprint(generated, caller, address, null);
    }
  }

  private static final String PRE_COMMENTS = "ghidart.preComments.v1";

  private static void applyPreComment(Program program, Address site, String comment) {
    if (comment == null) return;
    var listing = program.getListing();
    var ownedMap = program.getUsrPropertyManager().getStringPropertyMap(PRE_COMMENTS);
    String owned = ownedMap == null ? null : ownedMap.getString(site);
    String existing = listing.getComment(ghidra.program.model.listing.CommentType.PRE, site);
    if (existing == null || existing.equals(owned)) {
      if (!comment.equals(existing)) {
        listing.setComment(site, ghidra.program.model.listing.CommentType.PRE, comment);
      }
      if (ownedMap == null) {
        try {
          ownedMap = program.getUsrPropertyManager().createStringPropertyMap(PRE_COMMENTS);
        } catch (ghidra.util.exception.DuplicateNameException e) {
          throw new IllegalStateException(e);
        }
      }
      ownedMap.add(site, comment);
    } else if (owned != null) {
      // User modified the PRE comment; relinquish ownership and never overwrite.
      ownedMap.remove(site);
    }
  }

  /** Remove only our unchanged call-site fact, never a user-edited prototype or comment. */
  private static void clearContract(Program program, Function caller, Address address,
      ghidra.program.model.util.StringPropertyMap generated) {
    var ownedMap = program.getUsrPropertyManager().getStringPropertyMap(PRE_COMMENTS);
    String owned = ownedMap == null ? null : ownedMap.getString(address);
    var existing = program.getListing().getComment(ghidra.program.model.listing.CommentType.PRE, address);
    if (existing != null && existing.equals(owned)) {
      program.getListing().setComment(address, ghidra.program.model.listing.CommentType.PRE, null);
    }
    if (ownedMap != null && owned != null) {
      ownedMap.remove(address);
    }
    var symbol = DartRuntimeCalls.overrideSymbol(program, caller, address);
    if (symbol != null) {
      symbol.delete();
    }
    saveFingerprint(generated, caller, address, null);
    if (DartAbiAnalyzer.automatic(caller)) {
      caller.setSignatureSource(SourceType.DEFAULT);
      try {
        caller.setReturnType(ghidra.program.model.data.DataType.DEFAULT, SourceType.DEFAULT);
      } catch (InvalidInputException e) {
        throw new IllegalStateException(e);
      }
    }
  }

  static void updateFrameFixup(Program program, Function function, Long slot) {
    if (function == null) return;
    var map = program.getUsrPropertyManager().getStringPropertyMap(FRAME_HELPERS);
    String fixup = function.getCallFixup();
    if (slot == null) {
      if (map != null && map.hasProperty(function.getEntryPoint())) {
        if (DartPcodeInjectLibrary.FRAME_EFFECT.equals(fixup)) function.setCallFixup(null);
        map.remove(function.getEntryPoint());
      }
    } else if (fixup == null || DartPcodeInjectLibrary.FRAME_EFFECT.equals(fixup)) {
      if (map == null) {
        try { map = program.getUsrPropertyManager().createStringPropertyMap(FRAME_HELPERS); }
        catch (ghidra.util.exception.DuplicateNameException e) { throw new IllegalStateException(e); }
      }
      function.setCallFixup(DartPcodeInjectLibrary.FRAME_EFFECT);
      map.add(function.getEntryPoint(), Long.toString(slot));
    }
  }
}
