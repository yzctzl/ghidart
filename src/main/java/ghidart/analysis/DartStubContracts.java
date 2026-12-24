package ghidart.analysis;

import com.google.gson.JsonParser;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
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
public final class DartStubContracts {
  private DartStubContracts() {}

  /** Structurally proved per-register sub-entry inside WriteBarrierWrappersStub. */
  public record WrapperEntry(Address entry, Address end, String register, long threadOffset) {}

  /** Structurally decode every per-register write-barrier wrapper inside a
   * validated WriteBarrierWrappers payload. Returns empty unless every
   * non-padding instruction in [start..end] belongs to a consistent wrapper set.
   */
  public static List<WrapperEntry> writeBarrierWrappers(Program program, Address start, Address end) {
    if (program == null || start == null || end == null || start.compareTo(end) > 0) {
      return List.of();
    }
    return switch (DartTarget.of(program)) {
      case X64 -> DartX64Helpers.writeBarrierWrappers(program, start, end);
      case ARM64 -> DartArm64Helpers.writeBarrierWrappers(program, start, end);
    };
  }

  /** Structurally verify an already-split single WriteBarrierWrapper function
   * and return its source object register (e.g. "RDX", "x2"), or null if unproved.
   */
  public static String writeBarrierWrapperRegister(Program program, Function function) {
    if (program == null || function == null) return null;
    return switch (DartTarget.of(program)) {
      case X64 -> DartX64Helpers.writeBarrierWrapperRegister(program, function);
      case ARM64 -> DartArm64Helpers.writeBarrierWrapperRegister(program, function);
    };
  }

  /** Canonical write-barrier wrapper calling convention name for {@code target} and {@code register}. */
  public static String writeBarrierConvention(DartTarget target, String register) {
    return (target == DartTarget.ARM64 ? "__dart_arm64_barrier_" : "__dart_barrier_") + register;
  }

  /** Parameter names for a per-register write-barrier wrapper (value-only when object==value reg). */
  public static List<String> writeBarrierParams(DartTarget target, String register) {
    boolean singleInput = target == DartTarget.ARM64 ? "x0".equals(register) : "RAX".equals(register);
    return singleInput ? List.of("value") : List.of("value", "object");
  }

  public static String guardConvention(DartTarget target) {
    return conventionName(target, Role.GUARD);
  }

  public static String arrayBarrierConvention(DartTarget target) {
    return conventionName(target, Role.ARRAY_BARRIER);
  }

  public static String writeBarrierEntryConvention(DartTarget target) {
    return target == DartTarget.X64 ? writeBarrierConvention(DartTarget.X64, "RDX") : null;
  }

  /** Apply the proved WriteBarrierWrapper calling convention directly onto a
   * split wrapper function so all callers inherit its save-all GPR semantics
   * during Auto-Analysis without needing per-callsite ABI overrides.
   */
  public static boolean applyWriteBarrierPrototype(Program program, Function function, String register) {
    if (program == null || function == null || register == null || register.isBlank()) return false;
    var target = DartTarget.of(program);
    return applyFixedPrototype(program, function,
        writeBarrierConvention(target, register),
        writeBarrierParams(target, register), VoidDataType.dataType, false);
  }

  /** Publish proved fixed-ABI calling conventions directly onto runtime stub
   * functions (AllocateMint, ArrayWriteBarrier, WriteBarrierWrappers,
   * StackOverflow, Error stubs, and TypeTestingStubs) during Auto-Analysis.
   */
  public static int publishStubPrototypes(Program program, String scope,
      Map<String, Address> rootTargets, Set<Address> typeTestTargets, TaskMonitor monitor)
      throws CancelledException {
    var target = DartTarget.of(program);
    var fm = program.getFunctionManager();
    var resolved = new HashMap<Address, Role>();
    var conflicted = new HashSet<Address>();
    if (typeTestTargets != null) {
      for (Address addr : typeTestTargets) {
        monitor.checkCancelled();
        if (addr != null) resolved.put(addr, Role.TYPE_TEST);
      }
    }
    if (rootTargets != null) {
      for (var entry : rootTargets.entrySet()) {
        monitor.checkCancelled();
        Role role = roleForRoot(entry.getKey());
        if (role == null || role == Role.STATIC_INIT) continue;
        Address addr = entry.getValue();
        if (addr == null) continue;
        Role prev = resolved.get(addr);
        if (prev != null && prev != role) conflicted.add(addr);
        else resolved.put(addr, role);
      }
    }
    int updated = 0;
    for (var entry : resolved.entrySet()) {
      monitor.checkCancelled();
      if (conflicted.contains(entry.getKey())) continue;
      Function fn = fm.getFunctionAt(entry.getKey());
      if (fn == null) continue;
      var spec = contract(program, entry.getKey(), entry.getValue());
      if (spec != null && applyFixedPrototype(program, fn, spec.name(), spec.parameters(),
          spec.parameterTypes(), spec.returnType(), spec.noReturn())) {
        updated++;
      }
    }
    // Also attach proved __dart_barrier_<REG> contracts to split WriteBarrierWrappers.
    var runtime = ghidart.listing.DartNamespaces.findNamespace(program, program.getGlobalNamespace(), "Runtime");
    var scopeNs = ghidart.listing.DartNamespaces.findNamespace(program, runtime, scope);
    if (scopeNs != null) {
      for (var sym : program.getSymbolTable().getSymbols(scopeNs)) {
        monitor.checkCancelled();
        if (sym.getSymbolType() != ghidra.program.model.symbol.SymbolType.FUNCTION) continue;
        if (!sym.getName().startsWith("write_barrier_wrapper_")) continue;
        Function fn = fm.getFunctionAt(sym.getAddress());
        String reg = writeBarrierWrapperRegister(program, fn);
        if (reg != null && applyWriteBarrierPrototype(program, fn, reg)) {
          updated++;
        }
      }
    }
    return updated;
  }

  private static boolean applyFixedPrototype(Program program, Function function,
      String callingConvention, List<String> paramNames, DataType returnType, boolean noReturn) {
    return applyFixedPrototype(program, function, callingConvention, paramNames, null, returnType, noReturn);
  }

  private static boolean applyFixedPrototype(Program program, Function function,
      String callingConvention, List<String> paramNames, List<DataType> paramTypes,
      DataType returnType, boolean noReturn) {
    if (function == null || function.isExternal()) return false;
    if (!function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) return false;
    if (program.getCompilerSpec().getCallingConvention(callingConvention) == null) return false;
    try {
      var params = new java.util.ArrayList<ghidra.program.model.listing.Parameter>(paramNames.size());
      for (int i = 0; i < paramNames.size(); i++) {
        DataType type = paramTypes != null && i < paramTypes.size()
            ? paramTypes.get(i) : Undefined8DataType.dataType;
        params.add(new ghidra.program.model.listing.ParameterImpl(paramNames.get(i), type, program));
      }
      var ret = new ghidra.program.model.listing.ReturnParameterImpl(returnType, program);
      function.updateFunction(callingConvention, ret, params,
          Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.ANALYSIS);
      if (noReturn && !function.hasNoReturn()) {
        function.setNoReturn(true);
      }
      return true;
    } catch (ghidra.util.exception.InvalidInputException | ghidra.util.exception.DuplicateNameException e) {
      return false;
    }
  }

  enum Role {
    TYPE_TEST, SUBTYPE_TEST_CACHE, INSTANCE_OF, INSTANTIATE_TYPE, ASSERT_SUBTYPE,
    DOUBLE_TO_INTEGER,
    STATIC_INIT, GUARD, GUARD_FPU, RANGE_ERROR, RANGE_ERROR_FPU, MINT, MINT_FPU,
    ARRAY_BARRIER, NULL_ERROR, LATE_INITIALIZATION_ERROR, THROW, RETHROW
  }

  // Keep the signature and control-flow effects independent of physical storage.
  // The built-in compiler models describe which registers survive each call.
  record Fixed(Role role, String name, List<String> parameters, List<DataType> parameterTypes,
      DataType returnType, boolean noReturn) implements DartThreadCalls.Contract {
    Fixed(Role role, String name, List<String> parameters, DataType returnType, boolean noReturn) {
      this(role, name, parameters, null, returnType, noReturn);
    }
    public String prototype(Program program) { return null; }
  }

  /** Dynamic inline TypeTestingStub call (e.g. TypeParameter resolved at runtime
   * from TypeArguments): takes (instance, dst_type) in TypeTestABI while preserving
   * instance and type arguments across the check.
   */
  static DartThreadCalls.Contract inlineTypeTest() {
    return new Fixed(Role.TYPE_TEST, "__dart_type_test",
        List.of("instance", "dst_type"), VoidDataType.dataType, false);
  }

  static DartThreadCalls.Contract contract(Program program, Address target, Role role) {
    if (role == Role.SUBTYPE_TEST_CACHE) return subtypeTestCache(program, target);
    return fixed(DartTarget.of(program), role);
  }

  /** Subtype1..7TestCache share SubtypeTestCacheABI (output in x7/R8, inputs
   * in (instance, cache[, instantiator_ta[, function_ta]])). Inspect the stub's
   * own body to decide how many type-argument inputs it actually consumes so
   * 1/2-input caches never capture unrelated caller registers.
   */
  static Fixed subtypeTestCache(Program program, Address target) {
    var arch = DartTarget.of(program);
    var instReg = program.getRegister(arch == DartTarget.ARM64 ? "x2" : "RDX");
    var funcReg = program.getRegister(arch == DartTarget.ARM64 ? "x1" : "RCX");
    boolean readsInst = false;
    boolean readsFunc = false;
    var fn = program.getFunctionManager().getFunctionAt(target);
    if (fn != null && instReg != null && funcReg != null) {
      var instBase = instReg.getBaseRegister();
      var funcBase = funcReg.getBaseRegister();
      int count = 0;
      for (var ins : program.getListing().getInstructions(fn.getBody(), true)) {
        if (++count > 256) break;
        for (Object in : ins.getInputObjects()) {
          if (in instanceof ghidra.program.model.lang.Register reg) {
            var base = reg.getBaseRegister();
            if (base.equals(instBase)) readsInst = true;
            if (base.equals(funcBase)) readsFunc = true;
          }
        }
        if (readsInst && readsFunc) break;
      }
    }
    List<String> params = readsFunc
        ? List.of("instance", "cache", "instantiator_ta", "function_ta")
        : readsInst ? List.of("instance", "cache", "instantiator_ta")
            : List.of("instance", "cache");
    return new Fixed(Role.SUBTYPE_TEST_CACHE, "__dart_subtype_cache", params,
        Undefined8DataType.dataType, false);
  }

  static String conventionName(DartTarget target, Role role) {
    String prefix = target == DartTarget.ARM64 ? "__dart_arm64_" : "__dart_";
    return switch (role) {
      case GUARD_FPU -> prefix + "stack_check";
      case GUARD, NULL_ERROR -> prefix + "guard";
      case LATE_INITIALIZATION_ERROR -> prefix + "late_error";
      case THROW, RETHROW -> prefix + "throw";
      case MINT -> prefix + "mint";
      case MINT_FPU -> prefix + "mint_fpu";
      case ARRAY_BARRIER -> prefix + "array_barrier";
      case RANGE_ERROR, RANGE_ERROR_FPU -> prefix + "range_error";
      case TYPE_TEST -> "__dart_type_test";
      case SUBTYPE_TEST_CACHE -> "__dart_subtype_cache";
      case INSTANCE_OF -> "__dart_instance_of";
      case INSTANTIATE_TYPE -> "__dart_instantiate_type";
      case ASSERT_SUBTYPE -> "__dart_assert_subtype";
      case DOUBLE_TO_INTEGER -> "__dart_double_to_int";
      case STATIC_INIT -> {
        if (target == DartTarget.ARM64) {
          throw new IllegalArgumentException("ARM64 static initializer selects x0 or x2 dynamically");
        }
        yield "__dart_static_init";
      }
    };
  }

  static Fixed fixed(DartTarget target, Role role) {
    String cc = conventionName(target, role);
    var nothing = VoidDataType.dataType;
    return switch (role) {
      case GUARD_FPU -> new Fixed(role, cc, List.of(), nothing, false);
      case GUARD, NULL_ERROR -> new Fixed(role, cc, List.of(), nothing, role == Role.NULL_ERROR);
      case LATE_INITIALIZATION_ERROR -> new Fixed(role, cc, List.of("field"), nothing, true);
      // GenerateReThrowStub pushes the bypass-debugger flag itself.
      case THROW -> new Fixed(role, cc, List.of("exception"), nothing, true);
      case RETHROW -> new Fixed(role, cc, List.of("exception", "stackTrace"), nothing, true);
      case MINT, MINT_FPU -> new Fixed(role, cc, List.of(), Undefined8DataType.dataType, false);
      case ARRAY_BARRIER -> new Fixed(role, cc, List.of("value", "object", "slot"), nothing, false);
      // RangeError never returns, so FPU-saving and non-FPU variants share one model.
      case RANGE_ERROR, RANGE_ERROR_FPU -> new Fixed(role, cc, List.of("length", "index"), nothing, true);
      // GenerateTTSCall uses a direct target for an instantiated type.
      // The instance survives success. Cache and type registers are VM state.
      case TYPE_TEST -> new Fixed(role, cc, List.of("instance"), nothing, false);
      case SUBTYPE_TEST_CACHE -> new Fixed(role, cc,
          List.of("instance", "cache", "instantiator_ta", "function_ta"),
          Undefined8DataType.dataType, false);
      case INSTANCE_OF -> new Fixed(role, cc,
          List.of("instance", "dst_type", "instantiator_ta", "function_ta", "cache"),
          Undefined8DataType.dataType, false);
      case INSTANTIATE_TYPE -> new Fixed(role, cc,
          List.of("type", "instantiator_ta", "function_ta"),
          Undefined8DataType.dataType, false);
      case ASSERT_SUBTYPE -> new Fixed(role, cc,
          List.of("sub_type", "super_type", "instantiator_ta", "function_ta", "dst_name"),
          nothing, false);
      case DOUBLE_TO_INTEGER -> new Fixed(role, cc,
          List.of("value"), List.of(ghidra.program.model.data.DoubleDataType.dataType),
          Undefined8DataType.dataType, false);
      case STATIC_INIT -> new Fixed(role, cc, List.of("field"), Undefined8DataType.dataType, false);
    };
  }

  private static final Set<String> SPILL_SAFE = spillSafeModels();

  private static Set<String> spillSafeModels() {
    var names = new HashSet<String>();
    names.add("__dart_guard_fpu"); // Earlier ARM64 databases.
    for (var target : DartTarget.values()) {
      for (var role : List.of(Role.GUARD, Role.GUARD_FPU, Role.MINT, Role.MINT_FPU,
          Role.ARRAY_BARRIER, Role.TYPE_TEST, Role.SUBTYPE_TEST_CACHE, Role.INSTANCE_OF,
          Role.INSTANTIATE_TYPE, Role.ASSERT_SUBTYPE)) {
        names.add(conventionName(target, role));
      }
    }
    return Set.copyOf(names);
  }

  static boolean preservesSpill(String convention) {
    return convention != null && (convention.startsWith("__dart_barrier_")
        || convention.startsWith("__dart_arm64_barrier_")
        || SPILL_SAFE.contains(convention));
  }

  /** L2 root identities and retained Type owners supplement helper ABI when
   * a stub falls outside L1's bounded codegen recognizers. No names from the symbol
   * tree or Thread offsets participate, and L1 needs none of these facts.
   */
  static Map<Address, Role> helperRoles(Program program,
      List<Function> callers, TaskMonitor monitor) throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var result = new HashMap<Address, Role>();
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
      Role agreed = null;
      boolean conflict = false;
      if (exported != null) {
        String evidence = exported.getString(target);
        if (evidence != null && JsonParser.parseString(evidence).getAsJsonObject().has("typeTest")) {
          agreed = Role.TYPE_TEST;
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
            var identity = Role.TYPE_TEST;
            if (agreed != null && agreed != identity) conflict = true;
            agreed = identity;
          }
        }
        for (var root : DartObjectGraph.to(program, code.getFromAddress())) {
          raw = facts.getString(root.getFromAddress());
          if (raw == null || !raw.contains("\"kind\":\"RootReference\"")) continue;
          String role = JsonParser.parseString(raw).getAsJsonObject().get("name").getAsString();
          var identity = roleForRoot(role);
          if (identity == null) continue;
          if (agreed != null && agreed != identity) conflict = true;
          agreed = identity;
        }
      }
      if (!conflict && agreed != null) result.put(target, agreed);
    }
    return result;
  }

  private static Role roleForRoot(String role) {
    if (role == null) return null;
    return switch (role) {
      case "stub.Throw", "object_store.throw_stub" -> Role.THROW;
      case "stub.ReThrow", "object_store.re_throw_stub" -> Role.RETHROW;
      case "stub.InitStaticField", "stub.InitLateStaticField",
          "stub.InitLateFinalStaticField", "stub.InitSharedLateStaticField",
          "stub.InitSharedLateFinalStaticField",
          "object_store.init_static_field_stub",
          "object_store.init_late_static_field_stub",
          "object_store.init_late_final_static_field_stub",
          "object_store.init_shared_late_static_field_stub",
          "object_store.init_shared_late_final_static_field_stub" ->
              Role.STATIC_INIT;
      case "stub.StackOverflowSharedWithFPURegs",
          "object_store.stack_overflow_stub_with_fpu_regs_stub" ->
              Role.GUARD_FPU;
      case "stub.StackOverflowSharedWithoutFPURegs",
          "object_store.stack_overflow_stub_without_fpu_regs_stub" ->
              Role.GUARD;
      // GenerateSharedStub calls these runtime entries with zero arguments
      // and allow_return=false. Saving FPU state cannot change a successor.
      case "stub.NullErrorSharedWithFPURegs", "stub.NullErrorSharedWithoutFPURegs",
          "stub.NullArgErrorSharedWithFPURegs", "stub.NullArgErrorSharedWithoutFPURegs",
          "stub.NullCastErrorSharedWithFPURegs", "stub.NullCastErrorSharedWithoutFPURegs",
          "stub.WriteErrorSharedWithFPURegs", "stub.WriteErrorSharedWithoutFPURegs",
          "stub.FieldAccessErrorSharedWithFPURegs", "stub.FieldAccessErrorSharedWithoutFPURegs",
          "object_store.null_error_stub_with_fpu_regs_stub",
          "object_store.null_error_stub_without_fpu_regs_stub",
          "object_store.null_arg_error_stub_with_fpu_regs_stub",
          "object_store.null_arg_error_stub_without_fpu_regs_stub",
          "object_store.null_cast_error_stub_with_fpu_regs_stub",
          "object_store.null_cast_error_stub_without_fpu_regs_stub",
          "object_store.write_error_stub_with_fpu_regs_stub",
          "object_store.write_error_stub_without_fpu_regs_stub",
          "object_store.field_access_error_stub_with_fpu_regs_stub",
          "object_store.field_access_error_stub_without_fpu_regs_stub" -> Role.NULL_ERROR;
      // GenerateLateInitializationError passes the Field to the runtime
      // and never returns, regardless of the FPU save set.
      case "stub.LateInitializationErrorSharedWithFPURegs",
          "stub.LateInitializationErrorSharedWithoutFPURegs",
          "object_store.late_initialization_error_stub_with_fpu_regs_stub",
          "object_store.late_initialization_error_stub_without_fpu_regs_stub" ->
              Role.LATE_INITIALIZATION_ERROR;
      case "stub.RangeErrorSharedWithFPURegs",
          "object_store.range_error_shared_with_fpu_regs_stub",
          "object_store.range_error_stub_with_fpu_regs_stub" ->
              Role.RANGE_ERROR_FPU;
      case "stub.RangeErrorSharedWithoutFPURegs",
          "object_store.range_error_shared_without_fpu_regs_stub",
          "object_store.range_error_stub_without_fpu_regs_stub" ->
              Role.RANGE_ERROR;
      case "stub.ArrayWriteBarrier", "object_store.array_write_barrier_stub" ->
              Role.ARRAY_BARRIER;
      case "stub.AllocateMintSharedWithFPURegs",
          "object_store.allocate_mint_with_fpu_regs_stub" ->
              Role.MINT_FPU;
      case "stub.AllocateMintSharedWithoutFPURegs",
          "object_store.allocate_mint_without_fpu_regs_stub" ->
              Role.MINT;
      case "stub.DefaultTypeTest", "stub.DefaultNullableTypeTest",
          "stub.TopTypeTypeTest", "stub.TypeParameterTypeTest",
          "stub.NullableTypeParameterTypeTest", "stub.SlowTypeTest",
          "stub.UnreachableTypeTest",
          "object_store.default_tts_stub", "object_store.default_nullable_tts_stub",
          "object_store.top_type_tts_stub", "object_store.type_parameter_tts_stub",
          "object_store.nullable_type_parameter_tts_stub",
          "object_store.slow_tts_stub", "object_store.unreachable_tts_stub" ->
              Role.TYPE_TEST;
      case "stub.Subtype1TestCache", "stub.Subtype2TestCache", "stub.Subtype3TestCache",
          "stub.Subtype4TestCache", "stub.Subtype6TestCache", "stub.Subtype7TestCache",
          "stub.SubtypeNTestCache",
          "object_store.subtype1_test_cache_stub", "object_store.subtype2_test_cache_stub",
          "object_store.subtype3_test_cache_stub", "object_store.subtype4_test_cache_stub",
          "object_store.subtype6_test_cache_stub", "object_store.subtype7_test_cache_stub" ->
              Role.SUBTYPE_TEST_CACHE;
      case "stub.InstanceOf", "object_store.instance_of_stub" -> Role.INSTANCE_OF;
      case "stub.InstantiateType",
          "stub.InstantiateTypeNonNullableClassTypeParameter",
          "stub.InstantiateTypeNullableClassTypeParameter",
          "stub.InstantiateTypeNonNullableFunctionTypeParameter",
          "stub.InstantiateTypeNullableFunctionTypeParameter" ->
              Role.INSTANTIATE_TYPE;
      case "stub.AssertSubtype" -> Role.ASSERT_SUBTYPE;
      case "stub.DoubleToInteger", "object_store.double_to_integer_stub" ->
          Role.DOUBLE_TO_INTEGER;
      default -> null;
    };
  }

  // ObjectStore and StubCode can both own these entry points. The SDK
  // associates the two spellings in object_store.h. All allocation paths
  // return through AllocateObjectABI::kResultReg, including slow paths.
  private static final Set<String> ALLOCATORS = Set.of(
      "object_store.allocate_array_stub", "stub.AllocateArray",
      "object_store.allocate_growable_array_stub", "stub.AllocateGrowableArray",
      "object_store.allocate_context_stub", "stub.AllocateContext",
      "object_store.clone_context_stub", "stub.CloneContext",
      "object_store.allocate_closure_stub", "object_store.allocate_closure_generic_stub",
      "object_store.allocate_closure_ta_stub", "object_store.allocate_closure_ta_generic_stub",
      "stub.AllocateClosure1", "stub.AllocateClosure2", "stub.AllocateClosure3", "stub.AllocateClosure4",
      "object_store.allocate_double_stub", "stub.AllocateDouble",
      "object_store.allocate_mint_stub", "stub.AllocateMint",
      "object_store.allocate_float32x4_stub", "stub.AllocateFloat32x4",
      "object_store.allocate_float64x2_stub", "stub.AllocateFloat64x2",
      "object_store.allocate_int32x4_stub", "stub.AllocateInt32x4",
      "object_store.allocate_object_stub", "stub.AllocateObject",
      "object_store.allocate_object_parametrized_stub", "stub.AllocateObjectParameterized",
      "stub.AllocateObjectSlow",
      "object_store.allocate_unhandled_exception_stub", "stub.AllocateUnhandledException",
      "object_store.allocate_record_stub", "stub.AllocateRecord",
      "object_store.allocate_record2_stub", "stub.AllocateRecord2",
      "object_store.allocate_record2_named_stub", "stub.AllocateRecord2Named",
      "object_store.allocate_record3_stub", "stub.AllocateRecord3",
      "object_store.allocate_record3_named_stub", "stub.AllocateRecord3Named",
      "object_store.allocate_int8_array_stub", "stub.AllocateInt8Array",
      "object_store.allocate_uint8_array_stub", "stub.AllocateUint8Array",
      "object_store.allocate_uint8_clamped_array_stub", "stub.AllocateUint8ClampedArray",
      "object_store.allocate_int16_array_stub", "stub.AllocateInt16Array",
      "object_store.allocate_uint16_array_stub", "stub.AllocateUint16Array",
      "object_store.allocate_int32_array_stub", "stub.AllocateInt32Array",
      "object_store.allocate_uint32_array_stub", "stub.AllocateUint32Array",
      "object_store.allocate_int64_array_stub", "stub.AllocateInt64Array",
      "object_store.allocate_uint64_array_stub", "stub.AllocateUint64Array",
      "object_store.allocate_float32_array_stub", "stub.AllocateFloat32Array",
      "object_store.allocate_float64_array_stub", "stub.AllocateFloat64Array",
      "object_store.allocate_float32x4_array_stub", "stub.AllocateFloat32x4Array",
      "object_store.allocate_float64x2_array_stub", "stub.AllocateFloat64x2Array",
      "object_store.allocate_int32x4_array_stub", "stub.AllocateInt32x4Array");

  static boolean isAllocatorRole(String role) {
    return ALLOCATORS.contains(role);
  }

  /** Return contracts that L2 structural identities can prove without a
   * decompiler or a guessed Dart signature. WORD is the tagged Dart result
   * register (RAX/x0); VOID/NO_RETURN never expose a result. */
  private enum ReturnKind { WORD, VOID, NO_RETURN }

  private static final Set<String> INIT_FIELD_ROOTS = Set.of(
      "object_store.init_static_field_stub",
      "object_store.init_late_static_field_stub",
      "object_store.init_late_final_static_field_stub",
      "object_store.init_shared_late_static_field_stub",
      "object_store.init_shared_late_final_static_field_stub",
      "object_store.init_instance_field_stub",
      "object_store.init_late_instance_field_stub",
      "object_store.init_late_final_instance_field_stub",
      "stub.InitStaticField", "stub.InitLateStaticField",
      "stub.InitLateFinalStaticField", "stub.InitSharedLateStaticField",
      "stub.InitSharedLateFinalStaticField",
      "stub.InitInstanceField", "stub.InitLateInstanceField",
      "stub.InitLateFinalInstanceField");

  private static final Set<String> WORD_STUB_ROOTS = Set.of(
      "object_store.allocate_mint_with_fpu_regs_stub",
      "object_store.allocate_mint_without_fpu_regs_stub",
      "stub.AllocateMintSharedWithFPURegs",
      "stub.AllocateMintSharedWithoutFPURegs",
      "object_store.instance_of_stub", "stub.InstanceOf",
      "object_store.resume_stub", "stub.Resume");

  private static final Set<String> VOID_STUB_ROOTS = Set.of(
      "object_store.check_isolate_field_access_stub",
      "stub.CheckIsolateFieldAccess",
      "object_store.write_barrier_wrappers_stub",
      "stub.WriteBarrierWrappers");

  private static final Set<String> NO_RETURN_STUB_ROOTS = Set.of(
      "object_store.call_closure_no_such_method_stub",
      "object_store.dispatch_table_null_error_stub",
      "stub.CallClosureNoSuchMethod", "stub.DispatchTableNullError");

  private static ReturnKind rootReturnKind(String name) {
    if (name == null) return null;
    if (ALLOCATORS.contains(name) || INIT_FIELD_ROOTS.contains(name)
        || WORD_STUB_ROOTS.contains(name)) return ReturnKind.WORD;
    if (NO_RETURN_STUB_ROOTS.contains(name)) return ReturnKind.NO_RETURN;
    if (VOID_STUB_ROOTS.contains(name)) return ReturnKind.VOID;
    Role role = roleForRoot(name);
    if (role == null) return null;
    return switch (role) {
      case TYPE_TEST, ASSERT_SUBTYPE, GUARD, GUARD_FPU, ARRAY_BARRIER -> ReturnKind.VOID;
      case RANGE_ERROR, RANGE_ERROR_FPU, NULL_ERROR, THROW, RETHROW,
          LATE_INITIALIZATION_ERROR -> ReturnKind.NO_RETURN;
      case MINT, MINT_FPU, STATIC_INIT, INSTANCE_OF, INSTANTIATE_TYPE,
          DOUBLE_TO_INTEGER -> ReturnKind.WORD;
      // Subtype*TestCache returns in x7 (ARM64) / R8 (x64), not x0/RAX.
      case SUBTYPE_TEST_CACHE -> null;
    };
  }

  /** Publish return contracts proved by retained L2/b4a identities onto
   * automatic functions during L2 enrichment or after ABI recovery. User and
   * imported signatures, and functions with a more specific inferred result,
   * are preserved. This changes no parameter and no calling convention.
   */
  public static int provedReturns(Program program, Iterable<Function> functions,
      TaskMonitor monitor) throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var exported = program.getUsrPropertyManager().getStringPropertyMap(B4aFacts.CODE_FACTS);
    if (facts == null && exported == null) return 0;
    int changed = 0;
    for (Function function : functions) {
      monitor.checkCancelled();
      if (function == null || function.isExternal() || function.isThunk()) continue;
      if (!function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
          || !function.getReturn().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) continue;
      ReturnKind kind = provedReturnKind(program, function, facts, exported);
      if (kind != null && applyReturn(function, kind)) changed++;
    }
    return changed;
  }

  private static ReturnKind provedReturnKind(Program program, Function function,
      ghidra.program.model.util.StringPropertyMap facts,
      ghidra.program.model.util.StringPropertyMap exported) {
    if (function.hasNoReturn()) return ReturnKind.VOID;
    ReturnKind agreed = null;
    boolean conflict = false;
    boolean sawOtherFunction = false;
    if (exported != null) {
      String evidence = exported.getString(function.getEntryPoint());
      if (evidence != null) {
        var json = JsonParser.parseString(evidence).getAsJsonObject();
        if (json.has("allocationCid")) agreed = ReturnKind.WORD;
        if (json.has("typeTest")) conflict = agreed != null && agreed != ReturnKind.VOID;
        if (json.has("typeTest")) agreed = ReturnKind.VOID;
      }
    }
    if (facts == null) return conflict ? null : agreed;
    for (var ref : DartObjectGraph.to(program, function.getEntryPoint())) {
      Address from = ref.getFromAddress();
      String json = facts.getString(from);
      if (json == null) continue;
      if (json.contains("\"functionInfo\"")) {
        String role = functionRole(JsonParser.parseString(json).getAsJsonObject());
        if (isSetterRole(role)) {
          if (agreed != null && agreed != ReturnKind.VOID) conflict = true;
          agreed = ReturnKind.VOID;
        } else {
          sawOtherFunction = true;
        }
      }
      if (json.contains("\"kind\":\"Code\"")) {
        var code = JsonParser.parseString(json).getAsJsonObject().getAsJsonObject("object");
        if (code != null) {
          Address owner = DartObjectIndex.relative(from, code.get("ownerRef").getAsInt(),
              code.get("refId").getAsInt());
          String ownerRaw = facts.getString(owner);
          if (ownerRaw != null) {
            var ownerJson = JsonParser.parseString(ownerRaw).getAsJsonObject();
            ReturnKind ownerKind = null;
            if (ownerJson.has("functionInfo")) {
              String role = functionRole(ownerJson);
              if (isSetterRole(role)) ownerKind = ReturnKind.VOID;
              else sawOtherFunction = true;
            } else if (ownerJson.has("type")) {
              ownerKind = ReturnKind.VOID;
            } else if (ownerJson.has("kind")
                && "Class".equals(ownerJson.get("kind").getAsString())) {
              ownerKind = ReturnKind.WORD;
            }
            if (ownerKind != null) {
              if (agreed != null && agreed != ownerKind) conflict = true;
              agreed = ownerKind;
            }
          }
        }
        for (var root : DartObjectGraph.to(program, from)) {
          String raw = facts.getString(root.getFromAddress());
          if (raw == null || !raw.contains("\"kind\":\"RootReference\"")) continue;
          String name = JsonParser.parseString(raw).getAsJsonObject().get("name").getAsString();
          ReturnKind rootKind = rootReturnKind(name);
          if (rootKind != null) {
            if (agreed != null && agreed != rootKind) conflict = true;
            agreed = rootKind;
          }
        }
      }
    }
    if (agreed == ReturnKind.VOID && sawOtherFunction) conflict = true;
    return conflict ? null : agreed;
  }

  private static String functionRole(com.google.gson.JsonObject fact) {
    var info = fact.getAsJsonObject("functionInfo");
    return info != null && info.has("role") ? info.get("role").getAsString() : "";
  }

  private static boolean isSetterRole(String role) {
    return "SetterFunction".equals(role) || "ImplicitSetter".equals(role);
  }

  static boolean hasProvedReturn(Program program, Function function) {
    if (program == null || function == null || function.isExternal() || function.isThunk()) {
      return false;
    }
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var exported = program.getUsrPropertyManager().getStringPropertyMap(B4aFacts.CODE_FACTS);
    return (facts != null || exported != null)
        && provedReturnKind(program, function, facts, exported) != null;
  }

  private static boolean applyReturn(Function function, ReturnKind kind) {
    try {
      // Stamping only a return type must not promote a DEFAULT signatureSource
      // to ANALYSIS: DecompilerParameterIdCmd skips any function whose
      // signatureSource != DEFAULT, which would drop all parameters on Dart
      // setters and allocators. Preserve DEFAULT when parameters are unanalyzed.
      SourceType before = function.getSignatureSource();
      if (kind == ReturnKind.WORD) {
        var storage = DartTarget.wordResult(function.getProgram());
        if (function.getReturnType().getLength() == 8
            && function.getReturn().getVariableStorage().equals(storage)) return false;
        function.setReturn(Undefined8DataType.dataType, storage, SourceType.ANALYSIS);
        if (before == SourceType.DEFAULT) function.setSignatureSource(SourceType.DEFAULT);
        return true;
      }
      boolean changed = false;
      if (!(function.getReturnType() instanceof VoidDataType)
          || !function.getReturn().getVariableStorage().isVoidStorage()) {
        function.setReturn(VoidDataType.dataType, VariableStorage.VOID_STORAGE,
            SourceType.ANALYSIS);
        if (before == SourceType.DEFAULT) function.setSignatureSource(SourceType.DEFAULT);
        changed = true;
      }
      return changed;
    } catch (ghidra.util.exception.InvalidInputException e) {
      return false;
    }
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
    var storage = DartTarget.wordResult(program);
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
          allocation |= ALLOCATORS.contains(role);
        }
      }
      if (!allocation) continue;
      try {
        if (function.getReturnType().getLength() == 8
            && function.getReturn().getVariableStorage().equals(storage)) continue;
        SourceType before = function.getSignatureSource();
        function.setReturn(ghidra.program.model.data.Undefined8DataType.dataType,
            storage, SourceType.ANALYSIS);
        if (before == SourceType.DEFAULT) function.setSignatureSource(SourceType.DEFAULT);
        changed++;
      } catch (ghidra.util.exception.InvalidInputException e) {
        throw new IllegalStateException("Cannot apply proved allocation return at " + function.getEntryPoint(), e);
      }
    }
    return changed;
  }
}
