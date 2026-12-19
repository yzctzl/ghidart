package ghidart.snapshot;

import java.util.HashMap;
import java.util.Map;

/**
 * Predefined Dart VM class IDs and versioned CID tables.
 *
 * Mapped directly from the official Dart SDK {@code runtime/vm/class_id.h} across
 * all major eras (Dart 2.10 through 3.13+).
 */
public final class DartClassId {
  private DartClassId() {}

  /** Table of class IDs for a specific Dart version layout. */
  public static final class Table {
    public final int clazz;
    public final int patchClass;
    public final int function;
    public final int typeParameters;
    public final int closureData;
    public final int signatureData;
    public final int ffiTrampolineData;
    public final int field;
    public final int script;
    public final int library;
    public final int namespace;
    public final int kernelProgramInfo;
    public final int weakSerializationReference;
    public final int weakArray;
    public final int code;
    public final int objectPool;
    public final int pcDescriptors;
    public final int codeSourceMap;
    public final int compressedStackMaps;
    public final int exceptionHandlers;
    public final int localVarDescriptors;
    public final int localVarDescriptor;
    public final int context;
    public final int contextScope;
    public final int sentinel;
    public final int singleTargetCache;
    public final int unlinkedCall;
    public final int monomorphicSmiableCall;
    public final int callSiteData;
    public final int icData;
    public final int megamorphicCache;
    public final int subtypeTestCache;
    public final int loadingUnit;
    public final int languageError;
    public final int apiError;
    public final int unwindError;
    public final int unhandledException;
    public final int instance;
    public final int libraryPrefix;
    public final int typeArguments;
    public final int type;
    public final int functionType;
    public final int recordType;
    public final int typeRef;
    public final int typeParameter;
    public final int closure;
    public final int mint;
    public final int doubleCid;
    public final int float32x4;
    public final int int32x4;
    public final int float64x2;
    public final int record;
    public final int typedData;
    public final int externalTypedData;
    public final int typedDataView;
    public final int capability;
    public final int receivePort;
    public final int sendPort;
    public final int stackTrace;
    public final int suspendState;
    public final int regExp;
    public final int weakProperty;
    public final int weakReference;
    public final int futureOr;
    public final int userTag;
    public final int transferableTypedData;
    public final int array;
    public final int immutableArray;
    public final int growableObjectArray;
    public final int map;
    public final int constMap;
    public final int set;
    public final int constSet;
    public final int string;
    public final int oneByteString;
    public final int twoByteString;

    // TypedData internal CID range
    public final int typedDataInt8ArrayCid;
    public final int byteDataViewCid;
    public final int typedDataCidStride;
    public final int nativePointerCid;
    public final int numPredefinedCids;

    private final Map<Integer, String> namesByCid = new HashMap<>();

    private Table(Map<String, Integer> column) {
      clazz = id(column, "Class");
      patchClass = id(column, "PatchClass");
      function = id(column, "Function");
      typeParameters = id(column, "TypeParameters");
      closureData = id(column, "ClosureData");
      signatureData = id(column, "SignatureData");
      ffiTrampolineData = id(column, "FfiTrampolineData");
      field = id(column, "Field");
      script = id(column, "Script");
      library = id(column, "Library");
      namespace = id(column, "Namespace");
      kernelProgramInfo = id(column, "KernelProgramInfo");
      weakSerializationReference = id(column, "WeakSerializationReference");
      weakArray = id(column, "WeakArray");
      code = id(column, "Code");
      objectPool = id(column, "ObjectPool");
      pcDescriptors = id(column, "PcDescriptors");
      codeSourceMap = id(column, "CodeSourceMap");
      compressedStackMaps = id(column, "CompressedStackMaps");
      exceptionHandlers = id(column, "ExceptionHandlers");
      localVarDescriptors = id(column, "LocalVarDescriptors");
      localVarDescriptor = id(column, "LocalVarDescriptor");
      context = id(column, "Context");
      contextScope = id(column, "ContextScope");
      sentinel = id(column, "Sentinel");
      singleTargetCache = id(column, "SingleTargetCache");
      unlinkedCall = id(column, "UnlinkedCall");
      monomorphicSmiableCall = id(column, "MonomorphicSmiableCall");
      callSiteData = id(column, "CallSiteData");
      icData = id(column, "ICData");
      megamorphicCache = id(column, "MegamorphicCache");
      subtypeTestCache = id(column, "SubtypeTestCache");
      loadingUnit = id(column, "LoadingUnit");
      languageError = id(column, "LanguageError");
      apiError = id(column, "ApiError");
      unwindError = id(column, "UnwindError");
      unhandledException = id(column, "UnhandledException");
      instance = id(column, "Instance");
      libraryPrefix = id(column, "LibraryPrefix");
      typeArguments = id(column, "TypeArguments");
      type = id(column, "Type");
      functionType = id(column, "FunctionType");
      recordType = id(column, "RecordType");
      typeRef = id(column, "TypeRef");
      typeParameter = id(column, "TypeParameter");
      closure = id(column, "Closure");
      mint = id(column, "Mint");
      doubleCid = id(column, "Double");
      float32x4 = id(column, "Float32x4");
      int32x4 = id(column, "Int32x4");
      float64x2 = id(column, "Float64x2");
      record = id(column, "Record");
      typedData = id(column, "TypedData");
      externalTypedData = id(column, "ExternalTypedData");
      typedDataView = id(column, "TypedDataView");
      capability = id(column, "Capability");
      receivePort = id(column, "ReceivePort");
      sendPort = id(column, "SendPort");
      stackTrace = id(column, "StackTrace");
      suspendState = id(column, "SuspendState");
      regExp = id(column, "RegExp");
      weakProperty = id(column, "WeakProperty");
      weakReference = id(column, "WeakReference");
      futureOr = id(column, "FutureOr");
      userTag = id(column, "UserTag");
      transferableTypedData = id(column, "TransferableTypedData");
      array = id(column, "Array");
      immutableArray = id(column, "ImmutableArray");
      growableObjectArray = id(column, "GrowableObjectArray");
      map = id(column, "Map");
      constMap = id(column, "ConstMap");
      set = id(column, "Set");
      constSet = id(column, "ConstSet");
      string = id(column, "String");
      oneByteString = id(column, "OneByteString");
      twoByteString = id(column, "TwoByteString");
      typedDataInt8ArrayCid = take(column, "typedDataInt8ArrayCid");
      byteDataViewCid = take(column, "byteDataViewCid");
      typedDataCidStride = take(column, "typedDataCidStride");
      nativePointerCid = take(column, "nativePointerCid");
      numPredefinedCids = take(column, "numPredefinedCids");
      if (typedDataCidStride <= 0 || byteDataViewCid <= typedDataInt8ArrayCid
          || (byteDataViewCid - typedDataInt8ArrayCid) % typedDataCidStride != 0
          || byteDataViewCid >= numPredefinedCids)
        throw new IllegalArgumentException("Invalid typed-data CID range");
      if (!column.isEmpty()) throw new IllegalArgumentException("Unknown CID rows: " + column.keySet());
    }

    private static int take(Map<String, Integer> column, String name) {
      var value = column.remove(name);
      if (value == null || value < 0) throw new IllegalArgumentException("Missing or invalid " + name);
      return value;
    }

    private int id(Map<String, Integer> column, String name) {
      int cid = take(column, name);
      if (cid > 0 && namesByCid.putIfAbsent(cid, name) != null)
        throw new IllegalArgumentException("Duplicate CID " + cid + " for " + name);
      return cid;
    }

    public String nameOf(int cid) {
      String n = namesByCid.get(cid);
      return n != null ? n : "CID_" + cid;
    }

    public boolean isString(int cid) {
      return cid == string || cid == oneByteString || cid == twoByteString;
    }

    public boolean isOneByteString(int cid) {
      return cid == oneByteString;
    }

    public boolean isTwoByteString(int cid) {
      return cid == twoByteString;
    }

    public boolean isCode(int cid) {
      return cid == code;
    }

    public boolean isObjectPool(int cid) {
      return cid == objectPool;
    }

    public boolean isFunction(int cid) {
      return cid == function;
    }

    public boolean isClass(int cid) {
      return cid == clazz;
    }

    public boolean isField(int cid) {
      return cid == field;
    }

    public boolean isScript(int cid) {
      return cid == script;
    }

    public boolean isLibrary(int cid) {
      return cid == library;
    }

    public boolean isExceptionHandlers(int cid) {
      return cid == exceptionHandlers;
    }

    public boolean isTypedDataInternal(int cid) {
      if (typedDataInt8ArrayCid <= 0 || byteDataViewCid <= 0 || typedDataCidStride <= 0) {
        return false;
      }
      return cid >= typedDataInt8ArrayCid
          && cid < byteDataViewCid
          && (cid - typedDataInt8ArrayCid) % typedDataCidStride == 0;
    }

    public boolean isTypedDataViewInternal(int cid) {
      if (cid == byteDataViewCid) return true;
      if (typedDataInt8ArrayCid <= 0 || byteDataViewCid <= 0 || typedDataCidStride <= 0) {
        return false;
      }
      return cid >= typedDataInt8ArrayCid
          && cid < byteDataViewCid
          && (cid - typedDataInt8ArrayCid) % typedDataCidStride == 1;
    }

    public boolean isTypedDataAnyRange(int cid) {
      if (typedDataInt8ArrayCid <= 0 || byteDataViewCid <= 0) {
        return false;
      }
      return cid >= typedDataInt8ArrayCid && cid < byteDataViewCid;
    }
  }

  // Consecutive releases with identical numbering reuse the preceding table.
  private static final Map<String, Table> LAYOUTS = load();

  static java.util.Set<String> versions() {
    return LAYOUTS.keySet();
  }

  static Table forVersion(String version, Table previous) {
    return LAYOUTS.getOrDefault(version, previous);
  }

  private static Map<String, Table> load() {
    var input = DartClassId.class.getResourceAsStream("/ghidart/class-ids.txt");
    if (input == null) throw new IllegalStateException("Missing Dart class IDs");
    var columns = new java.util.LinkedHashMap<String, Map<String, Integer>>();
    try (var reader = new java.io.BufferedReader(
        new java.io.InputStreamReader(input, java.nio.charset.StandardCharsets.UTF_8))) {
      for (String line; (line = reader.readLine()) != null;) {
        if (line.isBlank() || line.startsWith("#")) continue;
        String[] cells = line.split("\\s+");
        if (columns.isEmpty()) {
          if (!cells[0].equals("SDK")) throw new IllegalArgumentException("Missing SDK header");
          for (int i = 1; i < cells.length; i++) {
            if (columns.put(cells[i], new HashMap<>()) != null)
              throw new IllegalArgumentException("Duplicate SDK column " + cells[i]);
          }
          continue;
        }
        if (cells.length != columns.size() + 1) throw new IllegalArgumentException("Bad CID row: " + line);
        int i = 1;
        for (var column : columns.values()) {
          if (column.put(cells[0], Integer.parseInt(cells[i++])) != null)
            throw new IllegalArgumentException("Duplicate CID row " + cells[0]);
        }
      }
    } catch (java.io.IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
    var tables = new HashMap<String, Table>();
    columns.forEach((version, column) -> tables.put(version, new Table(column)));
    return Map.copyOf(tables);
  }
}
