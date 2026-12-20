// Comprehensive Dart 3.x / Flutter-idiomatic AOT semantic fixture.
// Exercises runtime objects, inheritance vs implements, write barriers,
// nested closures/contexts, async/await/try-catch/streams, generics/type tests,
// late/static initializers, loops with compressed pointers, collections,
// typed data, records, switch jump tables, tricky strings and dynamic dispatch.

import 'dart:typed_data';

// ============================================================================
// 1. Runtime mutable heap objects, extends vs implements, and mixins
// ============================================================================

class EndpointConfig {
  @pragma('vm:entry-point')
  final String host;
  @pragma('vm:entry-point')
  final int port;
  @pragma('vm:entry-point')
  final bool useTls;

  EndpointConfig(this.host, this.port, this.useTls);
}

class AuthClient {
  @pragma('vm:entry-point')
  final EndpointConfig config;
  @pragma('vm:entry-point')
  String userAgent;
  @pragma('vm:entry-point')
  int requestCount;

  AuthClient(this.config, this.userAgent, this.requestCount);

  @pragma('vm:never-inline')
  String buildUrl(String path) => '${config.useTls ? "https" : "http"}://${config.host}:${config.port}$path';
}

class Session {
  @pragma('vm:entry-point')
  AuthClient client;
  @pragma('vm:entry-point')
  String? token;
  @pragma('vm:entry-point')
  int retryCount;
  @pragma('vm:entry-point')
  late String region;

  Session(this.client, this.token, this.retryCount);

  @pragma('vm:never-inline')
  String readLateRegion() => region;

  @pragma('vm:never-inline')
  String updateAndInspect(String nextToken, String nextAgent) {
    // Triggers object StoreBarrier on both fields + keeps receiver & args live.
    token = nextToken;
    client.userAgent = nextAgent;
    retryCount += 1;
    return '${client.config.host}:$nextToken:$nextAgent:$retryCount';
  }

  @pragma('vm:never-inline')
  String wideCall(
      String a, String b, String c, String d, String e, String f, int g, int h) {
    // Spills arguments onto stack on both ARM64 and x64.
    return '$a|$b|$c|$d|$e|$f|$g|$h|${client.config.host}';
  }
}

// Positive extends hierarchy vs negative implements counterexample.
class UserBase {
  @pragma('vm:entry-point')
  final String name;
  @pragma('vm:entry-point')
  final int level;
  UserBase(this.name, this.level);
}

class AdminUser extends UserBase {
  @pragma('vm:entry-point')
  final String role;
  AdminUser(super.name, super.level, this.role);
}

class RemoteUser implements UserBase {
  @pragma('vm:entry-point')
  final int remoteId;
  @pragma('vm:entry-point')
  final bool verified;
  @pragma('vm:entry-point')
  final String nickname;
  RemoteUser(this.remoteId, this.verified, this.nickname);

  @override
  @pragma('vm:never-inline')
  String get name => nickname;

  @override
  @pragma('vm:never-inline')
  int get level => remoteId;
}

mixin AuditMixin {
  @pragma('vm:entry-point')
  int auditSeq = 0;

  @pragma('vm:never-inline')
  int bumpAudit(int delta) {
    auditSeq += delta;
    return auditSeq;
  }
}

class AuditedOrder with AuditMixin {
  @pragma('vm:entry-point')
  final String orderId;
  AuditedOrder(this.orderId);
}

@pragma('vm:never-inline')
String readNestedRuntime(Session session) => session.client.config.host;

@pragma('vm:never-inline')
String readInterfaceName(UserBase user) => '${user.name}#${user.level}';

@pragma('vm:never-inline')
String readAdminRole(AdminUser admin) => '${admin.name}:${admin.role}';

// ============================================================================
// 2. Generics, TypeTestingStub, Sealed classes, and Dart 3 Records
// ============================================================================

sealed class ApiResult {
  const ApiResult();
}

final class ApiOk extends ApiResult {
  @pragma('vm:entry-point')
  final String body;
  @pragma('vm:entry-point')
  final int status;
  const ApiOk(this.body, this.status);
}

final class ApiErr extends ApiResult {
  @pragma('vm:entry-point')
  final String message;
  const ApiErr(this.message);
}

final class ApiEmpty extends ApiResult {
  const ApiEmpty();
}

class BoxedRepo<T> {
  @pragma('vm:entry-point')
  final String label;
  BoxedRepo(this.label);

  @pragma('vm:never-inline')
  T castValue(Object? raw) => raw as T;

  @pragma('vm:never-inline')
  String inspectMap(Object? raw) {
    final map = raw as Map<String, Object?>;
    return '$label:${map["key"]}';
  }
}

@pragma('vm:never-inline')
(int, String) formatApiResult(ApiResult result) {
  return switch (result) {
    ApiOk(:final body, :final status) => (status, body),
    ApiErr(:final message) => (500, message),
    ApiEmpty() => (204, ''),
  };
}

// ============================================================================
// 3. Closures & nested Context capture (mirrors real Flutter callbacks)
// ============================================================================

@pragma('vm:never-inline')
Future<String> invokeCallback(Future<String> Function(String) fn, String arg) => fn(arg);

@pragma('vm:never-inline')
Future<String> nestedAsyncClosure(Session session, String tag, bool preferParts) async {
  int counter = session.retryCount;
  String outerPrefix = '$tag:${session.client.config.host}';
  Future<String> Function(String) handler = (String item) async {
    counter += 1;
    final sub = () => '$outerPrefix/$item/$counter/${session.client.userAgent}';
    if (preferParts) {
      return await Future<String>.value('${sub()}:parts');
    } else {
      return await Future<String>.value('${sub()}:vehicles');
    }
  };
  return await invokeCallback(handler, preferParts ? 'p' : 'v');
}

// ============================================================================
// 4. Async/Await, Try/Catch/Finally/Rethrow, and async* Stream
// ============================================================================

@pragma('vm:never-inline')
Future<String> asyncFetchToken(Session session, bool fail) async {
  if (fail) {
    throw StateError('token expired for ${session.client.config.host}');
  }
  return '${session.client.config.host}:${session.token ?? "none"}';
}

@pragma('vm:never-inline')
Future<String> asyncTryCatchFinally(Session session, bool fail) async {
  String outcome = 'init';
  try {
    final fetched = await asyncFetchToken(session, fail);
    outcome = 'ok:$fetched';
  } on StateError catch (e) {
    outcome = 'state:${e.message}';
  } catch (e) {
    outcome = 'other:$e';
  } finally {
    session.retryCount += 1;
  }
  return '$outcome#${session.retryCount}';
}

@pragma('vm:never-inline')
int syncTryCatchRethrow(int x) {
  try {
    if (x < 0) throw ArgumentError.value(x, 'x');
    return x * 3 + 1;
  } on ArgumentError {
    rethrow;
  }
}

@pragma('vm:never-inline')
Stream<String> streamLabels(List<EndpointConfig> configs) async* {
  for (int i = 0; i < configs.length; i++) {
    yield '${i}:${configs[i].host}:${configs[i].port}';
  }
}

// ============================================================================
// 5. Static / late static fields, loops, write barriers, Mint/FPU, and errors
// ============================================================================

late String globalLateTag;
late final EndpointConfig globalLateFinalConfig = EndpointConfig('api.example.org', 443, true);

@pragma('vm:never-inline')
String readStaticConfigs(bool initFirst) {
  if (initFirst) {
    globalLateTag = 'prod-v1';
  }
  return '$globalLateTag@${globalLateFinalConfig.host}:${globalLateFinalConfig.port}';
}

@pragma('vm:never-inline')
String nullAssertHost(EndpointConfig? config) => config!.host;

@pragma('vm:never-inline')
int loopCompressedAndArrayBarrier(
    List<Object?> output, List<EndpointConfig> items, int count) {
  int sum = 0;
  for (int i = 0; i < count; i++) {
    final cfg = items[i];
    // ArrayWriteBarrier + hoisted heap_base on compressed pointer targets.
    output[i] = cfg.host;
    sum += cfg.port;
  }
  return sum;
}

@pragma('vm:never-inline')
Object mintAndFloatLive(int a, int b, double scale) {
  // Forces 64-bit Mint boxing while floating-point registers stay live.
  final big = (a << 40) + b;
  final scaled = scale * 3.141592653589793 + (big & 0xff);
  return scaled > 100.0 ? big : scaled;
}

// ============================================================================
// 6. Collections, TypedData, Strings, Switch jump table & Dynamic dispatch
// ============================================================================

@pragma('vm:never-inline')
String switchJumpTable(int code) {
  switch (code) {
    case 0:
      return 'zero';
    case 1:
      return 'one';
    case 2:
      return 'two';
    case 3:
      return 'three';
    case 4:
      return 'four';
    case 5:
      return 'five';
    case 6:
      return 'six';
    case 7:
      return 'seven';
    case 8:
      return 'eight';
    case 9:
      return 'nine';
    default:
      return 'other';
  }
}

@pragma('vm:never-inline')
String trickyStrings(int kind) {
  if (kind == 0) return 'ASCII plain text';
  if (kind == 1) return '配置加载失败：重试';
  if (kind == 2) return 'embedded\x00nul';
  if (kind == 3) return String.fromCharCode(0xD800); // Unpaired surrogate
  return '🚀🔥';
}

@pragma('vm:never-inline')
int typedDataChecksum(Uint8List bytes, Int64List longs) {
  int acc = 0;
  for (int i = 0; i < bytes.length; i++) {
    acc = (acc * 31) ^ bytes[i];
  }
  for (int i = 0; i < longs.length; i++) {
    acc += longs[i];
  }
  return acc;
}

class Summary {
  @pragma('vm:entry-point')
  final String text;
  const Summary(this.text);
}

abstract class Worker {
  Summary execute(bool flag, int count);
}

class AlphaWorker implements Worker {
  const AlphaWorker();
  @override
  @pragma('vm:never-inline')
  Summary execute(bool flag, int count) =>
      flag && count > 0 ? const Summary('alpha-hi') : const Summary('alpha-lo');
}

class BetaWorker implements Worker {
  const BetaWorker();
  @override
  @pragma('vm:never-inline')
  Summary execute(bool flag, int count) =>
      flag && count > 0 ? const Summary('beta-hi') : const Summary('beta-lo');
}

class GammaWorker implements Worker {
  const GammaWorker();
  @override
  @pragma('vm:never-inline')
  Summary execute(bool flag, int count) =>
      flag && count > 0 ? const Summary('gamma-hi') : const Summary('gamma-lo');
}

abstract class WorkerFactory {
  Worker make();
}

class AlphaFactory implements WorkerFactory {
  const AlphaFactory();
  @override
  @pragma('vm:never-inline')
  Worker make() => const AlphaWorker();
}

class BetaFactory implements WorkerFactory {
  const BetaFactory();
  @override
  @pragma('vm:never-inline')
  Worker make() => const BetaWorker();
}

class GammaFactory implements WorkerFactory {
  const GammaFactory();
  @override
  @pragma('vm:never-inline')
  Worker make() => const GammaWorker();
}

@pragma('vm:never-inline')
String threeWayChainedDispatch(int pick, bool flag, int count) {
  final WorkerFactory factory = pick == 0
      ? const AlphaFactory()
      : (pick == 1 ? const BetaFactory() : const GammaFactory());
  return factory.make().execute(flag, count).text;
}

// Conflicting return types counterexample (must NOT merge into one wrong class).
abstract class MixedSource {
  Object produce();
}

class StringSource implements MixedSource {
  const StringSource();
  @override
  @pragma('vm:never-inline')
  Object produce() => 'raw-string';
}

class SummarySource implements MixedSource {
  const SummarySource();
  @override
  @pragma('vm:never-inline')
  Object produce() => const Summary('wrapped');
}

@pragma('vm:never-inline')
Object conflictingDispatch(bool pick) {
  final MixedSource s = pick ? const StringSource() : const SummarySource();
  return s.produce();
}

Future<void> main(List<String> args) async {
  final cfg1 = EndpointConfig('one.local', 8080, false);
  final cfg2 = EndpointConfig('two.local', 8443, true);
  final client = AuthClient(cfg1, 'ghidart-agent/1', args.length);
  final session = Session(client, args.isEmpty ? null : args.first, args.length);
  if (args.isNotEmpty) session.region = args.first;

  print(readNestedRuntime(session));
  print(session.updateAndInspect('tok-1', 'agent-2'));
  print(session.wideCall('a', 'b', 'c', 'd', 'e', 'f', 1, 2));
  print(client.buildUrl('/health'));
  if (args.isNotEmpty) print(session.readLateRegion());

  final UserBase u = args.isEmpty
      ? AdminUser('alice', 7, 'root')
      : RemoteUser(99, true, 'bob');
  print(readInterfaceName(u));
  if (u is AdminUser) print(readAdminRole(u));

  final order = AuditedOrder('ord-1');
  print(order.bumpAudit(3));

  final repo = BoxedRepo<String>('main');
  print(repo.castValue(args.isEmpty ? 'ok' : args.first));
  print(repo.inspectMap(<String, Object?>{'key': 'val'}));

  final ApiResult api = args.isEmpty
      ? const ApiOk('done', 200)
      : (args.length == 1 ? const ApiErr('boom') : const ApiEmpty());
  final rec = formatApiResult(api);
  print('${rec.$1}:${rec.$2}');

  print(await nestedAsyncClosure(session, 'ctx', args.isEmpty));
  print(await asyncTryCatchFinally(session, args.length > 2));
  try {
    print(syncTryCatchRethrow(args.length - 1));
  } catch (e) {
    print(e);
  }
  await for (final s in streamLabels([cfg1, cfg2])) {
    print(s);
  }

  print(readStaticConfigs(args.isEmpty));
  print(nullAssertHost(args.isEmpty ? cfg1 : cfg2));

  final out = List<Object?>.filled(2, null);
  print(loopCompressedAndArrayBarrier(out, [cfg1, cfg2], out.length));
  print(mintAndFloatLive(args.length + 3, 7, 1.5));
  print(switchJumpTable(args.length));
  print(trickyStrings(args.length));
  print(typedDataChecksum(Uint8List.fromList([1, 2, 3]), Int64List.fromList([10, 20])));
  print(threeWayChainedDispatch(args.length % 3, args.isEmpty, args.length));
  print(conflictingDispatch(args.isEmpty));
}
