@pragma("vm:never-inline")
String abiNamed(String k, int n, {String? unit, String? note}) =>
    '$k:$n:$unit:$note';
@pragma("vm:never-inline")
double abiMix(int n, double x, int y, {double bias = 0, String? unit}) =>
    n * x + y + bias + (unit?.length ?? 0);
@pragma("vm:never-inline")
String abiWide(
  int a,
  int b,
  int c,
  int d,
  int e,
  int f,
  int g,
  int h, {
  String? unit,
}) => '${a + b + c + d + e + f + g + h}:$unit';
@pragma("vm:never-inline")
String abiGen<T>(T item, {String? note}) => '$T:$item:$note';

abstract class Check {
  bool accepts(String a, {String? note});
}

class A implements Check {
  @pragma("vm:never-inline")
  bool accepts(String a, {String? note}) => a == note;
}

class B implements Check {
  @pragma("vm:never-inline")
  bool accepts(String a, {String? note}) => a != note;
}

@pragma("vm:never-inline")
void abiProbe(Check c, String k, int n, double x) {
  print(abiNamed(k, n, unit: k, note: "ok"));
  print(abiNamed(k, n, note: k));
  print(abiMix(n, x, n + 1, unit: k, bias: x));
  print(abiMix(n, x, n + 1, bias: x));
  print(abiWide(n, n + 1, n + 2, n + 3, n + 4, n + 5, n + 6, n + 7, unit: k));
  print(abiGen<String>(k, note: "ok"));
  print(c.accepts(k, note: "ok"));
}

abstract class Lookup {
  Object apply<T, U>(Object data, Object other);
}

class Left implements Lookup {
  @pragma('vm:never-inline')
  Object apply<T, U>(Object data, Object other) => '$T:$U:$data:$other';
}

class Right implements Lookup {
  @pragma('vm:never-inline')
  Object apply<T, U>(Object data, Object other) => '$other:$data:$U:$T';
}

@pragma('vm:never-inline')
bool usesResult<T, U>(Lookup lookup, Object data, Object other) =>
    identical(lookup.apply<T, U>(data, other), data);

@pragma('vm:never-inline')
Object forward<T, U>(Lookup lookup, Object data, Object other) =>
    lookup.apply<T, U>(data, other);

@pragma('vm:never-inline')
Object viaClosure(Object Function(Object) callback, Object data) =>
    callback(data);

@pragma('vm:never-inline')
void discard(Object Function(Object) callback, Object data) {
  callback(data);
}

void main(List<String> args) {
  abiProbe(args.length > 1 ? A() : B(), args.first, args.length, double.parse(args.first));
  Object callback(Object data) => '$data:${args.length}';
  final fn = args.isEmpty ? callback : (Object data) => data;
  print(viaClosure(fn, args));
  discard(fn, args);
  final lookup = args.isEmpty ? Left() : Right();
  print(usesResult<String, int>(lookup, args, args.length));
  print(usesResult<int, bool>(lookup, args.length, args.isEmpty));
  print(forward<String, int>(lookup, args, args.length));
  print(forward<int, bool>(lookup, args.length, args.isEmpty));
}
