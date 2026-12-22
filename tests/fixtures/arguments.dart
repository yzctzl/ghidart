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

void main(List<String> args) => abiProbe(
  args.length > 1 ? A() : B(),
  args.first,
  args.length,
  double.parse(args.first),
);
