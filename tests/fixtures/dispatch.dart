class Box {
  @pragma('vm:entry-point')
  final Object text;
  const Box(this.text);
}

abstract class Source {
  Box fetch(bool flag);
}

class One implements Source {
  const One();
  @pragma('vm:never-inline')
  Box fetch(bool flag) => flag ? const Box('one') : const Box('two');
}

class Two implements Source {
  const Two();
  @pragma('vm:never-inline')
  Box fetch(bool flag) => flag ? const Box('three') : const Box('four');
}

class Holder {
  final Source source;
  const Holder(this.source);
}

@pragma('vm:never-inline')
Object localNested(bool choose, bool flag) {
  final holder = choose ? const Holder(One()) : const Holder(Two());
  return holder.source.fetch(flag).text;
}

abstract class Factory {
  Source create();
}

class First implements Factory {
  const First();
  @pragma('vm:never-inline')
  Source create() => const One();
}

class Second implements Factory {
  const Second();
  @pragma('vm:never-inline')
  Source create() => const Two();
}

@pragma('vm:never-inline')
Object chained(bool choose, bool flag) {
  final factory = choose ? const First() : const Second();
  return factory.create().fetch(flag).text;
}

abstract class Pricing {
  double quote(int count, double factor);
  double rate(double amount);
  (int, int) span(int x);
}
class A implements Pricing {
  const A();
  @pragma('vm:never-inline')
  double quote(int count, double factor) => count * factor;
  @pragma('vm:never-inline')
  double rate(double amount) => amount + 2;
  @pragma('vm:never-inline')
  (int, int) span(int x) => (x, x + 1);
}
class B implements Pricing {
  const B();
  @pragma('vm:never-inline')
  double quote(int count, double factor) => count + factor;
  @pragma('vm:never-inline')
  double rate(double amount) => amount - 3;
  @pragma('vm:never-inline')
  (int, int) span(int x) => (x + 1, x);
}
@pragma('vm:never-inline')
double price(bool choose, int count, double factor) {
  final Pricing p = choose ? const A() : const B();
  return p.quote(count, factor) + 0.5;
}
@pragma('vm:never-inline')
double cost(bool choose, double x) => (choose ? const A() : const B()).rate(x) * 1.5;
@pragma('vm:never-inline')
int width(bool choose, int x) {
  final pair = (choose ? const A() : const B()).span(x);
  return pair.$2 - pair.$1;
}
void main(List<String> args) {
  print(chained(args.isEmpty, args.length > 1));
  print(localNested(args.isEmpty, args.length > 2));
  print(price(args.isEmpty, args.length, args.length + 2.3));
  print(cost(args.isEmpty, args.length + 2.3));
  print(width(args.isEmpty, args.length));
}
