class Box {
  dynamic value;
  Box();
}

@pragma('vm:never-inline')
double inner(int x) => x * 1.5;

@pragma('vm:never-inline')
double outer(int x) => inner(x);

@pragma('vm:never-inline')
dynamic boxed(int x) {
  final b = Box();
  b.value = outer(x);
  return b.value;
}

@pragma('vm:never-inline')
double loadBox(Box b) => b.value as double;

@pragma('vm:never-inline')
double readBox(Box b) => loadBox(b);

@pragma('vm:never-inline')
dynamic boxLoad(Box b) {
  final c = Box();
  c.value = readBox(b);
  return c.value;
}

@pragma('vm:never-inline')
double pinned(Box b) => b.value as double;

@pragma('vm:never-inline')
int word(int x) => x + 3;

@pragma('vm:never-inline')
double clobber(int x) {
  final a = outer(x);
  final n = word(x);
  return a + n;
}

@pragma('vm:never-inline')
double pick(int x) => x > 0 ? outer(x) : x * 2.5;

@pragma('vm:never-inline')
double overwrite(int x) {
  outer(x);
  return x * 2.5;
}

void main(List<String> args) {
  print(boxed(args.length));
  final b = Box();
  b.value = outer(args.length);
  print(loadBox(b));
  print(boxLoad(b));
  print(pinned(b));
  print(clobber(args.length));
  print(pick(args.length));
  print(overwrite(args.length));
}
