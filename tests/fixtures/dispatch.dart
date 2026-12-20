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

void main(List<String> args) {
  print(chained(args.isEmpty, args.length > 1));
  print(localNested(args.isEmpty, args.length > 2));
}
