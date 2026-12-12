class Frozen {
  @pragma('vm:entry-point')
  final Object text;
  const Frozen(this.text);

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  Object readSelf() => text;
}

@pragma('vm:never-inline')
Frozen make(bool flag) => flag ? const Frozen('first') : const Frozen('second');

@pragma('vm:never-inline')
Object use(bool flag) => make(flag).text;

@pragma('vm:never-inline')
String greet(bool flag) => flag ? '你好 Dart' : 'Hello Dart';

void main(List<String> args) {
  print(use(args.isEmpty));
  print(make(args.isEmpty).readSelf());
  print(greet(args.isEmpty));
}
