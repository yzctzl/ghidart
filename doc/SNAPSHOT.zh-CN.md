# Dart VM 怎样保存程序，ghi-dart 怎样把它读回来

[English](SNAPSHOT.md) · **简体中文**

前面分析 [greet](ANALYSIS.zh-CN.md#6-从对象池找回两个字符串) 时，在 `b4a.json` 里查个下标就找到了字符串。这个下标是 b4a 导出时排的，原始文件里可没有一个 `strings[2882]` 等着我们去读。下面把 JSON 放到一边，直接看看 Dart VM 是如何把文件中的数据读成对象的。弄清楚了这个过程，再回头看[总览中的函数实例](ANALYSIS.zh-CN.md#7-一模一样的指令换了个返回类型)中那几个共用同一段指令的方法，也就容易理解了。

## 1. 为什么一定要先编号，再读内容

假如我们要保存一个 Dart 方法，方法所属的类里有这个方法，方法里又要记下自己属于哪个类。若每次碰到一个对象就把它的所有成员写一遍，且不说同一个类要写多少遍，单是这两个对象互相引用就没完没了了。

最简单的做法是给每个对象编个号，再碰到它就只写编号。这样又有个小问题，读到编号时，对应的对象可能还没读到。比如 `Function` 引用了第 42 号 `Code` 对象，Dart 把同类对象分组存放，SDK 称每组为 cluster，存放 Code 的那组完全可能排在后面。这里的 42 只是举例。

Dart 用两遍读写处理这种前向引用。第一遍叫 Alloc，读完就知道每组对象占哪些编号。第二遍叫 Fill，按同样的分组顺序读对象内容。读到方法声明时，先记下它引用第 42 号对象。等 Code 组读完，就可以查第 42 号记录中保存的指令位置。即使两个对象互相引用，这个办法也一样有效。

解码时最容易弄混三个数字。

- `refId` 是对象在引用表中的编号。例子里的 42 只在对应的引用表中有意义。
- CID 是类编号。许多不同的 Code 对象可以有相同的 CID。
- 指令偏移说明代码从指令映像的哪个字节开始。用映像基址加上这个偏移，才得到能在 Ghidra 里跳转的地址。

[L2 分析入口](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

在前面的例子里，`Frozen.readSelf` 和 `Frozen` 的 `text` getter 都能查到 `0xec54c` 这个地址。如果拿这个地址当作方法的唯一编号，后读到的方法就把前一个覆盖了。保留各自的声明和引用号，就既能从方法找到机器码，又能从机器码反查有哪些方法共用它。[快照全图与取舍](ANALYSIS.zh-CN.md#2-摊开快照看全局)

## 2. 解码顺序

### 先找准要读的映像

从 `DartSnapshotAnalyzer.read` 看起。它先按程序里的符号和内存映射找到快照数据和指令。分离布局中，VM 快照保存多个 isolate 共用的基础对象，应用自己的 isolate 快照可以引用它们。因此必须先读 VM，再用这张表初始化应用的引用表，并核对基础对象数量。合并布局把两部分放在同一份映像中。[读取入口](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

有的应用把某个功能单独打包，等用户第一次使用时再加载。Android 上的 `libapp.so-2.part.so` 就是这样的延迟加载单元。它可以引用主文件 `libapp.so` 中已有的对象，也可以依赖另一个先加载的单元。

单独导入这个文件时，把主文件和它依赖的上级单元放在旁边。若改过文件名，打开 **Dart → Settings… → Program**，在 **Parent AOT binary for a loading unit** 中指定直接父文件。解析器沿父链重建引用表，核对程序身份和目标布局，再读取当前单元新增的 Code 和更新的池槽。[父文件读取](../src/main/java/ghidart/snapshot/DartLoadingUnits.java)

### 按候选格式读完序列化流

`DartSnapshotHeader` 从头部读取魔数、长度、快照种类、格式 hash 和特征标志。长度限定了读取范围。格式决定后面有哪些计数、怎样从 cluster 标签拆出 CID，以及怎样解读引用号。

已知 hash 可以让解析器先试最可能的布局，但候选仍须通过对象计数、引用和指令范围校验。没有可用的 hash 时，解析器会尝试其他布局。如果有两种读法都能读到末尾，却把相同的数据解释成了不同对象，选其中任意一种都可能把方法名挂到错误的函数上。此时解析器会拒绝这份结果。

[头部解析](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java) · [格式族](../src/main/java/ghidart/snapshot/DartVersionProfile.java) · [Dart SDK 快照读写源码](https://github.com/dart-lang/sdk/blob/main/runtime/vm/app_snapshot.cc)

进入 Alloc 后，`readAllocCluster` 从基础对象之后的第一个空号开始，给每组对象划出连续的编号。有些内容在这里就已写入，例如 Mint 表示的整数。最后一个编号必须和头部计数对得上。假如某组少算了一个对象，后面的引用号仍可能全在合法范围内，但每个号指向的对象都错了。

到了 Fill，`getFillSpec` 根据 CID 选择读法，`fillOneCluster` 依次读字段引用、标量或原始字节。某些格式在 Alloc 和 Fill 都保存数组长度，两处应当相等。这样的重复信息很有用，它能让读取器在刚刚错位时就发现问题。

Code 是个容易读错的例子。编译器可以保留机器码，却省掉对应 Code 对象的部分引用。读取器需要先知道哪些引用还在，才能找到下一条记录。Dart 2.12 把状态字写在引用之后，读到它时这一组引用已经读完了。2.13 先写栈映射引用，再写状态字，剩余引用是否出现要看状态字。到了 2.14，状态字已经移到 Alloc，读取 Fill 前就知道该读多少项。若把 2.13 的首项当作函数所属对象，得到的引用号很可能合法，指向的却是栈映射。

这就是 [CodeLayout](../src/main/java/ghidart/snapshot/DartVersionProfile.java) 单独记录状态字位置、引用数和丢弃标志位的原因。调整 CID 编号不会改变这三个值。改动读取顺序时，可以用 [SnapshotLayoutTest](../tests/offline/SnapshotLayoutTest.java) 里的短字节序列分别检查所属对象、异常处理表和最后的读取位置。

[字节读取](../src/main/java/ghidart/snapshot/DartStream.java) · [CID 表](../src/main/resources/ghidart/class-ids.txt) · [Alloc 和 Fill](../src/main/java/ghidart/snapshot/DartClusterParser.java)

### 字符串前面多出来的一个字节

刚做字符串显示的时候，在 Listing 里能看到一段文字紧挨着下一段文字，中间总夹着一两个 `??`。拿这次用的 `app.so` 来看，下面两段分别从字符串起点往前多取了一个字节，左边用 RVA。

```text
00015ad5   8f  60 4f 7d 59 20 00 44 00 61 00 72 00 74 00
000164c0   94  48 65 6c 6c 6f 20 44 61 72 74
```

第二行很明显，去掉 `94`，后面就是 `Hello Dart`。第一行按小端序每两个字节读，去掉 `8f`，`4f60` 是“你”，`597d` 是“好”。这两个多出来的字节有什么用呢？

看 [DartStream.readUnsigned](../src/main/java/ghidart/snapshot/DartStream.java)。这种无符号变长整数每次读 7 位，最高位为 1 时结束。恰好这两个数都只占一个字节，去掉最高位，分别得到 `0x0f` 和 `0x14`。再看 [DartClusterParser.readFillStrings](../src/main/java/ghidart/snapshot/DartClusterParser.java)，这个格式把字符宽度标志放在最低位，剩下的才是码元数。

```text
8f → 0f →  7 个码元，每个 2 字节，正文占 14 字节
94 → 14 → 10 个码元，每个 1 字节，正文占 10 字节
```

这就对上了。若把 `8f` 也算到正文里，后面每个双字节字符都会错开一位。若按 C 字符串一直读到 `00`，第一行读到空格就要停，第二行则可能连下一个对象也读进来。ghi-dart 分别记录前缀和正文的位置，交给 Ghidra 定义字符串的是从 `0x15ad6` 和 `0x164c1` 开始的两段正文。

这里有个版本差异。旧的内联格式可以从 CID 判断字符宽度，长度就不用再右移一位。还有些字符串放在只读数据映像里，要按映像中的对象布局取长度。看到 `??` 就往前取一个字节套上面的算法，换个样本很容易算错。

### 哪个对象池是全局池？

读完 Fill，已经知道哪些对象是 ObjectPool，却还不知道应用把哪个当作全局池。流末尾的 Roots 按约定顺序保存一批有固定用途的引用。取出全局池那一项，沿引用号就能查到对应对象。类似地还能找到部分 VM 辅助例程（Stub）、静态字段表和分发表。

分发表中重复的目标可以只写一次，后续条目也可以回引近期值。解码器把它们展开为 Code 索引。读完 Roots 后，游标应恰好停在头部声明的流末尾（在已观测到的 Dart 3.13.7 合并版 Shorebird 快照中，分发表末尾还会多出一个编码为 `0x80` 的零字节，解析器仅对该特定尾部放行）。后面的对齐填充和只读数据映像另算。[根布局配置](../src/main/resources/ghidart/snapshot-roots.json)

遇到自定义引擎或 Shorebird 这类变体时，预定义符号或 Stub 的数量可能与标准 SDK 不同。解析器不会按固定下标硬套名字：对于预定义符号区，它借助紧随其后的 256 个连续单字符对象（`0x00`–`0xFF`）定位终点；对于合并快照中的 Stub 表，则沿 Code 引用一直读到 `true` / `false` / `null` 三个 API 句柄为止，再结合 Fill 阶段独立记下的 `LazyCompile` 和 `UnknownDartCode` 核对顺序。Stub 数量变化时，槽位会如实保留为编号；只有预定义符号数发生偏移时，解析器才会尝试读取同目录下 架构和 snapshot hash 都匹配的 `libflutter.so`，提取引擎自身的 Stub 名表完成对齐。[引擎 Stub 对齐](../src/main/java/ghidart/snapshot/DartEngineStubs.java)

### 把 Code 换算成指令地址

回到第 42 号 Code。旧格式把指令位置的差值写在 Code 记录中，需要按顺序累加。另一些格式把指令偏移放进只读数据映像的 `InstructionsTable`。两种读法最终都得到相对于指令映像的偏移。

这份样例中，指令映像从 RVA `0x70000` 开始，`greet` 和 `make` 的起点分别是 `0x11705c` 和 `0x117070`。换成相对指令映像的偏移，分别为 `0xa705c` 和 `0xa7070`。两者相差 `0x14` 字节，正好是前面看到的 5 条 ARM64 指令。

一般情况下，找到下一个不同的起点就能划出当前代码块的上界。起点相同的记录共用一段指令。最后一段没有后继项，就取指令映像声明的末尾作上界。范围里还可能有填充，不能把长度除以 4 就当作实际执行的指令数。

范围起点未必就是普通入口。起始几条指令可能只供特定接收者的入口（monomorphic）使用。解析器核对映射、对齐和 Code 数量，再结合 Code 的字段计算普通入口、unchecked 入口和 monomorphic 入口。包括已读出的异常入口在内，每个入口都必须落在所属范围里。[指令表与范围](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) · [入口换算](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

## 3. 每类内容写到哪里

| 快照内容 | 读取方式 | 在 Ghidra 中查看 |
| --- | --- | --- |
| 头部、cluster 和根 | 识别布局，确定引用号范围和根的用途 | Console 和 Analysis Status 显示解析结果，根指向的对象可在 Dart Records 中浏览 |
| Library、Class、Function | 沿引用号查库 URI、类归属、名称、签名与 Code 关系 | Namespaces 按库和类组织；函数入口在 Functions，缺少 URI 时查 UnknownSource，缺少声明时查 Unresolved |
| Class、Field、Type、TypeArguments、实例 | 读类型和归属、父类关系、字段存储偏移或静态字段 ID、实例槽位；按目标布局解释可证实的字段 | Data Type Manager 的类结构；类型、实例、初始静态字段等关系在 Dart Records。字段偏移不是快照里对象自身的文件位置 |
| Code、异常入口、指令表 | 把声明和分发目标连到已确认的入口，合并共享同一段指令的表项 | 在经校验的范围内建立函数，其他入口保留标签。多个入口可以使用同一份函数体，分开建立函数会把控制流切开 |
| 一字节、双字节 String | 部分格式内联读取显式长度；其它从只读映像定位字符。分别保留 Latin-1 或 UTF-16LE 码元 | 字符有具体位置时，在原位置建立 Defined Strings 数据；引用来自真实使用。序列化长度前缀不属于字符 |
| ObjectPool | 根据条目标志区分对象引用、立即数、原生入口和需要运行时处理的槽，保留初始值和条目属性；全局池由根确定 | Library → PP 下按所属池组织的槽位；机器码证实访问来源和偏移后才生成 XREF。可证明稳定的字符串读点才可能在原生伪代码中变成字面量 |
| 数值、数组、TypedData 等 | 按元素宽度和引用顺序读取，或记录原始字节范围 | Dart Records 可以查看已解出的标量和引用。只记录了范围的数据还需要回到文件中查看 |
| VM 基础对象身份、分发表、加载单元补丁 | 按 SDK 定义的引用表起始或末尾位置认出内建对象；分发索引解析到可用 Code；延迟加载单元使用父单元的引用表 | 逻辑对象关系、角色或已知目标；缺少对应延迟加载单元时保留未解析状态，运行时值仍未知 |

THR 指向 Dart 的线程状态。分析器从指令确定访问的字段偏移，b4a 可以补上已知字段名。要读取某次运行中字段的实际值，需要查看当时的线程状态。 [槽位发布](../src/main/java/ghidart/listing/DartSlotViews.java) · [PP 指令绑定](../src/main/java/ghidart/analysis/DartPoolReferences.java)

## 4. 为什么有些对象能跳转，有些只能在记录里查

以字符串为例。假设一个实例的字段引用了字符串，另一个方法又通过对象池读到了同一个字符串。前者描述两个对象的关系，后者有一条具体的读取指令。把两者都列进字符的 XREF，查找使用点时就很难分辨哪个地址能带你回到代码。

`DartSnapshotAnalyzer.publishSnapshot` 在校验后开启数据库事务。它按快照分别保存对象编号，用 [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java) 建立双向关系，供 **Dart Records** 浏览。指令和字符则各自用所属映像的基址加上偏移定位。只有确认了读指令、池槽和字符位置，才有从代码跳到字符的交叉引用。

接下来由 `enrich` 把类名放到符号树，按字段偏移建立类型，给字符定义数据。做到这里，已经可以查到 `Frozen` 的 `text` 位于偏移 8。还有个问题，`use` 里的 `x0` 是不是指向一个 `Frozen`？这一点光看类表就无能为力了。运行 **Dart → Analyze Functions…**，从 `make` 的两条返回路径追到这次读取，才能把字段名用在合适的地方。

[命名发布](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) · [类型发布](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) · [值传播](../src/main/java/ghidart/analysis/DartObjectUses.java)

## 5. 调试 L2 时先判断失败属于哪一步

### Fill 报错，但函数还在

先记下 Console 最早报错的 cluster、CID 和流偏移，对照同一版本 SDK 的写入顺序。若连当前字段的长度都无法确定，就找不到下一组的起点。继续读可能给成千上万个对象配错编号。分离布局中已经独立读通的 VM 快照仍然可以保留。

有些格式在头部另存了指令表的位置，读取这张表不必穿过损坏的对象流。校验数量时要注意，表头可能有一批条目只剩机器码，Code 对象已经被裁掉。扣掉它们之后，才应该与快照头里的 Code 数量比较。程序分析找不到匹配的 b4a 导出时，会尝试这条路径。表也不可用的部分才交给 L1。

### 已经读完，却没有预期的类名或字段

先到 **Dart Records → Raw records** 查原始记录。若 Function 还在，沿所属引用查 Class，再看它是否关联了能定位的 Code。如果只缺其中一项，插件可以保留其余记录并报告 `PARTIAL`。这时应当查缺失的关系，没必要从头调整整个流的读法。

### 有字符地址，Defined Strings 里却找不到

跳到该地址看是否已有用户定义的数据。独立的写入步骤发生冲突时，插件会记录未完成项，保留其他已经验证的结果。取消任务或遇到未处理的异常则会回滚当前事务。重试前先分清这两种情况，避免把上一次成功的结果当成了本次输出。

### 字符和 XREF 都有，伪代码却没有字面量

在读取指令上打开 **Dart → Advanced → Print Diagnostics… → Pool evidence**，查池的来源、槽能否改写，以及原始字符能否用字面量完整表示。

修正读取逻辑后，用同一格式族的一份旧样本和触发问题的新样本分别回归。除了检查 Roots 的结束位置，还要选一个方法，核对入口、字段和字符串的实际使用。[手动验收流程](GUIDE.zh-CN.md#4-在界面里验收与定位)

[分析步骤](../README.zh-CN.md#分析文件) · [函数验收](GUIDE.zh-CN.md)

[快照解码的源码路线](SOURCE-MAP.zh-CN.md#3-l2-卡在哪一步或者对象读出来后没出现在-ghidra-里)
