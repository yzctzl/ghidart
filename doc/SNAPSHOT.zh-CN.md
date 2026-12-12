# Dart AOT 快照解码与发布

这一篇接着总览讲 L1-L3。总览里的 `Box.label()` 需要两份材料。Ghidra 要知道方法的指令在哪里，也要知道 Box 的字段和 ObjectPool 里的初始值。L2 怎样从一份快照把这两份材料取出来？从磁盘上的编号读到可用的对象关系，再把能定位的内容落到 Ghidra 地址，就是这篇的主线。 [总览中的函数实例](ANALYSIS.zh-CN.md#7-一个函数怎样从声明走到伪代码)

## 1. 为什么一定要先编号，再读内容

Dart 将同类对象分组写入，SDK 把每组称为 cluster。假设表示方法声明的 Function 在前一组，指向机器码的 Code 在后一组。读到一个 Function 指向第 42 号对象时，我们完全可能还没读到那个 Code 的内容。为了解决这个问题，快照先给出每一组分配了多少对象。解析器先按组为对象编号（Alloc），然后再走一遍各组，填入对象内容和它指向的编号（Fill）。这样，即使 Code 的内容在后面，解析器也可以先记下 Function 指向第 42 号，等填完第 42 号再查它的内容。尾部的 Roots 告诉解析器从哪些对象开始查。例如要找到应用的全局对象池（ObjectPool），就读对应的根引用。

还有一个区别能够影响 Ghidra 怎么展示这些结果。第 42 号是这份快照引用表里的编号。Code 真正指向的机器码在单独的指令映像里；有些字符串的内容也在序列化流后对齐的只读映像里。这些位置都有各自的偏移。于是“第 42 号属于哪一类”“指向哪个对象”“这个对象有没有实际文件位置”是三个不同的问题。源码里分别用 CID 表示种类，用引用号（代码中的 `refId`）标识对象，用数据或指令映像的偏移求地址。理解了这层区别，就能看懂为什么有的关系只在 Dart Records 里，有的却可以直接跳到 Listing。 [L2 分析入口](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

这些编号和位置最后要交给两类代码。范围和入口交给 Ghidra 建立函数。对象、类型和池槽交给记录浏览与值分析，让用户能从一条指令查到它所用的对象。 [快照全图与取舍](ANALYSIS.zh-CN.md#2-摊开快照看全局)

## 2. 解码顺序

### 先找准要读的映像

`DartSnapshotAnalyzer.read` 从 Ghidra 的符号和映射找到数据、指令映像。分离布局先读 VM，再让应用 isolate 使用对应的 VM 基础引用表，并核对对象数量。合并布局从同一份映像取得所需信息。[读取入口](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

延迟加载单元是单独打包、运行时按需加载的一部分代码和快照数据。以 `libapp.so-2.part.so` 为例，主文件是 `libapp.so`。单元中的某个引用号可能指向主文件或更早加载的单元，含义取决于它的父单元。要分析这份文件的快照，把主文件及所需的上级单元放在旁边。自定义文件名时，在 **Dart AOT Objects → Parent AOT file** 指定直接父文件。解析器先使用父文件重建引用表，再核对程序身份和目标布局，最后读取当前单元补充的 Code 与池槽更新。 [父文件读取](../src/main/java/ghidart/snapshot/DartLoadingUnits.java)

### 按候选格式读完序列化流

`DartSnapshotHeader` 先读用于识别格式的固定字节、声明长度、快照种类、格式 hash 和特征标志。这样才知道有多大范围可读、是否是 ARM64，以及该尝试哪些布局。具体格式决定头里还有哪些计数、cluster tag 怎样拆出 CID 和标志、引用如何编码。格式 hash 能减少要尝试的布局，但有些输入不带可用的 hash，只有读完整个快照才能检查字段边界、引用表和指令范围是否一致。因此匹配 hash 的候选也要通过同样的校验，未知 hash 则从其他候选里找可以读通的布局。如果多个候选都读得通，却导出不同的含义，解析会拒绝这份解释。维护某个版本时，应以该版本的 SDK 写入代码为准。 [头部解析](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java) · [格式族](../src/main/java/ghidart/snapshot/DartVersionProfile.java) · [Dart SDK 快照读写源码](https://github.com/dart-lang/sdk/blob/main/runtime/vm/app_snapshot.cc)

接着 `readAllocCluster` 按组读取计数，为每组划定连续的引用号。已有的基础对象占据最前面的编号。有些值在 Alloc 阶段就读入，例如 Dart 用 Mint 表示的整数。读完 Alloc 后，实际引用号总数要和头部声明一致。如果少读了一组对象，后续就可能把一个数值上合法的引用号解析成别的对象，所以要在读 Fill 前做这项检查。Fill 用同一组划分补上字段、标量或字节范围。`getFillSpec` 和 `fillOneCluster` 决定每个对象怎么读；例如数组长度在两处都出现时，读取器会核对两者是否一致。此时，前面示意的 Function 与第 42 号 Code 才能搭上线。 [字节读取](../src/main/java/ghidart/snapshot/DartStream.java) · [CID 表](../src/main/java/ghidart/snapshot/DartClassId.java) · [Alloc 和 Fill](../src/main/java/ghidart/snapshot/DartClusterParser.java)

最后读 Roots。已知根让我们明白“这个 ObjectPool 是应用的全局池”，也可以找到部分 VM 辅助例程（stub）、静态字段表和分发表。分发表会把重复编码、近期值回引还原成 Code 索引。根读完时，游标必须到达所声明的序列化流末尾；对齐填充和只读数据映像单独计算。这个检查能发现一些前面没有立即触发报错的错位。 [根布局配置](../src/main/resources/ghidart/snapshot-roots.json)

### 把 Code 换算成指令地址

到这里虽然已经能找到 Function 对应的 Code，Ghidra 还需要确切的指令范围。旧布局由 Code 记录提供累计指令偏移，另一些布局从只读数据映像中的 InstructionsTable 取相对于指令映像的偏移。两条读法都换算成相对于指令映像的偏移，这样后续只需要一套函数发布逻辑。将不同起点排序后，以后一段的起点作为当前段的上界。起点相同的表项共享同一段指令。最后一段没有下一项可作上界，只能使用指令映像声明的结束位置。核对映射、对齐和 Code 数量后，再结合 Code 的字段计算普通入口、跳过部分检查的入口（unchecked），以及为特定接收者类准备的 monomorphic 入口，并检查已读出的异常入口是否在范围内。这个校验通过之后，范围和入口才可以交给 Ghidra 建立函数。 [指令表与范围](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) · [入口换算](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

## 3. 每类内容写到哪里

| 快照内容 | 如何解释 | Ghidra 的落点 |
| --- | --- | --- |
| 头、cluster 和根布局 | 确定格式、引用表范围和根的角色 | Console/分析状态与支持范围；根对应的对象进入记录浏览 |
| Library、Class、Function | 沿引用号查库 URI、类归属、名称、签名与 Code 关系 | Namespaces 按库和类组织；物理函数在 Functions，缺 URI 或归属各有相应回退位置 |
| Class、Field、Type、TypeArguments、实例 | 读类型和归属、父类关系、字段存储偏移或静态字段 ID、实例槽位；按目标布局解释可证实的字段 | Data Type Manager 的类结构；类型、实例、初始静态字段等关系在 Dart Records。字段偏移不是快照里对象自身的文件位置 |
| Code、异常入口、指令表 | 把声明和分发目标连到已确认的入口，合并共享同一段指令的表项 | 在经校验的范围内建立函数，其他入口保留标签。多个入口可以使用同一份函数体，分开建立函数会把控制流切开 |
| 一字节、双字节 String | 部分格式内联读取显式长度；其它从只读映像定位字符。分别保留 Latin-1 或 UTF-16LE 码元 | 字符有具体位置时，在原位置建立 Defined Strings 数据；引用来自真实使用。序列化长度前缀不属于字符 |
| ObjectPool | 根据条目标志区分对象引用、立即数、原生入口和需要运行时处理的槽，保留初始值和条目属性；全局池由根确定 | Library → PP 下按所属池组织的槽位；机器码证实访问来源和偏移后才生成 XREF。可证明稳定的字符串读点才可能在原生伪代码中变成字面量 |
| 数值、数组、TypedData、其他已识别 cluster | 按各自宽度、引用、载荷或字段顺序读取；保留粒度依格式和读取器而异 | 保存已解出的记录、标量、引用或文件跨度；能读出流边界不代表每个字段都有独立视图或反编译语义 |
| VM 基础对象身份、分发表、加载单元补丁 | 按 SDK 定义的引用表起始或末尾位置认出内建对象；分发索引解析到可用 Code；延迟加载单元使用父单元的引用表 | 逻辑对象关系、角色或已知目标；缺少对应延迟加载单元时保留未解析状态，运行时值仍未知 |

THR 指向 Dart 的线程状态。分析器从指令确定访问的字段偏移，b4a 可以补上已知字段名。要读取某次运行中字段的实际值，需要查看当时的线程状态。 [槽位发布](../src/main/java/ghidart/listing/DartSlotViews.java) · [PP 指令绑定](../src/main/java/ghidart/analysis/DartPoolReferences.java)

## 4. 从解析结果到用户能点的对象

`DartSnapshotAnalyzer.added` 先读取、验证，再在事务中发布。可执行地址由指令映像基址加指令偏移得到；字符地址由数据映像加经验证的字符偏移取得；引用号进入按作用域分开的对象索引。这三条路径使 Ghidra 的函数、真实字符与对象关系各自有清楚的来源。Dart Records 用对象索引展示类、实例和池槽之间的关系。其中很多关系只存在于快照的引用表里，例如一个实例属于哪个类。把它们放进普通 XREF 会让对象之间的关系看起来像机器指令的访问。真正的读取指令则可以通过 XREF 跳到字符或对应的 PP/THR 槽。 [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java)

发布函数与对象记录后，`enrich` 补上能在 Ghidra 原生使用的内容。以 Box 为例，库和类名落到符号树，已知字段偏移落到类结构，Function 到 Code 的关系能指向函数地址。字符串定义要落到实际字符上；某条指令是否引用这些字符，还得靠机器码分析把读取位置、池身份和槽位接起来。随后运行 Dart Value Uses，类结构才能跟着已确认的接收者进入伪代码。 [命名发布](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) · [类型发布](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) · [值传播](../src/main/java/ghidart/analysis/DartObjectUses.java)

## 5. 调试 L2 时先判断失败属于哪一步

- **流走不下去。** 查 Console 最先出现的 Alloc/Fill cluster、CID 和偏移，再与 SDK 的对应写入逻辑比对。遇到未知字段长度时，下一组的起点通常无法独立确定，所以这一连续流不能继续发布。分离快照中独立通过校验的 VM 部分仍可保留。应用代码还有一次机会。快照头中的指令表偏移直接指向只读数据映像，读取它不需要遍历对象流。表里也有机器码仍在、Code 对象已被裁掉的条目，所以要从表长扣掉开头这批条目，再和头部记载的 Code 数量比较。对没有独立表的旧格式，或者表也无法通过校验的映像，才需要 L1 在已知的 Dart 代码区内发现函数。
- **流读完了，有一类语义没解释出来。** 核对结构是否已确定，例如 Function 原始记录存在但语义投影无法完成。保留原始事实，状态可显示为 `PARTIAL`。这和跳过一个无法确定长度的 cluster 是两种情况。
- **结构可读，界面写入冲突。** 例如原字符地址已有用户定义的数据。独立增强步骤保留已验证结果，记录未完成项供下次重试。取消或意外发布失败时会回滚事务，因此重新打开程序时，函数、符号和引用仍对应同一次成功写入的结果。
- **记录和 XREF 都有，反编译不显示。** 检查实际发起读取的函数、池身份和槽位是否稳定，再看 Explain Pool Value 和 Value Uses 的传播证据。原生反编译展示属于另一个验收层。

适配新的格式差异时，可以先核对头部及引用计数，再确认 Roots 恰好读到序列化流末尾。然后确认指令范围与入口，最后选择一个函数，检查真实字符串的交叉引用与伪代码。对正式兼容性结论，补上同族旧样本，记录哪一项发生了验证、未验证哪些输入。 [手动验收流程](GUIDE.zh-CN.md#4-在界面里验收与定位)

如果现在想亲手确认这条路径，先按 README 的步骤运行 L2，再在指南里跟着同一个函数核对参数、字段和字符串。 [分析步骤](../README.zh-CN.md#分析文件) · [函数验收](GUIDE.zh-CN.md)

如果已经定位到读出的阶段或对象类别，可以在源码地图找到负责读取、校验和发布它的文件。 [快照解码的源码路线](SOURCE-MAP.zh-CN.md#3-l2-卡在哪一步或者对象读出来后没出现在-ghidra-里)
