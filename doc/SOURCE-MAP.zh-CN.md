# ghi-dart 源码地图

[English](SOURCE-MAP.md) · **简体中文**

有一次分析 Dart 函数，反编译出来动不动就有八九个参数。最麻烦的是名字、类的归属都对，连调用的函数也对，看上去还挺像那么回事。若从导入函数名的地方查起，恐怕要绕一大圈。名字是从声明读到的，参数却可能是 Ghidra 分析了寄存器和栈的用法之后推出来的。

下面记录几个调试时经常要去的地方。贯穿全文的例子是[测试用的几个 Dart 函数](../tests/fixtures/main.dart)。第一次接触这份代码，可以先按[函数分析指南](GUIDE.zh-CN.md)找到 `use` 中的字段读取，断点就设在处理这条指令的地方。各部分的来龙去脉见[分析总览](ANALYSIS.zh-CN.md)。

| 遇到的问题 | 从哪里切入 |
| --- | --- |
| 导入时没有 Dart 语言，或者同一条指令的解码和预期不同 | [文件映射与语言规格](#1-文件打不开或者打开后语言不对) |
| 调用进了错误的函数，或者备用入口被切成独立函数 | [入口来源、控制流及边界发布](#2-没找到函数或者入口落在另一个函数中) |
| Console 报快照解析失败，或者缺库、类和对象关系 | [快照读取与写入](#3-l2-卡在哪一步或者对象读出来后没出现在-ghidra-里) |
| 函数已经建好，参数不对或字段退回裸偏移 | [ABI 和类型传播](#4-函数已经存在参数字段或伪代码为什么还不对) |
| 槽位有初始值，但找不到字符 XREF 或字符串字面量 | [池访问、引用与字面量](#5-从一条-pp-读取追到-listingxref-和伪代码) |
| 修改后要确认构建、安装或发布的入口 | [构建和发布](#6-构建安装和发布的入口) |

## 断点停下来时，先确认这个数字是什么

拿 `greet` 返回中文的那条指令来说，`0x117060`、`0x217060`、`0x5838` 和 `0x15ad6` 都可能在调试器里碰到。中间要是少加了一次基址，或者多加了一次，断点的地址条件永远也不会成立。

```text
程序基址 0x100000 + 指令 RVA 0x117060 = 0x217060
程序基址 0x100000 + 正文 RVA 0x015ad6 = 0x115ad6
运行时 PP          + 池内偏移 0x005838 = 存放字符串引用的槽地址
```

前两行在 Ghidra 里就能算，最后一行没有运行时的 PP，静态分析只用池的身份和偏移找槽。

| 位置 | 来源与用途 | 在哪里转换 |
| --- | --- | --- |
| 文件偏移与快照流偏移 | 文件偏移定位容器或 Mach-O slice 中的字节。Fill 报错用快照数据缓冲区内的偏移，须先知道缓冲区从哪里读出。 | ELF/Mach-O Loader 负责文件映射。沿 L2 查字符位置时，用数据映像地址加已验证的字符偏移。 |
| RVA | 相对于 Ghidra 程序映像基址的位置。L3 的 `codeUnits` 用它；L2 在发布 Code 前也转换到同一坐标。 | `DartAotAnalyzer.applyBoundaries` 加上 image base；`verifyIdentity` 用这个地址核对 JSON 中的字节样本。 |
| 快照引用号 | VM、isolate 或延迟加载单元的引用编号，用来找对象、Code 或声明。需要连同作用域一起解释。 | `DartSnapshotAnalyzer.publish` 建立作用域内的对象记录；只有能够定位字节或指令的记录才会连到实际文件地址。 |
| PP/THR 偏移 | 某个池或线程结构的成员位置，用来回答一条 load/store 访问了哪个槽。 | `DartSlotViews` 建立导航位置；按所属对象池或线程字段查找。 |

查一条错误的 XREF 时，最好把指令地址、目标地址和地址空间一起记下来。快照流偏移尤其容易误用，Console 里的报错位置通常不能直接填进 Ghidra 的 Go To。

## 1. 文件打不开，或者打开后语言不对

从 [DartElfLoader](../src/main/java/ghidart/importer/DartElfLoader.java) 的 `findSupportedLoadSpecs` 查起。它识别 ARM64 ELF 和 Dart 快照标记，再由 Ghidra 的 ELF Loader 映射文件。[AARCH64dart.opinion](../data/languages/AARCH64dart.opinion) 为这个 Loader 声明可选语言。Mach-O 没有专用 Loader，从 Ghidra 原生导入窗口选好 slice 和 Dart 语言后，才进入相同的分析流程。把容器映射交给 Ghidra，可以同时复用段、符号和地址重定位的处理。

同一个 ARM64 文件，选原生 AArch64 和选 Dart 有什么区别？两者都能把机器码翻成指令，但原生程序里的 x27 未必指向对象池。入口处的 [DartTarget](../src/main/java/ghidart/target/DartTarget.java) 先认 Ghidra 选中的语言。选了 Dart，快照读取器还要核对特征里的架构，导入 b4a 时也会核对文件中的目标架构和入口对齐。这样一来，导错文件不会把另一种架构的分析结果写进来。

已选中 Dart 语言后，从 [AARCH64.ldefs](../data/languages/AARCH64.ldefs) 查它实际挂载的处理器和编译器规格。想核对一条指令的解码或原始 P-code，读 [AARCH64dart.slaspec](../data/languages/AARCH64dart.slaspec) 及其包含的官方 ARM64 源码。想核对寄存器名和角色，读 [AARCH64dart.pspec](../data/languages/AARCH64dart.pspec)。想核对 VMSP、输入输出存储、保留寄存器或 runtime 调用模型，读 [AARCH64dart.cspec](../data/languages/AARCH64dart.cspec)。这样可以先判断问题来自语言定义，还是出在某个函数的分析结果。 [导入步骤](../README.zh-CN.md#分析文件)

### Loader 到语言模型的交接

调试 ELF 时，先确认 `findSupportedLoadSpecs` 是否返回 Dart 方案，然后确认最终 `Program` 的语言 ID 和编译器 ID。前面失败时查 ELF 位宽、快照标记和装载段；后面失败时查用户所选的导入方案和 `.ldefs`。机器码能显示只说明 ARM64 解码可用；Dart 调用约定还依赖选中的 `.cspec`。相同的检查也适用于由原生 Loader 导入的 Mach-O。

如问题只出现在一条指令上，用同一地址同时看 Listing 和 `Instruction.getPcode()`。如果解码或原始 P-code 已经有误，先查 SLEIGH 包装和官方定义；如果这里只是一个普通 LOAD，只有反编译结果发生差异，就查第 5 节的常量池分支。这样不会把 Ghidra 原始指令语义的问题修到值分析里。

## 2. 没找到函数，或者入口落在另一个函数中

### 自动分析和手动操作在哪里汇合

导入时启用 **Dart Program Analysis**，先在 [DartStartupAnalyzer](../src/main/java/ghidart/analysis/DartStartupAnalyzer.java) 的 `added` 设断点。已有结果且分析版本相同时，它会直接返回。选择 **Dart → Analyze Program…** 则会跳过这项检查。两条路径真正执行分析时都进入 `analyzeProgram`。

```text
DartStartupAnalyzer.analyzeProgram
  ├─ DartSnapshotAnalyzer.publishSnapshot   读快照，记下没有恢复的代码区
  ├─ B4aImportAnalyzer.importSidecar        查找并导入匹配的 b4a.json
  └─ Publication.recoverMissing             决定是否还需要补建函数
```

如果数据库已有 b4a 导入记录，最后一步会保留导出的边界并返回。否则，有独立指令表的映像先尝试按表建函数，剩下的已知代码区才交给 L1。

手动运行 **Advanced → Program Stages** 中的单项任务时，路径更短。[DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java) 注册菜单，[DartAnalysisDialog](../src/main/java/ghidart/listing/DartAnalysisDialog.java) 收集选项，[DartAnalysisTasks](../src/main/java/ghidart/analysis/DartAnalysisTasks.java) 的 `run` 从后台线程调用相应分析器的 `added`。**只在单项分析器的 `added` 上设断点，会漏掉自动分析。** 两条路径都从 [DartOptions](../src/main/java/ghidart/analysis/DartOptions.java) 取选项名，实际收到的值可以在 `optionsChanged` 里看。

查当前状态用 `DartAnalysisTasks.analysisStatus(program, address)`，菜单和脚本都能读到这份结果。`DartStartupAnalyzer.status` 记的是上次程序任务成功时的数据来源。单独刷新快照或导入 JSON 后，这两处可能不同。

### 接下来该跟哪个方法

| 眼下的情况 | 沿哪条路查 |
| --- | --- |
| 从 Advanced 运行机器码函数恢复 | 从 [DartFunctionAnalyzer](../src/main/java/ghidart/analysis/DartFunctionAnalyzer.java) 的 `recover` 追入口来源、选定的托管区和分支。先确认入口为何成为候选，再查它为何与已有函数冲突，或从哪条分支开始无法确定下一条指令。 |
| 快照分析 | 在 [DartSnapshotAnalyzer](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java) 的 `publishSnapshot` 看选中了哪份映像和格式。用 [DartInstructionsTable](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) 核对相邻代码块、最后一段的上界及备用入口 |
| b4a 导入 | [B4aImportAnalyzer](../src/main/java/ghidart/importer/B4aImportAnalyzer.java) 的 `importSidecar` 查找文件，[DartCodeIndex](../src/main/java/ghidart/importer/DartCodeIndex.java) 读取映像和入口，[B4aImporter](../src/main/java/ghidart/importer/B4aImporter.java) 的 `importFile` 写入名称、类、池和注释。单独导入都正常、合在一起却缺字段或槽位时，查 [B4aFacts](../src/main/java/ghidart/importer/B4aFacts.java) 如何按类编号和访问指令关联记录 |
| 范围和入口已经算对，Listing 里的函数仍不对 | L2、L3 都走 [DartAotAnalyzer.applyBoundaries](../src/main/java/ghidart/importer/DartAotAnalyzer.java)。核对主入口、备用入口标签、重叠范围与用户编辑保护。这个类也是高级菜单中仅从 JSON 发布边界的内部实现，因此两种 JSON 用法共用同一套函数发布规则。 |

这些分析器的消息可从 [DartAnalysisLog](../src/main/java/ghidart/analysis/DartAnalysisLog.java) 追到当前工具的 Console。没有活动工具时沿用调用方的日志；这样 GUI 和 headless 都能收到同一阶段的诊断。

### 实际设断点时怎样判断一个候选为何落选

在 L1 的 `recover` 记下传进来的已知入口、扫描候选和可执行范围。然后在同一文件的 `Discovery.run` 和 `Discovery.trace` 跟这个地址。回看产生的 `Trace`：`body` 是已走过的指令范围，`calls` 能引入新的强入口，`failure` 和 `mayReturn` 用来决定是否可以把此路径作为完整函数。函数序言只能说明这里可能是入口。如果外层函数的控制流已经能到达这里，这段指令可能只是内部代码。L1 记录函数体归属，供稍后 L2/L3 辨认哪些函数仍是可替换的自动结果。

遇到间接跳转，在 `Discovery.resolveSwitches` 看 Ghidra 恢复的跳表、[DartSsaValues.jumpTargets](../src/main/java/ghidart/analysis/DartSsaValues.java) 返回的有限候选地址，以及 [DartSwitchTables](../src/main/java/ghidart/analysis/DartSwitchTables.java) 恢复的 Dart AOT `Int32` `TypedData` Switch 跳表。这里的 SSA 是反编译器用来区分每次赋值、显式表示分支合并的中间形式。核对目标是否都落在选中的可执行区，是否撞进别的函数，重新追踪后能否闭合。证据不够时保留未解析；现有的 FFI callback 表单独识别并标出入口和共享体，共享原生代码不应再作为 Dart 托管函数候选。

L2 和 L3 到 `applyBoundaries` 时，先比较一行 `CodeUnit` 的 `start`、`end`、`primaryEntry` 和 `entries`。范围用左闭右开表示；多个入口可以落到同一个范围内。如果这一行已经正确，查 `instructionBody` 生成的指令集合，再按情况看 `reconcileL1` 或 `relocateLoaderPlaceholder`。前者判断能否调整之前自动创建的函数体，后者处理落在备用入口的 Loader 占位。这里会区分尚未分析的 Loader 占位和用户已修改的函数。如果用户已改过，边界冲突应当能解释为保留旧所有者，而不应绕过这个判断另建一个重叠函数。

### JSON 能导入，为什么仍少了名称、类型或引用

在 `B4aImportAnalyzer.importSidecar` 和 `DartAotAnalyzer.findMetadata` 看最终选中的 JSON 路径。`DartCodeIndex.read` 读取范围和入口，`verifyBinary` 核对原文件，`DartAotAnalyzer.verifyIdentity` 还要比较加载后相同 RVA 的字节。这能防止另一版应用的名称被写到当前程序。

如果只执行了 **Advanced → Import b4a Boundaries Only…**，任务会直接进入 `DartAotAnalyzer`。想检查完整导入，改用 **Program Stages → Import b4a Information…**。

在 `B4aImporter.importFile` 里，`scan(path, false)` 先校验逐项记录，随后在同一个事务里发布 Code、类、结构和池，再用 `scan(path, true)` 写入声明及指令记录。缺字段名时从 `publishClasses` 和 `publishLayout` 查导出有无布局。函数名称则查 `publishDeclaration` 的入口归属和现有符号来源。某条指令缺 IL 时查 `publishDeclaration` 对代码范围的判断，以及 Listing 的 `B4aAnnotationFieldFactory.getField`。这些文本注释无法验证函数的物理 ABI。

字符缺地址时，查 `publishPool` 里字符 RVA 指向的已加载字节是否与导出内容匹配。即便没有唯一字符地址，导出中的稳定字符串仍可能作为值在伪代码里显示。此时应当能解释其来源，且不会建立一个指向猜测地址的字符 XREF。

## 3. L2 卡在哪一步，或者对象读出来后没出现在 Ghidra 里

先从 Console 分清两种情况。解析器读错了一组对象，可能直到下一组才会报错。这时要从报错位置往前查。若对象已经能在 Dart Records 里找到，问题就缩小到了它与 Code 的关联、地址换算或数据库写入。记下对象所属的快照和引用号，沿同一条记录往后查。[完整快照布局](SNAPSHOT.zh-CN.md)

| 问题 | 对应源码和要核对的中间结果 |
| --- | --- |
| 快照起点、特征或格式候选不对 | [DartSnapshotHeader](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java) 读头、特征和流范围；[DartVersionProfile](../src/main/java/ghidart/snapshot/DartVersionProfile.java) 集中实际格式差异；[DartClassId](../src/main/java/ghidart/snapshot/DartClassId.java) 从[编号表](../src/main/resources/ghidart/class-ids.txt)读取该版本的 CID。每列从表头标注的版本开始生效，直到下一次重编号。0 表示该版本没有这个类。先确定这些，才能判断后续字段和长度应当怎么读。 |
| Alloc、Fill 或 Roots 卡住 | [DartStream](../src/main/java/ghidart/snapshot/DartStream.java) 实现定宽与变长数、引用和游标操作；[DartClusterParser](../src/main/java/ghidart/snapshot/DartClusterParser.java) 决定何时读取这些值。先判断是底层读数错误，还是某种对象的字段顺序不匹配。根的布局见 [snapshot-roots.json](../src/main/resources/ghidart/snapshot-roots.json)，因为根在流中的位置有含义，表项错位会让全局池或运行时角色指向错误对象。 |
| Stub 只有编号，或运行时函数名错位 | [DartEngineStubs](../src/main/java/ghidart/snapshot/DartEngineStubs.java) 仅在预定义符号数量改变时才从同目录的同架构引擎（ELF `libflutter.so`、PE `flutter_windows.dll` 或 Mach-O `Flutter`/`FlutterMacOS`）读取旧版重定位表或新版相对偏移表。正常解析遇到不同长度的 Stub 表会保留编号，单凭编号不能认定函数角色。快照 hash 用于排除不匹配的引擎。先核对表长与 Roots 的 Code 引用数，再对合并快照核对 Fill 里的 LazyCompile 和 UnknownDartCode。若预定义符号数量改变，DartClusterParser 会用连续的 256 个单字符对象确认符号区终点。两侧对齐后，DartSnapshotSymbols 和 DartStubContracts 才能沿同一份根引用找到函数。 |
| 单独打开按需加载的文件失败 | [DartLoadingUnits](../src/main/java/ghidart/snapshot/DartLoadingUnits.java) 查找并读取父单元，再把父引用表交给当前解析。先核对父链和程序身份，因为子文件中的引用号可以指向祖先。 |
| 对象读到了，库、类或成员位置不对 | [DartSnapshotSymbols](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) 把 L2 声明和地址组织成符号；[DartNamespaces](../src/main/java/ghidart/listing/DartNamespaces.java) 定义 L2/L3 共用的库与类层级，亦负责迁移旧命名空间；[DartSnapshotTypes](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) 把能解释的字段布局做成 Ghidra 原生结构。一个声明可以已经有名字，字段仍因布局证据不足而只能保留为原始槽。 |
| 要沿实例、类或池槽去查关联对象 | [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java) 保存逻辑身份和双向关系，[DartObjectFacts](../src/main/java/ghidart/snapshot/DartObjectFacts.java) 与 [DartPoolValues](../src/main/java/ghidart/snapshot/DartPoolValues.java) 统一提供任务级缓存的对象与池槽语义读取；[DartObjectProvider](../src/main/java/ghidart/listing/DartObjectProvider.java) 负责 Dart Records 面板与常量实例字段解码，[DartExplorerProvider](../src/main/java/ghidart/listing/DartExplorerProvider.java) 提供 Dart Explorer 树状浏览与类/函数跳转。 |

### 从 Console 的第一处错误回到解析器

在 `DartSnapshotAnalyzer.read` 记下实际找到的符号、映像基址和候选格式。若 hash 命中的格式能通过完整校验，解析器会直接使用它。没有可用提示时，可能有多个候选都读到流末尾。此时要比较它们解出的对象、指令表和 Code 范围。只看最终游标，会漏掉读法不同但字段总长度相同的情况。

| 停在哪一步 | 先看什么 |
| --- | --- |
| `parseSnapshot` 的 Alloc | 核对 `readAllocCluster` 前后的流偏移、cluster 的 `startRef/stopRef` 和总对象数。若编号在此错位，后面即使读出看似合法的字段，也会指到错误对象。 |
| Fill | 在 `getFillSpec` 和 `fillOneCluster` 核对 CID 被分到哪种读取器。字段宽度、引用编码或可变载荷的长度会移动游标，应该与同一版本 SDK 的写出顺序逐项比对。字符串、Code 和池可直接从相应的 `readFillStrings`、`readFillCode` 和 `readFillObjectPool` 进入。 |
| `readRoots` / `readUnitRoots` | 确认根引用来自正确作用域，流结束位置等于声明的序列化边界。延迟加载单元还要核对父表、目标布局和程序身份。能读出若干合理对象，只证明走到了这一步。 |
| 指令表和入口 | 在 `DartSnapshotAnalyzer.boundaries` 查映像基址、表项 PC 偏移及 Code 对应关系。正常、unchecked、monomorphic 和已读出的异常入口都应落在所属载荷内，随后才生成 `CodeUnit`。 |
| 已解码，缺类型、字符或 XREF | 到 `enrich` 看具体发布步骤。结构校验在事务前完成，独立展示步骤的 `IOException` 会记录失败并留待重跑。取消或未处理异常会中止事务。 |

分离布局中，完整读取失败后，`readForPublication` 可以重新单独验证 VM 快照。合并布局没有独立的 VM 前缀，但两种布局都可能保有完整的指令表。沿 `recoverTables` 进入 `DartInstructionsTable.independent`，检查表项数量、原始 PC 顺序、栈映射偏移和映像范围。若不同布局给出的范围有冲突，这一映像交给 L1。

检查入口时要多走一步。表里的 PC 指向代码块首字节，可能是分派失败时才用到的跳板。假如一个 ARM64 代码块从 `0x1000` 开始，带有接收者检查，普通调用可能直接进 `0x1014` 或 `0x1018`。两者相差一条指令，原因是旧版可以直接读出 16 位类 ID，新版要先读对象头再提取类 ID。完整快照下，`EntryLayout` 给出偏移，`Code.payloadInfo` 决定是否要加上它。遇到函数名或分发表引用落错地址，查 `Snapshot.codeTarget`，这里能同时看到指令表槽位、代码块起点和正常入口。

如果只剩指令表，单靠表里的 PC 看不出这段代码有没有接收者检查。[DartArm64Entries](../src/main/java/ghidart/analysis/DartArm64Entries.java) 和 [DartX64Entries](../src/main/java/ghidart/analysis/DartX64Entries.java) 各自用 `normalEntryOffset` 检查入口。比如在 x64 上，开头跳往 THR 槽位的指令也可能只是尾调用。只有后面的类 ID 比较失败时确实跳回这个位置，才能认出这一类接收者检查。确认偏移后，`tableUnits` 再把主入口和备用入口交给同一个 `applyBoundaries`。数据库里的 `InstructionsTable` 表示这条路径，`PARTIAL` 还包括保留 VM 或 `enrich` 中某个展示步骤失败等情况。

如果连指令表也读不到，就没有可靠的载荷起点了。此时 x64 先在限定的指令区里寻找保存 RBP、建立栈帧的位置。这个办法会漏掉没有栈帧、也没有已知调用者的函数。对变长指令来说，立即数中还可能恰好出现相同的字节。因此两个架构都把候选交回 `DartFunctionAnalyzer.Discovery`。它沿调用和分支追踪，检查每条指令是否完整落在范围内，并让已有函数和直接调用优先于扫描结果。

## 4. 函数已经存在，参数、字段或伪代码为什么还不对

以 `use` 为例。若返回语句里还有 `+ 7`，却看不到 `text_8`，先把光标放在 `use`，查看 **Dart → Analysis Status**。只做了返回摘要时，先完整分析一次。接下来在 `0x2170d8` 和 `0x2170dc` 两处看结果，前者是对 `make` 的调用，后者才是字段读取。

- 连 `call-result` 都没有，先查 `make` 的返回原型，以及调用点有没有单独覆盖它。
- 已经知道返回的是 `Frozen`，却没有 `field-read`，跟着同一个值查字段布局。
- 两条记录都有，反编译仍然是偏移，查类型有没有写回，以及反编译器实际用的是哪个原型。

[实操中的 ABI 与值分析](GUIDE.zh-CN.md#2-沿一次调用核对参数和字段)

### 参数数量异常

按默认设置运行函数分析时，先在 [DartAbiAnalyzer](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java) 的 `prepareSelection` 设断点。这里会把一部分还没有原型的被调用函数纳入分析，让反编译器知道调用会用到哪些参数。脚本直接调用 `added` 时只处理传入范围。如果菜单和脚本结果不同，先比较它们实际分析了哪些函数。

遇到装箱后的浮点数丢失，先看 `recoverFloatingReturns`。Ghidra 有时知道返回值在 d0 或 XMM0 的低 64 位，却只给它标上 undefined8。参数布局检查按类型选择返回寄存器，所以要先恢复 double，再核对调用点。分配 Double 对象的 stub 返回的是指针，写入对象的数值要从分配前的表达式追起。

遇到返回两个值的函数，可以从 `preparePairResults` 看起。SDK 的 `MakePairInstr` 把两个带标签的值分别放进 x0、x1 或 RAX、RDX。只看函数末尾，第二个寄存器里的值可能只是临时量。因此两种架构都只在 `__dart_pair` 中声明双寄存器返回。直接调用后，调用方可以按任一顺序连续复制两个结果。若两个调用方各自只读一个结果，还要检查被调函数，确认它只通过寄存器复制把两个不同的输入送到两个输出。否则，其中一个调用方读到的可能只是调用前就存在的值。例如 `(a, b) => (b, a)` 在 ARM64 上可以让 a 原样留在 x1。反编译器容易漏掉这个输入，所以插件还会检查函数内的寄存器复制，确认两个输出恰好来自前两个输入。这里能恢复两个值的顺序，无法凭此推断字段名。

遇到 `Dart: incomplete CFG`，先回查函数体和控制流。范围正确时，检查手工或导入的原型是否已生效。自动推断会先用 [DartThreadCalls](../src/main/java/ghidart/analysis/DartThreadCalls.java) 和 RuntimeEntry 识别器补充辅助调用的约定，再调用 Ghidra 的 `DecompilerParameterIdCmd`，最后根据函数返回路径补上托管返回值的位置。比如调用后写了 x1，x0 里的单个返回值还在，但 x0、x1 组成的双返回值就不完整了。`ReturnContracts` 向当前编译器规格查询三种返回位置，再检查每条路径上写过哪些字节。只有完整的整数返回位置才会用来传播 Dart 对象。

有时只看调用者还能看到一个字符串，多选一层函数，调用却变成了空括号。先找调用前最后一次写入 ARGS 的指令。若它从 PP 取出不可变数组，[DartArguments](../src/main/java/ghidart/snapshot/DartArguments.java) 会按 SDK 的 `ArgumentsDescriptor` 读取参数数量、栈大小和名称的位置。例如位置 3、4 的两个命名参数，位置 4 在栈顶。按数组里的名称顺序取值可能刚好把两者弄反。

[DartArgumentCalls](../src/main/java/ghidart/analysis/DartArgumentCalls.java) 再核对调用者写入的栈槽和被调函数入口实际读取的寄存器。参数总数减去栈上参数数量，只能算出用了多少个寄存器。浮点数可能通过另一组寄存器传递，所以仅凭调用前给 x1 赋过值，无法认定 x1 是实参。入口直接读取 x1 时，即使调用者原样传递了这个值，也能保留它。两边吻合时，才在这个调用点告诉 Ghidra 哪些值会被读取。这样反编译器不会把准备实参的栈写入当成无用赋值删掉。有些函数会先分支判断可选参数，再读取寄存器。这时要等 Ghidra 完成 Parameter ID，核对寄存器参数总数、各个输入位置、描述符和返回位置。全部吻合后，才能把漏掉的栈参数补到调用点。两组寄存器里各自的顺序还在，原来在源码里怎么穿插却未必能确定。另一次调用可以省略某个命名参数，所以不能把这组输入写成整个函数的固定原型。原生伪代码按物理位置显示实参，Dart 面板里的输入名称用来对照各个值。对于部分通过分发表调用、紧随布尔测试的双栈参数形式，即使还不知道会执行哪个方法，也能从提取类 ID 的对象和栈写入确认接收者。如果只能确定用哪个对象的类 ID 查表，可以在调用目标的来源中查看 dispatch receiver。此时仍保留间接调用。插件写入的参数签名只描述输入。分析返回对象时，仍会独立检查候选目标的返回值。用户编辑过的签名则会受到保护。

如果伪代码里的回调只有一个常量数组参数，先看 [arguments.dart](../tests/fixtures/arguments.dart) 中的 `viaClosure`。这个数组是参数描述符。真正传给回调的数据和闭包对象都在栈上。SDK 的 `ClosureCallInstr` 从闭包对象读取入口地址，所以 `DartArgumentCalls.closure` 会核对取入口的对象和写入第一个位置参数的对象是否相同。两者一致且所有栈槽都有写入时，Ghidra 才能把这些值连到间接调用上。

`discard` 也调用了同一个回调，却丢弃了结果。怎样区分它们？先从包装函数的正常出口往回看，检查返回寄存器有没有被覆盖。再看谁调用了这个包装函数。`ReturnContracts.forwardsWord` 识别一种常见用法，调用者把返回的整字值直接放进下一次调用的第一个参数寄存器。只有参数描述符时，仍然无法判断返回值。

检查返回值时，要区分正常返回和调用抛错 Stub 后的终止路径。Ghidra 在后者也可能生成一条不带返回值的 `RETURN`。如果调用约定或目标函数能确认该调用不会返回，`ReturnContracts` 就只合并其余正常出口。否则，单个异常分支就可能让整个序列化函数看起来返回 `void`。

看 [dispatch.dart](../tests/fixtures/dispatch.dart) 里的 `localNested`，第二个参数从函数入口一直留在 RSI 中。x64 的栈检查慢路径也有一次间接调用。如果把它当作普通函数，反编译器就会认为 RSI 可能被改写，后面调用 `fetch` 时便找不到原来的参数。[DartX64Helpers](../src/main/java/ghidart/analysis/DartX64Helpers.java) 检查 RSP 和 THR 槽位的比较、进入慢路径的条件，以及返回后是否跳回原来的继续执行点。只有这条路径成立，才会为这个调用点应用 `__dart_stack_check`。至于 `fetch` 实际读的是 SIL 的一个字节，两个实现都必须给出一致的物理位置，才能让 [DartDispatchCalls](../src/main/java/ghidart/analysis/DartDispatchCalls.java) 把这个参数交还给反编译器。

有些看上去需要七八个参数的函数，实际上连一个参数也没有。比如 x64 的整数装箱慢路径调用 `AllocateMintSharedWithoutFPURegs` 分配空间，返回后，调用者才把原来的整数写进新对象。要是把 Stub 保存的寄存器全当成输入，Ghidra 会在调用前列出一长串参数，又在调用后用 `extraout_RDX` 代替原来的整数。[DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java) 从快照的根引用找到这段 Code 的身份，DartX64Helpers 据此选择调用约定。

有时打开反编译窗口以后再分析函数，结果和重新打开窗口不一样。原生反编译器在打开程序时就加载了调用约定。为此，[构建脚本](../gradle/compiler-specs.gradle) 提前生成栈检查、Mint 分配、数组写屏障和异常处理的寄存器模型。[DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java) 决定哪个调用点能用哪种约定。比如栈检查和空值异常都可能保存寄存器，但只有前者能回到下一条指令。

另一个容易误判的地方是异常分支。读一个尚未初始化的 `late` 字段时，虚拟机会抛出异常。假如反编译器认为这个调用还能返回，它就会继续解释调用后面的字节，有时甚至把相邻函数的一段代码接到当前函数里。排查时可以对照 SDK 的 `StubCodeCompiler::GenerateLateInitializationError`。它只把一个 Field 对象交给运行时，并且明确指定 `allow_return=false`。`LateInitializationErrorABI::kFieldReg` 在 ARM64 上是 x9，在 x64 上是 RSI。插件从快照根引用确认调用目标后，把这两条信息写到调用点。撤掉根引用再分析时，原先被截断的路径就应该重新出现。

同样一条对象池读取，在 x64 上看到的是 `[PP + 0x17]`（PP 是 R15，THR 是 R14，两个物理名都可用），在槽位视图里却应该找 `PP+0x18`。原因在于 R15 保留了对象指针的标签位。扫描指令和分析 SSA 时都从 `DartTarget.poolTag()` 开始累计偏移，后面的槽位查找不用再区分架构。[x64dart.slaspec](../data/languages/x64dart.slaspec) 保留原始读取，只给直接从 R15 加载的 MOV 增加一个标记。槽位的值可以改变时，反编译窗口仍显示读取操作。

看 Windows 版 LocalSend 的 `PersistenceService.getSecurityContext`。它把 `jsonDecode` 解出来的值交给 `TypeTestingStub_Map` 检查，然后把同一个值传给 `fromJson`。直接调用这种 Stub 时，目标类型在编译期已经确定，检查成功后原对象还在 RAX 中。把它当普通函数，原对象就可能在调用处丢失。把 SDK 里列出的类型参数、缓存等寄存器都当成用户参数，调用者又会凭空多出几个输入。这里靠 Code 的所有者或 b4a 的类型检查标记确认身份。名字里带 `Map` 不足以作出判断。

以 `await` 为例，带类型检查的版本还要把类型实参传给 VM。看起来几乎一样的两个调用，在 ARM64 上一个只读 x0，另一个还要读 x1。要是共用一个调用约定，Ghidra 就会按先注册的那一种解释后面的调用。[DartArm64Helpers.frameEffect](../src/main/java/ghidart/analysis/DartArm64Helpers.java) 检查保存调用者栈帧时有没有额外压入 x1，给两种原型分别命名。排查时先检查这里返回的参数，再看 `DartThreadCalls.recoverContracts` 有没有写入调用点。后者只更新插件自己写入且未被用户改动的原型；PRE 注释与 `CALL_OVERRIDE_UNCONDITIONAL` 的统一归属与撤销逻辑集中在 [DartOwnedFacts](../src/main/java/ghidart/analysis/DartOwnedFacts.java)。

如果多出来的参数恰好出现在进入 VM 的调用之后，查 [DartRuntimeCalls.recover](../src/main/java/ghidart/analysis/DartRuntimeCalls.java) 识别到的 Thread 访问、参数准备和栈对象；内联 C-leaf 过渡帧（`EnterCFrame..CallLeaf..LeaveCFrame`）及共用寄存器活跃性证明见 [DartLeafCalls](../src/main/java/ghidart/analysis/DartLeafCalls.java) 与 [DartRegisterLiveness](../src/main/java/ghidart/analysis/DartRegisterLiveness.java)；`PcDescriptors` + `ExceptionHandlers` 的 `try`/`catch` 控制流边解码与注入见 [DartExceptionHandlers](../src/main/java/ghidart/snapshot/DartExceptionHandlers.java) 与 [DartExceptionEdges](../src/main/java/ghidart/analysis/DartExceptionEdges.java)。[DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java) 的 `RuntimeStub.getPcode`、`TryEdge` 等注入只在调用点具备结构证明时才展开运行时行为，否则保留普通调用。即使知道一个辅助例程会保存哪些寄存器，也未必能从文件中读出 THR 槽在进程里的地址。

### 参数位置正确，字段名却没出现

在 [DartValueAnalyzer.analyze](../src/main/java/ghidart/analysis/DartValueAnalyzer.java) 确认目标函数在选区内，反编译器也返回了 `HighFunction`。接下来查看 [DartObjectIndex.read](../src/main/java/ghidart/analysis/DartObjectIndex.java) 读到了哪份类布局。数据库已有 `DartObjects_isolate` 时，接收者类型主要从这份快照的类和声明取得。缺少 isolate 记录时才进入 `readExport`，从 b4a 读取类、Code 归属和池信息。只有 VM 对象的数据库也能走这条路。

[DartObjectUses.receiverStorage](../src/main/java/ghidart/analysis/DartObjectUses.java) 要回答的是「这个参数是不是 `this`」。快照有时只留下实例方法的标志和所属类，参数表已经被裁掉了。Dart 用寄存器传参时，接收者优先使用第一个整数寄存器（ARM64 的 x1，x64 的 RDI）。如果这个位置确实传入了完整的对象指针，就能用所属类的布局解释它。换成栈传参，参数倒序排列，假如另外两个参数没有被读取，反编译器看到的唯一一个栈参数就可能是最后一个实参。此时需要从保留的签名或 getter、setter 的固定参数个数确定位置。

接着沿 `collect` 跟到字段访问。比如 x64 上读 `[RDI + 7]`，扣除指针标签的影响后，对应对象头起算的偏移 8。有类布局时，伪代码能显示 `ADJ(param_1)->slot_8`。只有保留了对应的字段声明和名字，才能进一步显示字段名。两条分支传来的对象可以是不同实例，只要各自的布局都指向同一个字段声明，就能关联到这条声明。

如果已经认出了字段，重新反编译却没有变化，查 [DartTypeContracts.apply](../src/main/java/ghidart/analysis/DartTypeContracts.java) 修改了哪个参数或返回类型。重跑前，`restore` 还原自动设置的类型，[DartFunctionFacts.invalidate](../src/main/java/ghidart/analysis/DartFunctionFacts.java) 撤回仍由插件管理的名称和引用。否则上一次推错的类型会再次成为输入。检查时留意用户有没有手工改过原型或名字。

**同一个调用，为什么有时能判断返回值，却找不到具体的字段？** 以分配对象为例，[DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java) 可以根据快照或 b4a 保存的 Code 所属关系，确定分配例程通过 x0 返回对象。ABI 分析到这里就能把 x0 的值传给调用者。要把后续的读取显示成一个字段，还得由 `DartObjectUses` 确认这个值沿哪条路径到达读取指令、对应哪个类的布局。分配例程的返回位置可以确定，两个分支合并后的对象类型却可能仍有歧义。

### 间接调用缺少目标

发现函数时，`DartSsaValues.jumpTargets` 只使用从机器码算出的有限目标。函数建好以后，值分析还能查 [DartDispatchTable](../src/main/java/ghidart/snapshot/DartDispatchTable.java)。先用调用者所属的 Code 选表，再看槽里的目标。同一个槽号在两个加载单元中可能指向不同函数，表选错了，连后面传播的返回值类型也会跟着错。脚本可以用 `DartProgramFacts.Index.read` 查同一张表。

分析一个函数时，分发表和类声明都要从同一份快照记录中读取。[DartObjectIndex.read](../src/main/java/ghidart/analysis/DartObjectIndex.java) 在遍历分发表记录的同时收集声明。知道每个类的布局以后，才有条件解释实例的槽位，所以还要读第二遍。这样就不用把所有实例留在内存里等类声明。值分析只在本次请求内复用这些索引和原生反编译进程，重新分析会读到当前数据库中的修改。

看一下 [dispatch.dart](../tests/fixtures/dispatch.dart) 里的 `factory.create().fetch(flag).text`。单看声明，`create` 返回 `Source`，任何实现了这个接口的类都可能接收下一次调用。要知道这里实际会调用谁，可以从 `fetch` 往回看。它用来查表的类 ID 来自哪个对象？这个对象又是谁返回的？

`DartSsaValues` 算到提取类 ID 的那条指令时，`DartObjectUses.classIds` 会检查读取的位置是不是对象头。这里的对象来自前一次间接调用，于是 `indirectResult` 先查出 `First.create` 和 `Second.create`，再检查两个方法的返回路径。它们分别从对象池取出 `One` 和 `Two`。有了这两个类 ID，沿原来的下标运算继续算，就能找到 `One.fetch` 和 `Two.fetch`。如果只能解释第一个工厂的返回值，两个工厂的交叉引用仍然成立，但不能断定后面只会调用 `One.fetch`。

这里的两次调用都写在同一个函数里，查看候选方法时仍然只向下看一层。如果 `create` 本身是直接调用，入口已经确定，`DartObjectUses.returnedObject` 就可以直接读取它的返回摘要。两种情况都只给提取出的类 ID 赋值，对象头里其余的位仍然未知。

有时候找到了两个 `fetch`，反编译窗口里却只看到一对空括号。比如 `holder.source.fetch(flag)`，两个实现都只检查 `flag`，根本用不到 `this`。单独反编译它们时，Ghidra 能看到的第一个参数在 `w2`。如果把它当成第一个位置参数，调用者就会把 `x1` 中的接收者错当成 `flag`。更麻烦的是，当调用者收到 `flag` 后直接传下去，漏掉这一次读取，连调用者自己的参数表里也看不到它了。

`DartDispatchCalls.commonSignature` 把这两件事分开判断。快照保留的实例方法标志说明这里需要接收者。其余参数看每个实现实际读取的寄存器，再用当前调用约定检查这些位置能否连续排出来。两个实现都读 `w2`，就可以让 Ghidra 在这个调用点按 `x1, w2` 重新分析调用者。此时我们只知道它读了低 32 位，单凭这一点还不能把参数写成 `bool`。如果目标有分歧，或者用户已指定调用原型，就保留原来的调用。这个判断只影响调用点，两个实现的签名仍然各自独立。

同一份样例里的 `price` 把分派结果加上 0.5。如果两个实现都用浮点寄存器返回 `double`，把它们按普通整数返回处理，伪代码就会凭空多出一个 `extraout_XMM0`。这里还要核对参数。整数和浮点参数分别分配寄存器，能确定各自的位置，却未必能还原它们在源码中的先后顺序。`width` 的情况又不同。它从一次调用中取出两个值相减，单看候选方法可能只看得出一个返回值。`DartAbiAnalyzer.pairUseAt` 检查调用后是否紧接着分别取走了两个返回寄存器的值。这个判断只对当前调用有效，不能据此改写所有候选方法。

找到两个 `fetch` 之后，还剩一个问题。它们返回的对象上，同一个偏移是否都指向 `text`？在 **Analyze Functions** 中，[DartDispatchCalls](../src/main/java/ghidart/analysis/DartDispatchCalls.java) 会按需反编译候选方法，单个调用者最多追加 8 个目标，只跟一层。`DartObjectUses.dispatchResult` 检查各自的返回值。两边都返回 `Box` 时，`DartFunctionFacts.name` 可以从调用指令开始把返回寄存器单独定义为 `Box`，这样调用前的 `One` 或 `Two` 不会被一起改成 `Box`。如果方法都找到了，但有一边的返回值还无法解释，交叉引用仍然有效，伪代码会保留原始偏移。跟踪这两种结果可以从 [VerifyDartObjectChain.verifyDispatch](../tests/headless/VerifyDartObjectChain.java) 开始。

手里只有机器码时，还能用 [DartMemoryShapes](../src/main/java/ghidart/analysis/DartMemoryShapes.java) 查看某个参数上已观察到的字节偏移。先确认 ABI 已恢复该参数，再查为什么访问被接纳或拒绝。这里生成的结构用于阅读这些内存访问，无法由偏移推回原始类名。

### 自动分析卡死或耗尽符号地址空间

通用分析器把大型 Dart 函数当成普通 C 函数处理时，容易出现耗时过长甚至耗尽符号地址空间的问题。插件在 PSPEC 中关闭了通用 **Stack** 和 **Basic Constant Reference Analyzer** 的默认开关，改为用两个带边界过滤的包装器只放行非 Dart 函数：

- [DartNativeStackAnalyzer](../src/main/java/ghidart/analysis/DartNativeStackAnalyzer.java) 复用官方 Stack，只接收不属于 L1/L2/L3 的函数；Dart 的 `x15` 托管栈仍由 Ghidra 反编译器和 Dart ABI 按需恢复，手动 One Shot Stack 不受限制。
- [DartNativeReferencesAnalyzer](../src/main/java/ghidart/analysis/DartNativeReferencesAnalyzer.java) 复用官方常量引用分析，同样按边界记录过滤掉 Dart 函数体；PP/THR 的引用恢复和按需 SSA 由 Dart 分析器独立完成。

## 5. 从一条 PP 读取追到 Listing、XREF 和伪代码

再看 `greet`。现场如果能读到 `你好 Dart`，却找不到它的引用，先别急着在字符串解析器里设断点。读取这 14 个字节和找到使用它的指令分别由两段代码完成。

在 [DartPoolReferences](../src/main/java/ghidart/analysis/DartPoolReferences.java) 的 `scan` 里找到 `0x217060` 这条指令。它读的是 `PP + 0x5838`，访问宽度为 8。这里读的是一个 8 字节的引用，14 字节是它指向的字符串正文的长度。再看 `publish` 能否从该槽找到 `0x115ad6` 处的正文。若走的是 JSON 导入，就查 `B4aImporter.publishPool`。

追线程字段时，改从 [DartThreadAnalyzer](../src/main/java/ghidart/analysis/DartThreadAnalyzer.java) 的 `publishThreadAccesses` 跟进。它根据 P-code 识别相对于 `THR`（ARM64 `x26` / x64 `R14`）的访问，将结构证明的角色独立持久化（不依赖可变符号名，冲突时自动撤回），并发布 `/Dart/DartThread` 与 `/Dart/DartStaticFieldTable` 结构；b4a 也可补充 Thread 字段名。

- **能不能点到槽、目标或类布局。** [DartSlotViews](../src/main/java/ghidart/listing/DartSlotViews.java) 专注于 PP/THR 偏移模型、导航锚点、标签摘要与 `opIndex=0` 目标 `DATA` XREF；[DartSlotDataType](../src/main/java/ghidart/datatype/DartSlotDataType.java) 把描述放到占一字节的导航锚点上，原始字节仍保持未初始化。池槽语义统一由 [DartObjectFacts](../src/main/java/ghidart/snapshot/DartObjectFacts.java) 与 [DartPoolValues](../src/main/java/ghidart/snapshot/DartPoolValues.java) 解码，不依赖可变注释或展示前缀。
- **Defined Strings 显示了哪些字符。** 从 [DartStrings.defineString](../src/main/java/ghidart/datatype/DartStrings.java) 查字符起始地址与长度，再看 [DartLatin1DataType](../src/main/java/ghidart/datatype/DartLatin1DataType.java) 或 [DartUtf16DataType](../src/main/java/ghidart/datatype/DartUtf16DataType.java) 如何按显式长度显示。保留原始 UTF-16 码元很重要，否则遇到孤立代理码元时，显示的替代字符会掩盖文件中的实际内容。
- **Listing 找不到附加信息。** [DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java) 在 Dart 程序激活后安装字段，并注册 Dart 菜单。[B4aAnnotationFieldFactory](../src/main/java/ghidart/listing/B4aAnnotationFieldFactory.java) 在 **Dart Analysis** 合并槽位说明和导入注释，字段文本留在 Listing，避免当成普通注释混入伪代码。[DartOperandFieldFactory](../src/main/java/ghidart/listing/DartOperandFieldFactory.java) 以旧字段名提供标准操作数，目的是打开已保存的旧 Listing 布局。
- **能跳到字符，伪代码却没有字面量。** 在读取指令上选择 **Dart → Advanced → Print Diagnostics… → Pool evidence**，与 [DartConstantPool](../src/main/java/ghidart/analysis/DartConstantPool.java) 的 `evidence` 对照。来源明确、槽值稳定且字符能原样表示时，`DartPcodeInjectLibrary.PoolValue.getPcode` 才会把标记转换成常量池操作。模拟执行时，[DartPcodeUseropLibraryFactory](../src/main/java/ghidart/analysis/DartPcodeUseropLibraryFactory.java) 直接传回实际加载的值。

### 实例：有 XREF，却不该显示字面量

例如在一份 macOS Dart 3.11.5 样本中，指令 `00f61e44` 能跳到字符串，伪代码里却没有字面量。用 L2 和 L3 分别导入，两边读到的池偏移都是 `0xa51d8`，字符地址也都是 `0274ba20`。再看原始字符，里面有孤立的 UTF-16 代理码元。写成普通字符串会改变内容。这个例子应当保留读取表达式，同时允许从字符地址跳回指令。若回归时只数伪代码里的字符串，就会把正确的结果算成漏识别。

只想查一个槽能否当作常量时，可以跳过符号命名。先在 `DartSnapshotAnalyzer.publishPoolFacts` 查槽的属性位和初始目标，再看 `DartObjectGraph.stableTagged` 怎样使用当前快照格式给出的判据。即使某个类名与已有符号冲突，池槽仍能保留这些信息。对可修改的槽，能跳到初始字符串也不代表运行时每次读取都会得到这个字符串。

还有一种看起来很矛盾的情况，单独分析函数时，在 `DartValueAnalyzer` 里看到了 PP 偏移，为什么 `DartPoolReferences.scan` 却漏掉了它？把基址寄存器的来源往前追一追，看看中途有没有改写 PP。函数分析可以记下 SSA 中算出来的相对偏移，全局扫描要把这条指令连到一个具体的槽，还得确认它读的是全局池里的一个机器字。

### 数据库里查哪一份结果

| 想核对的结果 | 写入处与读取处 |
| --- | --- |
| 主入口、备用入口和函数体 | `DartAotAnalyzer` / `DartFunctionAnalyzer` 写入 Ghidra 的函数和符号表。看 **Functions** 和 **Listing** 时用对应的 Ghidra 地址。 |
| 已读对象和声明 | L2 使用 `ghidart.L2.objects.v1`。L3 的 `FACTS`、`CODE_FACTS` 与 `POOL_FACTS` 分别保留导入记录、Code 所属和池值。**Browse Dart Records** 可查看关联地址上的 L2 记录和 b4a 声明；Code 所属与池值则查相应的属性表。 |
| 对象之间的关系 | `DartObjectGraph` 维护双向索引，由 **Browse Dart Records** 读取。要找指令的普通 XREF，另外查 Ghidra 的引用表。 |
| 某一函数中记录的用法 | `DartFunctionFacts` 按函数主入口保存记录，**Dart → Advanced → Print Diagnostics… → Function value uses** 从光标所在函数取出。该记录随函数和原型变化，需要重跑相关函数。 |

调试 `DartValueAnalyzer.savedValues` 时，注意调用者和被调用函数各有一份状态。单独分析 `use` 后，`use` 可能是 `FULL`，而 `make` 只需保存 `SUMMARY` 就够用了。若要查 `make` 内部读了哪些对象，选中它再跑一次。`NONE` 表示没有可用结果，`FULL` 才表示做过完整分析。两者的字段列表都可能是空的。

有记录却看不到结果时，先查使用该记录的代码。L2 与 L3 同时存在时，从 `DartSlotViews.publishPools` 与 `B4aFacts.restoreModelReferences` 查全局池模型和引用是否已经合并。**Dart Analysis** 中的 b4a 文本 IL 由 Listing 字段读取，P-code 仍来自指令解码和相应的注入逻辑。

脚本或 MCP 要以编程方式读取上述同一份数据库事实（而不另建对象库）时，从 [DartProgramFacts](../src/main/java/ghidart/snapshot/DartProgramFacts.java) 切入：`inspect` 串联指令使用点、实参（`callInputs`）、值流（`valueFlows`）、来源字段（`sourceFacts`）、静态调用目标及返回值（`callTargets`、`returnValues`），`valueExpression` 在物理调用契约一致时绑定实际参数；`poolValues` 和 `referenceValues` 查询池初始对象与序列化引用；`records`、`relations`、`find` 与 **Dart Records** 共用读取入口；`Index.dispatchTarget` 按快照作用域查询分派槽目标，`functionIssues` 返回 ABI 与控制流限制提示。它只做查询与绑定，底层采集和传播仍由 `DartValueAnalyzer` 与 `DartObjectUses` 完成。

## 6. 构建、安装和发布的入口

[build.gradle](../build.gradle) 从指定的 Ghidra 安装载入官方构建脚本。它用 [sleighArgs.txt](../data/sleighArgs.txt) 编译上面的 SLEIGH 包装，准备官方 DWARF 映射和指令手册索引，并从通用编译器规格生成旧 ABI 的 x23 变体。修规则时应改语言源文件；下次构建会重建对应产物。[settings.gradle](../settings.gradle) 定义 Gradle 项目名。[gradlew](../gradlew)、[gradlew.bat](../gradlew.bat) 和 [Wrapper 配置](../gradle/wrapper/gradle-wrapper.properties) 让本地构建使用固定版本的 Gradle。Wrapper JAR 是上游提供的引导程序。Ghidra 的模块标记和扩展描述分别在 [Module.manifest](../Module.manifest) 和 [extension.properties](../extension.properties)。

Ghidra 的构建脚本会从项目目录收集文件，Git 忽略的文件也可能装进 ZIP。新增语言资源时要核对 `buildExtension` 的打包清单，再打开生成的 ZIP 检查实际内容。

仓库还保留 Ghidra 模板的[帮助目录](../src/main/help/help/TOC_Source.xml)和[占位主题](../src/main/help/help/topics/ghidart/help.html)。[插件描述模板](../src/main/resources/META-INF/plugin.xml)、[模板图标](../src/main/resources/META-INF/pluginIcon.svg)和[图片占位说明](../src/main/resources/images/README.txt)被构建排除。当前菜单和字段的运行入口在上面的 `DartViewsPlugin`。 [语言资源目录说明](../data/README.txt) · [测试目录占位说明](../src/test/java/README.test.txt)

回归用例从[测试说明](../tests/README.md)进入。改动导入条件时，先用 [CodeIndexTest](../tests/offline/CodeIndexTest.java) 检查地址范围和文件身份。要判断问题出在机器码分析还是快照解析，可以用 [VerifyDartTaskFlow](../tests/headless/VerifyDartTaskFlow.java) 和 [VerifyDartObjectChain](../tests/headless/VerifyDartObjectChain.java) 直接构造 ARM64 函数及最少的对象记录。这样即使手头没有原应用，也可以复现字段、调用和失效处理的问题。

如果问题只出现在特定 Flutter 引擎上，先用 [EngineRootsTest](../tests/offline/EngineRootsTest.java) 核对引擎与快照是否配对，再检查预定义对象增减后能否找回 Stub。若快照对象无法读取，改用 [VerifyTableRecovery](../tests/headless/VerifyTableRecovery.java) 比较损坏前后的函数入口和范围。它还会破坏指令表，确认此时分析能退回 L1。

同一个函数在两种导入顺序下结果不同，再用 [Dart 样例](../tests/fixtures/main.dart) 和 [VerifyExportObjects](../tests/headless/VerifyExportObjects.java) 对照。只在打开文件时出错，则查 [VerifyDartStartup](../tests/headless/VerifyDartStartup.java) 读到的发布状态。它们都由 [run.py](../tests/run.py) 启动，日志在 `build/headless/`。如果脚本没有执行到末尾，即便 Ghidra 进程返回成功，测试也会失败。

| 操作 | 先看哪里 |
| --- | --- |
| 编译、打包或发布 ZIP | [release.yml](../.github/workflows/release.yml) 按发布基线选择 Ghidra 发行版，PR 和主分支构建运行 `check` 并检查发布包，符合规则的 tag push 发布 ZIP。手动运行可选 `latest` 或指定 Ghidra tag。公开测试只依赖合成输入。检查真实快照和导出时使用本地回归。 |
| 确认下一个 Dart stable 或 Ghidra 发行版 | [upstream-watch.yml](../.github/workflows/upstream-watch.yml) 每日定时或手动执行 [watch-upstream.cjs](../.github/scripts/watch-upstream.cjs)，分别查询 Dart 官方稳定版与 Ghidra 官方最新发行版元数据。若存在未关闭的跟踪 Issue 则原地更新；若历史 Issue 已关闭则绝不重新打开，仅在新版本发布时创建新的跟踪 Issue。验证了新版本后才更新 [compatibility.json](../.github/compatibility.json)，同时记录样本证据和范围。工作流不下载 SDK 或 Ghidra 安装包、不处理 beta/dev/prerelease，也不调用付费 Agent。 |
| 排查 Issue 为什么被提醒或标记 | 先读 [Bug 表单](../.github/ISSUE_TEMPLATE/bug.yml) 或[二进制分析支持表单](../.github/ISSUE_TEMPLATE/analysis-support.yml)，再看 [issue-check.yml](../.github/workflows/issue-check.yml) 怎样取最新正文，[check-issue.cjs](../.github/scripts/check-issue.cjs) 怎样检查复现资料。[功能建议表单](../.github/ISSUE_TEMPLATE/feature.yml)和一般问题不要求提交样本；[表单配置](../.github/ISSUE_TEMPLATE/config.yml)也允许空白 Issue。缺资料只提醒并作临时标记，补齐后复查。[labels.yml](../.github/workflows/labels.yml) 仅创建缺失标签。 |
| 维护 GitHub Actions 依赖 | [dependabot.yml](../.github/dependabot.yml) 将 Actions 更新合并提交，便于一起查构建和发布行为。 |

[安装](../README.zh-CN.md#安装) · [验收](GUIDE.zh-CN.md#4-在界面里验收与定位) · [b4a 接口约定](B4A_INTERFACE.md)

## 7. 哪些改动需要先讨论

改动 b4a 接口、分析入口、数据优先级或两个项目的维护分工时，先和项目负责人确定方向。例如，要让 b4a 的类名优先于快照里的类名，改一个赋值顺序可能就够了。真正要讨论的是，用户已经改过的名字怎么办，导入顺序反过来会不会又变一次，以及旧数据库重跑后能否保留相同结果。

讨论时带上一个能复现的例子，指出现有代码在哪里做了选择。列出可行方案，说明各自影响哪些操作、今后由谁维护，再给出建议和验收办法。方向确定后再动手。如果途中发现原来的判断不成立，先说明新发现及其影响，再调整方案。

普通修复可以直接做。交接时留下复现步骤、关键代码位置、实际跑过的测试和仍待确认的情况。

文档里描述格式时，链接到对应版本的 Dart SDK 读写代码。描述插件行为时，链接到用户实际会经过的入口。比如查自动分析，应指向 `analyzeProgram`，这样读者设置的第一个断点就能停在正确的路径上。
