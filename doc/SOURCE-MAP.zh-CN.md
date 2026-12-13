# ghi-dart 源码地图

Ghidra 里的函数名、调用参数和字符串可以出现在同一段伪代码里，却由不同的代码产生。这个地图从可复现的现象出发，告诉你在哪里设断点，向下一步传了什么，以及这份结果是否已经写到数据库。第一次使用扩展，可以先按[函数分析指南](GUIDE.zh-CN.md)操作一遍。想了解各分析阶段为什么这样安排，可以读[分析总览](ANALYSIS.zh-CN.md)。

| 遇到的问题 | 从哪里切入 |
| --- | --- |
| 导入时没有 Dart 语言，或者同一条指令的解码和预期不同 | [文件映射与语言规格](#1-文件打不开或者打开后语言不对) |
| 调用进了错误的函数，或者备用入口被切成独立函数 | [入口来源、控制流及边界发布](#2-没找到函数或者入口落在另一个函数中) |
| Console 报快照解析失败，或者缺库、类和对象关系 | [快照读取与写入](#3-l2-卡在哪一步或者对象读出来后没出现在-ghidra-里) |
| 函数已经建好，参数不对或字段退回裸偏移 | [ABI 和类型传播](#4-函数已经存在参数字段或伪代码为什么还不对) |
| 槽位有初始值，但找不到字符 XREF 或字符串字面量 | [池访问、引用与字面量](#5-从一条-pp-读取追到-listingxref-和伪代码) |
| 修改后要确认构建、安装或发布的入口 | [构建和发布](#6-构建安装和发布的入口) |

## 断点停下来时，先确认这个数字是什么

一个地址或偏移经常会跨越多个模块。跟读代码时，除了记值，还应记下它以什么为起点。否则同一个十六进制数可能会被拿到错误的地址空间里查。

| 位置 | 来源与用途 | 在哪里转换 |
| --- | --- | --- |
| 文件偏移与快照流偏移 | 文件偏移定位容器或 Mach-O slice 中的字节。Fill 报错用快照数据缓冲区内的偏移，须先知道缓冲区从哪里读出。 | ELF/Mach-O Loader 负责文件映射。沿 L2 查字符位置时，用数据映像地址加已验证的字符偏移。 |
| RVA | 相对于 Ghidra 程序映像基址的位置。L3 的 `codeUnits` 用它；L2 在发布 Code 前也转换到同一坐标。 | `DartAotAnalyzer.applyBoundaries` 加上 image base；`verifyIdentity` 用这个地址核对 JSON 中的字节样本。 |
| 快照引用号 | VM、isolate 或延迟加载单元的引用编号，用来找对象、Code 或声明。需要连同作用域一起解释。 | `DartSnapshotAnalyzer.publish` 建立作用域内的对象记录；只有能够定位字节或指令的记录才会连到实际文件地址。 |
| PP/THR 偏移 | 某个池或线程结构的成员位置，用来回答一条 load/store 访问了哪个槽。 | `DartSlotViews` 建立导航位置；在看槽的值以前先确认池或线程身份。 |

例如同一个数值 `0x120`，用作 RVA 时代表一处代码或数据，用作 PP 偏移时代表池里的槽。判断 XREF 时还要看地址空间和来源，不能只比较尾部十六进制数。

## 1. 文件打不开，或者打开后语言不对

从 [DartElfLoader](../src/main/java/ghidart/importer/DartElfLoader.java) 的 `findSupportedLoadSpecs` 查起。它识别 ARM64 ELF 和 Dart 快照标记，再由 Ghidra 的 ELF Loader 映射文件。[AARCH64dart.opinion](../data/languages/AARCH64dart.opinion) 为这个 Loader 声明可选语言。Mach-O 没有专用 Loader，从 Ghidra 原生导入窗口选好 slice 和 Dart 语言后，才进入相同的分析流程。把容器映射交给 Ghidra，可以同时复用段、符号和地址重定位的处理。

已选中 Dart 语言后，从 [AARCH64.ldefs](../data/languages/AARCH64.ldefs) 查它实际挂载的处理器和编译器规格。想核对一条指令的解码或原始 P-code，读 [AARCH64dart.slaspec](../data/languages/AARCH64dart.slaspec) 及其包含的官方 ARM64 源码。想核对寄存器名和角色，读 [AARCH64dart.pspec](../data/languages/AARCH64dart.pspec)。想核对 VMSP、输入输出存储、保留寄存器或 runtime 调用模型，读 [AARCH64dart.cspec](../data/languages/AARCH64dart.cspec)。这样可以先判断问题来自语言定义，还是出在某个函数的分析结果。 [导入步骤](../README.zh-CN.md#分析文件)

### Loader 到语言模型的交接

调试 ELF 时，先确认 `findSupportedLoadSpecs` 是否返回 Dart 方案，然后确认最终 `Program` 的语言 ID 和编译器 ID。前面失败时查 ELF 位宽、快照标记和装载段；后面失败时查用户所选的导入方案和 `.ldefs`。机器码能显示只说明 ARM64 解码可用；Dart 调用约定还依赖选中的 `.cspec`。相同的检查也适用于由原生 Loader 导入的 Mach-O。

如问题只出现在一条指令上，用同一地址同时看 Listing 和 `Instruction.getPcode()`。如果解码或原始 P-code 已经有误，先查 SLEIGH 包装和官方定义；如果这里只是一个普通 LOAD，只有反编译结果发生差异，就查第 5 节的常量池分支。这样不会把 Ghidra 原始指令语义的问题修到值分析里。

## 2. 没找到函数，或者入口落在另一个函数中

打开后没有看到函数，先在 Console 和 **Dart → Analysis Status** 查实际走了哪条路径。[DartStartupAnalyzer](../src/main/java/ghidart/analysis/DartStartupAnalyzer.java) 是唯一的 Dart 程序级自动分析器，由 Ghidra 的分析开关控制；它先调用 `publishSnapshot` 确认对象和范围，再尝试导入匹配的 b4a。只有两边都没有提供相应边界时，`recoverMissing` 才检查独立指令表，再对未覆盖的映像运行 L1。菜单和脚本都能用 `DartAnalysisTasks.analysisStatus(program, address)` 查询当前记录。手动导入可能改变当前记录，`DartStartupAnalyzer.status` 则保留上次程序任务成功时的来源。[DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java) 负责菜单和 Listing 字段，不再在激活程序时另行排队。Dart 菜单使用 [DartAnalysisDialog](../src/main/java/ghidart/listing/DartAnalysisDialog.java) 及 [DartAnalysisTasks](../src/main/java/ghidart/analysis/DartAnalysisTasks.java)：对话框收集设置和范围，插件把任务交给 Ghidra 后台线程，`DartAnalysisTasks.run` 负责执行。要核对设置有没有生效，先到 [DartOptions](../src/main/java/ghidart/analysis/DartOptions.java) 查选项名、函数配置和旧设置的迁移，再到具体分析器的 `optionsChanged` 看它读到了什么。手动程序任务检查并补齐阶段，自动调度则复用本轮已建立的结果。

| 眼下的情况 | 沿哪条路查 |
| --- | --- |
| 从 Advanced 运行机器码函数恢复 | 从 [DartFunctionAnalyzer](../src/main/java/ghidart/analysis/DartFunctionAnalyzer.java) 的 `recover` 追入口来源、选定的托管区和分支。先确认入口为何成为候选，再查它为何与已有函数冲突，或在哪条分支失去可证明的后继。 |
| 程序任务进入快照解析阶段 | 从 [DartSnapshotAnalyzer](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java) 的 `added` 追快照映像、候选及事务。查 [DartInstructionsTable](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) 和分析器中的范围换算，核对相邻 Code、最后一个范围的结束位置与备用入口。 |
| 程序任务进入 b4a 导入阶段，或运行高级仅边界导入 | [B4aImportAnalyzer](../src/main/java/ghidart/importer/B4aImportAnalyzer.java) 是完整导入的入口，负责取路径和反馈错误；[DartCodeIndex](../src/main/java/ghidart/importer/DartCodeIndex.java) 读取导出的目标、映像、范围和入口角色。[B4aImporter](../src/main/java/ghidart/importer/B4aImporter.java) 的 `importFile` 先调用 `DartAotAnalyzer.verifyIdentity` 核对文件身份和已加载字节，然后预读记录，最后在事务中发布名称、类、池和注释。两个 JSON 入口都需要做身份校验，因为两者都能在程序里建函数。旧导出缺少的记录要在这一步确认。如果两边单独导入都有数据，合起来却少了字段名或槽位说明，就查 [B4aFacts](../src/main/java/ghidart/importer/B4aFacts.java)。它用已保存的类编号和访问指令关联两边的记录，所以先读取快照和先导入 JSON 都能补上对应关系。 |
| 范围和入口已经算对，Listing 里的函数仍不对 | L2、L3 都走 [DartAotAnalyzer.applyBoundaries](../src/main/java/ghidart/importer/DartAotAnalyzer.java)。核对主入口、备用入口标签、重叠范围与用户编辑保护。这个类也是高级菜单中仅从 JSON 发布边界的内部实现，因此两种 JSON 用法共用同一套函数发布规则。 |

这些分析器的消息可从 [DartAnalysisLog](../src/main/java/ghidart/analysis/DartAnalysisLog.java) 追到当前工具的 Console。没有活动工具时沿用调用方的日志；这样 GUI 和 headless 都能收到同一阶段的诊断。

### 实际设断点时怎样判断一个候选为何落选

在 L1 的 `recover` 记下传进来的已知入口、扫描候选和可执行范围。然后在同一文件的 `Discovery.run` 和 `Discovery.trace` 跟这个地址。回看产生的 `Trace`：`body` 是已走过的指令范围，`calls` 能引入新的强入口，`failure` 和 `mayReturn` 用来决定是否可以把此路径作为完整函数。函数序言只能说明这里可能是入口。如果外层函数的控制流已经能到达这里，这段指令可能只是内部代码。L1 记录函数体归属，供稍后 L2/L3 辨认哪些函数仍是可替换的自动结果。

遇到间接跳转，在 `Discovery.resolveSwitches` 看 Ghidra 恢复的跳表，或 [DartSsaValues.jumpTargets](../src/main/java/ghidart/analysis/DartSsaValues.java) 返回的有限候选地址。这里的 SSA 是反编译器用来区分每次赋值、显式表示分支合并的中间形式。核对目标是否都落在选中的可执行区，是否撞进别的函数，重新追踪后能否闭合。证据不够时保留未解析；现有的 FFI callback 表单独识别并标出入口和共享体，共享原生代码不应再作为 Dart 托管函数候选。

L2 和 L3 到 `applyBoundaries` 时，先比较一行 `CodeUnit` 的 `start`、`end`、`primaryEntry` 和 `entries`。范围用左闭右开表示；多个入口可以落到同一个范围内。如果这一行已经正确，查 `instructionBody` 生成的指令集合，再按情况看 `reconcileL1` 或 `relocateLoaderPlaceholder`。前者判断能否调整之前自动创建的函数体，后者处理落在备用入口的 Loader 占位。这里会区分尚未分析的 Loader 占位和用户已修改的函数。如果用户已改过，边界冲突应当能解释为保留旧所有者，而不应绕过这个判断另建一个重叠函数。

### JSON 能导入，为什么仍少了名称、类型或引用

用 `B4aImportAnalyzer.added` 和 `DartAotAnalyzer.findMetadata` 确认实际读到的是哪一份 JSON。再看 `DartCodeIndex.read`、`verifyBinary` 和 `DartAotAnalyzer.verifyIdentity`。文件身份一致之后才有意义核对 Ghidra 里相同 RVA 的字节。若误用了另一版应用的 JSON，函数名看起来合理也会挂到错误指令上。

在 `B4aImporter.importFile` 里，`scan(path, false)` 先校验逐项记录，随后在同一个事务里发布 Code、类、结构和池，再用 `scan(path, true)` 写入声明及指令记录。缺字段名时从 `publishClasses` 和 `publishLayout` 查导出有无布局。函数名称则查 `publishDeclaration` 的入口归属和现有符号来源。某条指令缺 IL 时查 `publishDeclaration` 对代码范围的判断，以及 Listing 的 `B4aAnnotationFieldFactory.getField`。这些文本注释无法验证函数的物理 ABI。

字符缺地址时，查 `publishPool` 里字符 RVA 指向的已加载字节是否与导出内容匹配。即便没有唯一字符地址，导出中的稳定字符串仍可能作为值在伪代码里显示。此时应当能解释其来源，且不会建立一个指向猜测地址的字符 XREF。

## 3. L2 卡在哪一步，或者对象读出来后没出现在 Ghidra 里

先去 Console 看失败发生在读入还是发布。快照数据按顺序读取，某个对象少读一个字段，可能直到下一组对象才报错。若已经解析出对象，但 Ghidra 里没有预期符号，就带着该对象的引用号去查发布，顺便确认它是否真的关联了一个 Code 或文件地址。 [完整快照布局](SNAPSHOT.zh-CN.md)

| 问题 | 对应源码和要核对的中间结果 |
| --- | --- |
| 快照起点、特征或格式候选不对 | [DartSnapshotHeader](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java) 读头、特征和流范围；[DartVersionProfile](../src/main/java/ghidart/snapshot/DartVersionProfile.java) 集中实际格式差异；[DartClassId](../src/main/java/ghidart/snapshot/DartClassId.java) 解释该格式里的 CID。先确定这些，才能判断后续字段和长度应当怎么读。 |
| Alloc、Fill 或 Roots 卡住 | [DartStream](../src/main/java/ghidart/snapshot/DartStream.java) 实现定宽与变长数、引用和游标操作；[DartClusterParser](../src/main/java/ghidart/snapshot/DartClusterParser.java) 决定何时读取这些值。先判断是底层读数错误，还是某种对象的字段顺序不匹配。根的布局见 [snapshot-roots.json](../src/main/resources/ghidart/snapshot-roots.json)，因为根在流中的位置有含义，表项错位会让全局池或运行时角色指向错误对象。 |
| Stub 只有编号，或运行时函数名错位 | [DartEngineStubs](../src/main/java/ghidart/snapshot/DartEngineStubs.java) 仅在预定义符号数量改变时才从同目录的 ARM64 `libflutter.so` 读取旧版重定位表或新版相对偏移表。正常解析遇到不同长度的 Stub 表会保留编号，单凭编号不能认定函数角色。快照 hash 用于排除不匹配的引擎。先核对表长与 Roots 的 Code 引用数，再对合并快照核对 Fill 里的 LazyCompile 和 UnknownDartCode。若预定义符号数量改变，DartClusterParser 会用连续的 256 个单字符对象确认符号区终点。两侧对齐后，DartSnapshotSymbols 和 DartStubContracts 才能沿同一份根引用找到函数。 |
| 单独打开按需加载的文件失败 | [DartLoadingUnits](../src/main/java/ghidart/snapshot/DartLoadingUnits.java) 查找并读取父单元，再把父引用表交给当前解析。先核对父链和程序身份，因为子文件中的引用号可以指向祖先。 |
| 对象读到了，库、类或成员位置不对 | [DartSnapshotSymbols](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) 把 L2 声明和地址组织成符号；[DartNamespaces](../src/main/java/ghidart/listing/DartNamespaces.java) 定义 L2/L3 共用的库与类层级，亦负责迁移旧命名空间；[DartSnapshotTypes](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) 把能解释的字段布局做成 Ghidra 原生结构。一个声明可以已经有名字，字段仍因布局证据不足而只能保留为原始槽。 |
| 要沿实例、类或池槽去查关联对象 | [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java) 保存逻辑身份和双向关系。[DartObjectProvider](../src/main/java/ghidart/listing/DartObjectProvider.java) 读取这些关系，负责 Dart Records 的分页、跳转和类布局入口。查图里是否已保存正确关系，再查面板怎样显示；对象身份和可跳转的真实地址在这里各有用途。 |
| 自动 Stack 太慢或在 Dart 函数中耗尽符号地址空间 | [DartNativeStackAnalyzer](../src/main/java/ghidart/analysis/DartNativeStackAnalyzer.java) 复用官方 Stack，只接收不属于 L1/L2/L3 的函数；PSPEC 将通用 Stack 的默认自动开关关闭。手动 Stack 不受限制；Dart 的 x15 栈仍由原生 F5 和 Dart ABI 恢复。 |
| Basic Constant Reference Analyzer 耗尽符号地址空间 | [DartNativeReferencesAnalyzer](../src/main/java/ghidart/analysis/DartNativeReferencesAnalyzer.java) 复用官方常量引用分析，但只把非 Dart 函数体交给它。Dart 身份过滤复用 Native Stack 的边界记录；PSPEC 关闭通用分析器的默认开关。PP/THR 的独立引用恢复和按需 SSA 保持工作。 |
| 脚本或 MCP 要查询同一份数据库事实 | [DartProgramFacts](../src/main/java/ghidart/snapshot/DartProgramFacts.java) 的 `inspect` 将使用点、槽和初始对象串起来；`poolValues` 查询初始对象，`referenceValues` 保留序列化引用的顺序和重复项。`records`、`relations`、`find` 是与 Dart Records 面板共用的读取入口；`Index.dispatchTarget` 按快照作用域查询分派槽的静态目标，`functionIssues` 提示 ABI 和控制流的阅读限制；`inspect.callInputs`、`valueFlows` 和 `returnValues` 保留实际表达式和来源；`sourceFacts` 将来源指令关联到字段使用，`callTargets` 关联静态目标及已保存的返回来源；`valueExpression` 在物理调用契约一致时绑定实际参数，保留读取地址、执行位置和运算宽度。这里负责查询绑定，`DartValueAnalyzer` 负责采集 SSA 表达式与有限调用邻域的返回摘要，`DartObjectUses` 只沿已证明的写读和参数返回传播已有布局，避免仅凭类名解释动态调用。它读取现有记录，不再保存另一份对象数据库。 |

### 从 Console 的第一处错误回到解析器

在 `DartSnapshotAnalyzer.read` 记录实际找到的符号、映像基址和选择的 profile。已知 hash 的候选仍然要读完整快照并通过校验，通过后可以直接采用。没有可用提示时，回退会比较成功候选解释出的对象、指令表、Code 和类型等事实，冲突时拒绝。调试时先确认最符合该样本的候选，再记下该候选第一次失败时的 CID 和游标。日志按阶段列出代表性失败，最先显示走得最远的阶段。游标所在位置是检测到错误的地方，原因可能在更早的字段。

| 停在哪一步 | 先看什么 |
| --- | --- |
| `parseSnapshot` 的 Alloc | 核对 `readAllocCluster` 前后的流偏移、cluster 的 `startRef/stopRef` 和总对象数。若编号在此错位，后面即使读出看似合法的字段，也会指到错误对象。 |
| Fill | 在 `getFillSpec` 和 `fillOneCluster` 核对 CID 被分到哪种读取器。字段宽度、引用编码或可变载荷的长度会移动游标，应该与同一版本 SDK 的写出顺序逐项比对。字符串、Code 和池可直接从相应的 `readFillStrings`、`readFillCode` 和 `readFillObjectPool` 进入。 |
| `readRoots` / `readUnitRoots` | 确认根引用来自正确作用域，流结束位置等于声明的序列化边界。延迟加载单元还要核对父表、目标布局和程序身份。能读出若干合理对象，只证明走到了这一步。 |
| 指令表和入口 | 在 `DartSnapshotAnalyzer.boundaries` 查映像基址、表项 PC 偏移及 Code 对应关系。正常、unchecked、monomorphic 和已读出的异常入口都应落在所属载荷内，随后才生成 `CodeUnit`。 |
| 已解码，缺类型、字符或 XREF | 到 `enrich` 看具体发布步骤。结构校验在事务前完成，独立展示步骤的 `IOException` 会记录失败并留待重跑。取消或未处理异常会中止事务。 |

分离布局中，完整读取失败后，`readForPublication` 可以重新单独验证 VM 快照。合并布局没有独立的 VM 前缀，但两种布局都可能保有完整的指令表。沿 `recoverTables` 进入 `DartInstructionsTable.independent`，检查表项数量、原始 PC 顺序、栈映射偏移和映像范围。若不同布局给出的范围有冲突，这一映像交给 L1。

检查入口时要多走一步。表里的 PC 指向代码块首字节，可能是分派失败时才用到的跳板。`DartFunctionAnalyzer.normalEntryOffset` 根据 ARM64 入口序列确认偏移，`tableUnits` 再把主入口和备用入口交给同一个 `applyBoundaries`。数据库里的 `InstructionsTable` 表示这条路径，`PARTIAL` 还包括保留 VM 或 `enrich` 中某个展示步骤失败等情况。

## 4. 函数已经存在，参数、字段或伪代码为什么还不对

用 **Dart → Analysis Status** 核对当前函数及原型来源。先查 Ghidra 是否找对了实参和返回值的存储，再查对应的类或字段能否沿这些值传下去。类型传播要知道从哪个寄存器或栈槽开始，两步顺序反了，就容易把错误的参数认成正确的对象。 [实操中的 ABI 与值分析](GUIDE.zh-CN.md#2-沿一次调用核对参数和字段)

1. 从 [DartAbiAnalyzer](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java) 的 `added` 查看实际参与恢复的范围。菜单里的仅 ABI 分析和完整函数分析都经过 `prepareSelection`，会把附近尚未恢复原型的被调用函数纳入范围，否则反编译调用者时可能丢失参数。脚本直接调用 `added` 时只处理指定范围。若标签是 `Dart: incomplete CFG`，应回到边界发现；若有用户或导入原型，先核对它的来源。自动 ABI 分析先用 [DartThreadCalls](../src/main/java/ghidart/analysis/DartThreadCalls.java) 和 RuntimeEntry 识别器补辅助调用的局部约定，再调用 Ghidra 的 `DecompilerParameterIdCmd`，最后补证据充分的托管返回位置。检查一条调用时要带着**调用指令地址和被调用函数入口**，因为它们可能分别有局部原型和函数默认原型。
2. 在 [DartRuntimeCalls.recover](../src/main/java/ghidart/analysis/DartRuntimeCalls.java) 核对用于证明从托管代码进入运行时所需的 Thread 访问、参数准备和栈对象。如果函数配置了 runtime callfixup（Ghidra 展开调用行为时使用的修正），但当前调用点没有专门的原生调用约定，[DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java) 的 `RuntimeStub.getPcode` 会返回普通调用。知道常见辅助例程的保存规则，也可能仍不知道 THR 槽在当前进程里指向的目标地址。
3. ABI 已经给出正确寄存器或栈槽时，到 [DartValueAnalyzer.analyze](../src/main/java/ghidart/analysis/DartValueAnalyzer.java) 检查这次选择中包含哪些函数、反编译是否返回 `HighFunction`。再看 [DartObjectIndex.read](../src/main/java/ghidart/analysis/DartObjectIndex.java) 读取了哪些作用域。当前只有数据库未发布 `DartObjects_isolate` 时才进入 `readExport`，可补 b4a 类、Code 所属和池事实；VM-only 的 L2 还可以和这一路并存。已发布 isolate 时，从该快照的类与声明追主体类型。到 [DartObjectUses.receiverStorage](../src/main/java/ghidart/analysis/DartObjectUses.java) 核对接收者，再沿 `collect` 跟具体值。多个分支里的对象如果能证明是同一类，可以保留类信息；类或存储有歧义时，不能给整个变量套类型。
4. 有类型证据仍没呈现，就查 [DartTypeContracts.apply](../src/main/java/ghidart/analysis/DartTypeContracts.java) 是否实际改到合适的参数或返回原型，以及 Ghidra 下一次反编译读到什么。重跑前，`restore` 负责还原自动应用的类型，[DartFunctionFacts.invalidate](../src/main/java/ghidart/analysis/DartFunctionFacts.java) 根据上次保存的记录撤销仍归插件管理的引用和名称。否则一次已经失效的类型可能又成为下一次分析的输入。用户修改过的原型和生成结果有各自的归属规则。

**同一个调用，为什么有时能判断返回值，却找不到具体的字段？** 以分配对象为例，[DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java) 可以根据快照或 b4a 保存的 Code 所属关系，确定分配例程通过 x0 返回对象。ABI 分析到这里就能把 x0 的值传给调用者。要把后续的读取显示成一个字段，还得由 `DartObjectUses` 确认这个值沿哪条路径到达读取指令、对应哪个类的布局。分配例程的返回位置可以确定，两个分支合并后的对象类型却可能仍有歧义。

**间接调用缺目标时，先看地址从何而来。** 函数发现时连函数本身都还没确定，`DartSsaValues.jumpTargets` 只能用机器码能推算出的有限目标。函数确定后，值分析还可以查询 [DartDispatchTable](../src/main/java/ghidart/snapshot/DartDispatchTable.java)。它要先根据调用者所属的 Code 确认该用哪张分派表。同一槽位在不同加载单元里可能指向不同函数，无法区分时选错一个目标会影响后面整条返回值传播。脚本仍可通过 `DartProgramFacts.Index.read` 查询同一张表。

手里只有机器码时，还能用 [DartMemoryShapes](../src/main/java/ghidart/analysis/DartMemoryShapes.java) 查看某个参数上已观察到的字节偏移。先确认 ABI 已恢复该参数，再查为什么访问被接纳或拒绝。这里生成的结构用于阅读这些内存访问，无法由偏移推回原始类名。

## 5. 从一条 PP 读取追到 Listing、XREF 和伪代码

从同一条指令开始。首先在 [DartPoolReferences](../src/main/java/ghidart/analysis/DartPoolReferences.java) 的 `scan` 和相应发布路径核对池来源、偏移、读取宽度与目标。读 THR 时从 `DartSlotViews.publishThreadAccesses` 跟，先检查指令是否已建立，再查它如何从 P-code 识别相对于 x26 的访问。Thread 字段名的来源可以是 b4a 提供的结构；指令访问的证据和运行时保存的值是另外两件事。随后按你想查的结果往下走。

- **能不能点到槽或字符。** [DartSlotViews](../src/main/java/ghidart/listing/DartSlotViews.java) 管理 PP/THR 的偏移模型、实际指令引用和槽值描述；[DartSlotDataType](../src/main/java/ghidart/datatype/DartSlotDataType.java) 把描述放到占一字节的导航锚点上，原始字节可以仍是未知。这让用户可以回到引用处，同时保留“这是偏移模型”的含义。
- **Defined Strings 显示了哪些字符。** 从 [DartStrings.defineString](../src/main/java/ghidart/datatype/DartStrings.java) 查字符起始地址与长度，再看 [DartLatin1DataType](../src/main/java/ghidart/datatype/DartLatin1DataType.java) 或 [DartUtf16DataType](../src/main/java/ghidart/datatype/DartUtf16DataType.java) 如何按显式长度显示。保留原始 UTF-16 码元很重要，否则遇到孤立代理码元时，显示的替代字符会掩盖文件中的实际内容。
- **Listing 找不到附加信息。** [DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java) 在 Dart 程序激活后安装字段，并注册 Dart 菜单。[B4aAnnotationFieldFactory](../src/main/java/ghidart/listing/B4aAnnotationFieldFactory.java) 在 **Dart Analysis** 合并槽位说明和导入注释，字段文本留在 Listing，避免当成普通注释混入伪代码。[DartOperandFieldFactory](../src/main/java/ghidart/listing/DartOperandFieldFactory.java) 以旧字段名提供标准操作数，目的是打开已保存的旧 Listing 布局。
- **XREF 正常，伪代码还在读取。** 对照 `DartConstantPool.evidence` 与 **Dart → Explain Pool Value**。XREF 可以指向槽的初始内容；伪代码若要改为字面量，还要确认值稳定、来源明确且字符能忠实显示。满足条件时，在 `DartPcodeInjectLibrary.PoolValue.getPcode` 中把标记转成 Ghidra 的常量池操作，模拟执行中的同一个标记则由 `DartPcodeUseropLibraryFactory` 直接传回实际加载的值。这样静态展示可以更清楚，原始读取在模拟时仍然成立。 [DartConstantPool](../src/main/java/ghidart/analysis/DartConstantPool.java) · [DartPcodeUseropLibraryFactory](../src/main/java/ghidart/analysis/DartPcodeUseropLibraryFactory.java)

### 用真实记录判断该修哪一层

macOS Dart 3.11.5 的一次验收在 `00f61e44` 发现字面量和 XREF 的行为不同。L2 与独立 L3 都把这一读取绑定到偏移 `0xa51d8`、字符地址 `0274ba20`。两个结果都指向同一段可核对的文件字节，因此这次差异应从字符表示和反编译开始查。字符包含孤立的 UTF-16 码元，问题在于字面量能否忠实表达，下一步应该检查 `DartConstantPool.evidence` 和 `PoolValue.getPcode`。修正后的验收条件是两个：字符地址仍能回跳，伪代码保留真实读取。

只想查一个槽能否当作常量时，可以跳过符号命名。先在 `DartSnapshotAnalyzer.publishPoolFacts` 查槽的属性位和初始目标，再看 `DartObjectGraph.stableTagged` 怎样使用当前快照格式给出的判据。即使某个类名与已有符号冲突，池槽仍能保留这些信息。对可修改的槽，能跳到初始字符串也不代表运行时每次读取都会得到这个字符串。

如果在另一份样本上只有池槽说明，却缺引用，先在 `DartPoolReferences.scan` 查基址是否仍为全局 PP、读取宽度是否为机器字、范围内是否改写了 PP。然后到 `DartPoolReferences.publish` 或 `B4aImporter.publishPool` 查同一偏移能否对应槽及字符。这个专用扫描只绑定它能证实的全局池访问。单函数 `DartValueAnalyzer` 还能记录 SSA 中观察到的 PP 来源和偏移，条件不同，不能把一次函数值分析的观测直接当成已绑定的槽位 XREF。

### 数据库里查哪一份结果

| 想核对的结果 | 写入处与读取处 |
| --- | --- |
| 主入口、备用入口和函数体 | `DartAotAnalyzer` / `DartFunctionAnalyzer` 写入 Ghidra 的函数和符号表。看 **Functions** 和 **Listing** 时用对应的 Ghidra 地址。 |
| 已读对象和声明 | L2 使用 `ghidart.L2.objects.v1`。L3 的 `FACTS`、`CODE_FACTS` 与 `POOL_FACTS` 分别保留导入记录、Code 所属和池值。**Browse Dart Records** 可查看关联地址上的 L2 记录和 b4a 声明；Code 所属与池值则查相应的属性表。 |
| 对象之间的关系 | `DartObjectGraph` 维护双向索引，由 **Browse Dart Records** 读取。要找指令的普通 XREF，另外查 Ghidra 的引用表。 |
| 某一函数中记录的用法 | `DartFunctionFacts` 按函数主入口保存记录，**Dart → Advanced → Print Diagnostics… → Function value uses** 从光标所在函数取出。该记录随函数和原型变化，需要重跑相关函数。 |

排查某个函数为什么没有字段用法时，先看 `DartValueAnalyzer.savedValues` 返回的状态。分析调用者时，插件可能只需要被调用函数的参数和返回值。这时被调用函数只有摘要（`SUMMARY`），要查它内部的字段读写，得把它本身选为分析目标。`FULL` 表示已经保存过整函数分析结果，字段列表仍可能为空。`NONE` 表示没有可用的分析结果，单凭这个状态无法判断函数是否访问了字段。

有记录却看不到结果时，先查使用该记录的代码。L2 与 L3 同时存在时，从 `DartSlotViews.publishPools` 与 `B4aFacts.restoreModelReferences` 查全局池模型和引用是否已经合并。**Dart Analysis** 中的 b4a 文本 IL 由 Listing 字段读取，P-code 仍来自指令解码和相应的注入逻辑。

## 6. 构建、安装和发布的入口

[build.gradle](../build.gradle) 从指定的 Ghidra 安装载入官方构建脚本。它用 [sleighArgs.txt](../data/sleighArgs.txt) 编译上面的 SLEIGH 包装，准备官方 DWARF 映射和指令手册索引，并从通用编译器规格生成旧 ABI 的 x23 变体。修规则时应改语言源文件；下次构建会重建对应产物。[settings.gradle](../settings.gradle) 定义 Gradle 项目名。[gradlew](../gradlew)、[gradlew.bat](../gradlew.bat) 和 [Wrapper 配置](../gradle/wrapper/gradle-wrapper.properties) 让本地构建使用固定版本的 Gradle。Wrapper JAR 是上游提供的引导程序。Ghidra 的模块标记和扩展描述分别在 [Module.manifest](../Module.manifest) 和 [extension.properties](../extension.properties)。

仓库还保留 Ghidra 模板的[帮助目录](../src/main/help/help/TOC_Source.xml)和[占位主题](../src/main/help/help/topics/ghidart/help.html)。[插件描述模板](../src/main/resources/META-INF/plugin.xml)、[模板图标](../src/main/resources/META-INF/pluginIcon.svg)和[图片占位说明](../src/main/resources/images/README.txt)被构建排除。当前菜单和字段的运行入口在上面的 `DartViewsPlugin`。 [语言资源目录说明](../data/README.txt) · [测试目录占位说明](../src/test/java/README.test.txt)

回归用例从[测试说明](../tests/README.md)进入。改动导入条件时，先用 [CodeIndexTest](../tests/offline/CodeIndexTest.java) 检查地址范围和文件身份。要判断问题出在机器码分析还是快照解析，可以用 [VerifyDartTaskFlow](../tests/headless/VerifyDartTaskFlow.java) 和 [VerifyDartObjectChain](../tests/headless/VerifyDartObjectChain.java) 直接构造 ARM64 函数及最少的对象记录。这样即使手头没有原应用，也可以复现字段、调用和失效处理的问题。

如果问题只出现在特定 Flutter 引擎上，先用 [EngineRootsTest](../tests/offline/EngineRootsTest.java) 核对引擎与快照是否配对，再检查预定义对象增减后能否找回 Stub。若快照对象无法读取，改用 [VerifyTableRecovery](../tests/headless/VerifyTableRecovery.java) 比较损坏前后的函数入口和范围。它还会破坏指令表，确认此时分析能退回 L1。

同一个函数在两种导入顺序下结果不同，再用 [Dart 样例](../tests/fixtures/main.dart) 和 [VerifyExportObjects](../tests/headless/VerifyExportObjects.java) 对照。只在打开文件时出错，则查 [VerifyDartStartup](../tests/headless/VerifyDartStartup.java) 读到的发布状态。它们都由 [run.py](../tests/run.py) 启动，日志在 `build/headless/`。如果脚本没有执行到末尾，即便 Ghidra 进程返回成功，测试也会失败。

| 操作 | 先看哪里 |
| --- | --- |
| 编译、打包或发布 ZIP | [release.yml](../.github/workflows/release.yml) 按发布基线选择 Ghidra 发行版，PR 和主分支构建运行 `check` 并检查发布包，符合规则的 tag push 发布 ZIP。手动运行可选 `latest` 或指定 Ghidra tag。公开测试只依赖合成输入。检查真实快照和导出时使用本地回归。 |
| 确认下一个 Dart stable | [upstream-watch.yml](../.github/workflows/upstream-watch.yml) 定时或手动执行 [watch-dart.cjs](../.github/scripts/watch-dart.cjs)，查询官方稳定版元数据并维护一个跟踪 Issue。验证了新版本后才更新 [compatibility.json](../.github/compatibility.json)，同时记录样本证据和范围。这个基线驱动监控和默认构建，真实覆盖要看各类验收。工作流不下载 SDK、不处理 beta/dev，也不调用付费 Agent。 |
| 排查 Issue 为什么被提醒或标记 | 先读 [Bug 表单](../.github/ISSUE_TEMPLATE/bug.yml) 或[二进制分析支持表单](../.github/ISSUE_TEMPLATE/analysis-support.yml)，再看 [issue-check.yml](../.github/workflows/issue-check.yml) 怎样取最新正文，[check-issue.cjs](../.github/scripts/check-issue.cjs) 怎样检查复现资料。[功能建议表单](../.github/ISSUE_TEMPLATE/feature.yml)和一般问题不要求提交样本；[表单配置](../.github/ISSUE_TEMPLATE/config.yml)也允许空白 Issue。缺资料只提醒并作临时标记，补齐后复查。[labels.yml](../.github/workflows/labels.yml) 仅创建缺失标签。 |
| 维护 GitHub Actions 依赖 | [dependabot.yml](../.github/dependabot.yml) 将 Actions 更新合并提交，便于一起查构建和发布行为。 |

[安装](../README.zh-CN.md#安装) · [验收](GUIDE.zh-CN.md#4-在界面里验收与定位) · [b4a 接口约定](../B4A_INTERFACE.md)

## 7. 后续变更的同步约定

凡涉及 **b4a 和 ghi-dart 的接口、分析运行入口、数据优先级或两个项目的维护职责**，在动手前都要同步以下四项，并由项目负责人决定方向：

1. 用户遇到什么现象，如何复现。
2. 现有流程哪一环缺了什么，指出代码入口和目前的证据。
3. 有哪些可行做法，分别会影响哪些使用路径与后续维护。
4. 推荐哪一种，代价是什么，怎样验收。

方向确定后，可以自主实现、验证、实测。过程中如发现必须改变已定方向，先同步新证据和影响。普通修复直接推进，交付时按 **现象 → 代码入口 → 验证结果** 写明，并指出待验收项。自主工作的授权也适用这项同步约定。

项目文档也按同一原则写。先交代讨论的对象，再说现有代码怎样处理，以及为什么需要这一步。用这三个问题自检段落，正文按读者理解的顺序写。相同概念沿用同一术语，解释格式优先引用对应版本的 Dart SDK 源码和少量官方材料，解释项目行为指向实际源码入口。
