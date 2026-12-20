# Ghi-Dart：Ghidra 上的 Dart AOT 逆向插件的架构与实现

[English](ARTICLE.md) · **简体中文**

我们平时逆向普通 Android `so`，套路基本固定：搜字符串、看 XREF、进函数按 F5、顺着参数和结构体偏移往下读。但是如果拿这套习惯去看 Flutter 的 `libapp.so`，很可能走不下去了——文件里搜得到字符串，交叉引用却是空的；好不容易摸到业务函数，盯着反汇编看了半天，压根没见哪条指令碰过那个字符串地址；切到反编译窗口更头大，原本一个参数的函数冒出七八个 `param`，栈读写全是来路不明的指针加减，字段访问清一色是 `*(uint *)(x0 + 7)`。

拿仓库测试样例 [tests/fixtures/main.dart](../tests/fixtures/main.dart) 里最简单的一行代码看一眼：

```dart
@pragma('vm:never-inline')
String greet(bool flag) => flag ? '你好 Dart' : 'Hello Dart';
```

Dart 3.13.7 编出来的 ARM64 AOT 机器码一共只有 5 条指令（下文地址均用相对映像基址的 RVA）：

```asm
11705c  tbnz  w1, #4, 0x117068
117060  ldr   x0, [x27, #0x5838]
117064  b     0x11706c
117068  ldr   x0, [x27, #0x5840]
11706c  ret
```

这两条 `ldr` 取回来的显然就是两个字符串。可文件里 `'你好 Dart'` 从 `0x15ad6` 开始，`'Hello Dart'` 从 `0x164c1` 开始，两者相隔 `0x9eb` 字节；指令里的偏移却只差了 `8` 字节（`0x5838` 和 `0x5840`）。`x27` 是 Dart VM 的对象池寄存器 `PP`，挨在一起的是运行时对象池里的两个指针槽，不是字符串本体。静态文件里只有序列化后的快照流，并没有运行时 `PP` 指向的那块内存。

这只是冰山一角。真正上手写分析工具才发现，想把一段 Dart AOT 二进制稳稳变成可读的原生伪代码，绝不是“解开快照再给反汇编贴点注释”就能收工的——从文件加载、指令语义、函数边界、快照对象图、调用约定、运行时桩副作用、SSA 数据流传播，到最后把类型和字符串回写进反编译器，中间少任何一个环节，下游就会全线跑偏。

下面按 **ghidart** 真实跑通的整条数据管线，把为什么这么选型、每个环节要解决什么问题、为什么常规做法行不通、具体怎么落地，以及上下游怎么咬合成完整闭环一次性讲透。

---

## 一、选型：为什么是 Ghidra 不是 IDA？为什么不直接用 Blutter？

开干之前绕不开两个问题：IDA Pro 和 Blutter 都已经在圈里用得很熟了，另写一套 Ghidra 插件到底图什么？

### 1. 为什么在 Ghidra 上做，而不是 IDA Pro？

日常看常规 `so` 我自己也常用 IDA，但做 Dart AOT 原生反编译插件时，选 Ghidra 是被底层改造需求推着走的。

Dart AOT 的 ARM64 代码跟标准 C/C++ ABI 差得很远：托管栈不用硬件 `sp` 而用 `x15 (VMSP)`；`x21 (GDT)`、`x22 (NULL)`、`x26 (THR)`、`x27 (PP)`、`x28 (HBS)` 是常驻的 VM 全局环境寄存器，不是函数形参；同一个程序里还混着普通 Dart 调用、TypeTestingStub、降级后的 C++ `RuntimeEntry`、`NativeCallInstr` 好几套完全不同的调用契约。

如果目标只是在反汇编旁边批量加注释、改函数名，IDA 脚本很轻快；可一旦你想让反编译器在生成伪代码之前就把 `x15` 认成栈、把 VM 全局寄存器从形参表里剔出去、把变参运行时桩的栈效应内联展开、再把稳定的池读取直接折叠成 C 字符串字面量，两边改造成本就完全不是一个量级了。

Ghidra 给了三个很实在的工程支点：
- **可继承的语言与编译器规格（SLEIGH / `.pspec` / `.cspec`）**：不用重写 ARM64 解码器，直接在 `AARCH64dart.slaspec` 里 `@include` 官方 AArch64 源码就能派生 `AARCH64:LE:64:dart`。栈指针切换、全局寄存器、多套调用约定和单条指令 P-code 特化，都在进反编译器之前一次性声明干净。在 IDA 里想彻底改掉 Hex-Rays 默认的 `sp` 栈模型并长期维护多套非标准 ABI，往往得在 Microcode 层到处插补丁，对内部未公开优化细节依赖太重。
- **反编译器完全开源且有原生注入接口**：配合 `PcodeInjectLibrary`（动态 `callfixup` / `callotherfixup`）和原生 `ConstantPool`（`CPOOLREF`），反编译器怎么查表、怎么防递归、怎么合并变量全有源码可翻，不用盲猜黑盒优化器。
- **免费开源 + Headless 自动化回归**：Dart SDK 隔几个月就改一次快照或对象布局，没有自动化回归根本不敢动代码。Ghidra 自带 `analyzeHeadless`，可以直接在 Gradle 里拿几十份不同版本的样本拉起真实反编译器跑端到端回归，社区复现和二次开发也没有商业授权门槛。

选 Ghidra 的代价也很现实：它自带的通用 `Stack` 和 `Basic Constant Reference Analyzer` 碰上巨型 Dart 函数很容易卡死甚至耗尽符号地址空间；UI 响应和局部改类型的顺滑度也不如 Hex-Rays。这些坑后面都得靠插件自己隔离和按需调度来补。

### 2. 为什么不是 Blutter？两者的本质差异和优劣

Blutter（及衍生分支）是很扎实的项目，ghidart 并不是要否定它，而是解决它架构上天然不好覆盖的场景。

Blutter 的做法是**按 `snapshot_hash` 拉取并编译对应 commit 的 Dart SDK C++ 源码**，直接借用 Dart VM 自己的反序列化器和结构体定义把对象池、类布局、函数名掏出来，再做一遍汇编模式匹配输出文本级伪 IL 注释和 IDA/Frida 脚本。这套方案在标准官方 SDK、无混淆的 App 上很爽——直接对着官方头文件编出来的，`Thread` 结构体里的字段名（比如 `stack_limit`）和指令旁的 IL 贴片非常全。

但它有三个硬约束：第一，强绑定 SDK 编译环境，碰上刚出的新版本、冷门小版本或者 Shorebird 这类魔改 Flutter 引擎，找不到或编不出匹配 SDK 就直接卡死；第二，混淆去掉符号名之后，单看汇编旁边的文本注释读大函数依然费劲，因为反编译器本身还是按 C ABI 在瞎猜参数和栈；第三，文本注释是死的，进不了反编译器的 SSA 数据流，跨函数返回值和字段偏移还得人肉追。

ghidart 走的是另一条路：**零 Dart SDK 编译依赖，在 Ghidra 内部把语言/ABI 改造、纯 Java 启发式快照解析、边界协调、按需 SSA 值流传播串成闭环，直接驱动原生反编译器输出带字段名和字符串字面量的伪代码，同时保证快照解不开时也能逐级降级干活。**

| 维度 | Blutter | ghidart |
| --- | --- | --- |
| 运行依赖 | 需匹配版本拉取并编译 Dart SDK（C++ 工具链开销大） | 单个 Ghidra 扩展 ZIP，无需 Dart SDK |
| 未知 Hash / 新 SDK / 魔改引擎 | 强绑定 SDK commit，遇未知 hash 或 Shorebird 易停摆 | 多候选启发式校验 + Roots 结构锚点对齐；失败后逐级降级 |
| 输出形态 | 汇编旁文本 IL 注释 + 符号脚本；反编译器仍按 C ABI 工作 | 原生反编译输出：`x15` 栈、准确参数、跨函数字段与字符串字面量 |
| 混淆样本 | 缺符号名后文本注释收益下降明显 | 对象图、分发表、跨函数类型传播与池槽 XREF 依然有效 |
| `Thread` 字段名与指令级 IL | **明显占优**：直接来自 SDK 头文件和定制文本 lifting | 纯快照不含 `Thread` 字段名，仅靠 L2 时只能标 `thr_offset_48` |
| 成熟度与范围 | 生态成熟，配套脚本丰富 | 实验阶段，目前专注 ARM64（ELF / Mach-O） |

因为两边天然互补，ghidart 直接保留了 **L3（`b4a.json` 导入）** 通道：样本没混淆、能跑出 `b4a.json` 时，L2 和 L3 可以叠加（L2 保住完整对象图和分发表，L3 补上 `THR` 字段名和 Listing 专属 IL 注释）；跑不出 `b4a.json` 时，ghidart 完全不依赖它，自己就能走通全流程。

---

## 二、先看全貌：从磁盘字节到伪代码的六段式技术闭环

很多人写逆向插件容易写成一堆松散脚本——解码归解码、找函数归找函数、贴注释归贴注释，互相不管死活。ghidart 的整个工程其实是按**严格的依赖顺序**搭起来的六段式闭环，每一段的产出都是下一段的前置条件：

```text
[1. 容器加载与语言底座]
   DartElfLoader / 原生 Mach-O 选定 AARCH64:LE:64:dart (+ dart-r23 派生)
   SLEIGH / PSPEC / CSPEC 定义 x15 栈、VM 全局寄存器、4 套调用契约、P-code 钩子
   NativeStack / NativeReferences 过滤器把 Dart 代码区和官方通用分析器隔离开
                                      │
                                      ▼
[2. 多源元数据恢复与弹性降级]  (DartStartupAnalyzer 统一编排)
   先跑 L2 启发式快照解码 (25 Profile + 语义摘要裁决 + Shorebird/引擎对齐 + 延迟加载单元)
   再跑 L3 b4a.json 融合 (SHA-256 + RVA 字节核验，仅作展示与布局补充，绝不反向改写 P-code)
   L2 失败且无 b4a 时的三级退路: 保完好 VM 快照 → 直读独立 InstructionsTable → L1 机器码发现
                                      │
                                      ▼
[3. 边界协调、对象图存储与全局轻量扫描]
   DartAotAnalyzer.applyBoundaries 统一坐标并合并多入口，不切碎函数体、不覆盖用户手改
   DartObjectGraph 在非加载 OTHER 空间建双向对象图 (绝不把对象关系塞进原生 XREF)
   DartSnapshotSymbols / DartSnapshotTypes 发布命名空间与原生类结构 (DartTagged32/64)
   DartPoolReferences + DartSlotViews 扫描全局 PP/THR → 定义显式长度字符串 + 干净代码 XREF
                                      │
                                      ▼
[4. 按需调用邻域与物理 ABI / Helper 恢复]  (对选中函数运行 Analyze Functions… 时触发)
   localCallGraph 向下扩 2 层 / 128 函数 / 30s 预算，避免导入期全库反编译卡死
   前置契约恢复: DartStubContracts (L2 根/Type) + DartArm64Helpers (L1 机器码) + DartRuntimeCalls
   动态注入: DartPcodeInjectLibrary (RuntimeStub 官方 P-code 内联 + CallerFrame 跨帧失效)
   调用官方 DecompilerParameterIdCmd 恢复形参 + 补齐托管返回路径 (+ 可选 L1 DartMemoryShapes)
                                      │
                                      ▼
[5. SSA 符号求值、跨函数对象流与反编译器回写]
   DartSsaValues 轻量求值 (PP / GDT+4096 作用域分发表 / THR 二级表 / 最多 8 分支候选)
   DartValueAnalyzer 采集 Use/ValueFlow/CallInput/ReturnValue (带物理 contract 校验)
   DartObjectUses 从池实例 / 分配桩 / 严格校验接收者起跑，处理写读转发与压缩指针
   双路回写: DartConstantPool 四关核验 → CPOOLREF 字面量 | DartTypeContracts → shifted pointer
                                      │
                                      ▼
[6. 统一呈现与外部查询出口]
   原生 Decompiler (字面量 + ADJ->field) │ Listing 专属 Dart Analysis 列 (不污染伪代码)
   Dart Records 分页对象浏览器          │ DartProgramFacts (脚本 / MCP 共用同一份数据库事实)
```

看清楚这张图，就能明白为什么每一步都不能跳：
- 如果第 1 步没把 `x15`、VM 全局寄存器、`b.al` 和原生分析器隔离搞定，第 4 步反编译器跑出来的 CFG 和 SSA 本身就是错的；
- 如果第 2、3 步没把多入口合并、对象图隔离、类布局和全局 `PP` 证据落稳，第 5 步根本没有可信的种子和结构体往里灌；
- 如果第 4 步没先给 `RuntimeStub`、共享桩、写屏障和 `CallerFrame` 装好契约就直接跑 `DecompilerParameterIdCmd`，参数个数就会被运行时调用的脏寄存器彻底带歪，导致第 5 步 `receiverStorage` 校验直接拒收；
- 反过来，第 5 步把验证过的类型和常量池证据回写后，立刻反哺第 1 步埋在 SLEIGH 里的 `dart_pool_value` 钩子和 Ghidra 原生类型系统，最终把所有工作汇拢到一份干净的原生伪代码和同一份数据库里。

下面沿着这 6 个环节，把每一块最关键的实现机制拆开细讲。

---

## 三、环节一：容器加载、语言底座与原生分析器隔离

这一环要解决两个前置问题：第一，怎么把 ARM64 Dart 二进制准确映射到 Ghidra 并挂上 Dart 语义，且不破坏原始指令解码和调试器寄存器视图；第二，怎么不让 Ghidra 自带分析器在大型 Dart 程序上先崩为敬。

### 1. ELF / Mach-O 加载与语言派生

在 [DartElfLoader.java](../src/main/java/ghidart/importer/DartElfLoader.java) 里，我们没有重造 ELF 加载器，而是直接继承 Ghidra 官方的 `ElfLoader`——所有段映射、节区和重定位继续交给官方处理，只在 `findSupportedLoadSpecs` 里做身份判定。判定不看节区名，而是查符号表是否严格命中三种合法布局之一：分离布局（4 符号：VM + Isolate 的 Data/Instructions）、合并布局（2 符号：`_kDartSnapshotText` / `_kDartSnapshotData`）或延迟加载单元（2 符号：仅 Isolate）。拿到符号后，必须通过对应的 ELF `PT_LOAD` 段把虚拟地址换算成文件偏移，现场读取 Data 起点 4 字节校验快照魔数 `0xf5 0xf5 0xdc 0xdc`，全过才通过 `.opinion` 挂载 `AARCH64:LE:64:dart`。Mach-O 走 Ghidra 原生加载器手选 ARM64 slice 和 Dart 语言即可，后续分析管线完全一致。

针对 Dart 2.13 时代曾经短暂用 `x23` 当独立堆基址的 ABI 变体，我们也没有手工复制一份 `.cspec` 去双重维护，而是在 [build.gradle](../build.gradle) 里写了个构建任务，从主 `AARCH64dart.cspec` 自动变换生成 `AARCH64dart-r23.cspec`，保证以后修规则永远只改一份源头。

### 2. `.pspec` / `.cspec` / `.slaspec` 的底层改造

在 [AARCH64dart.pspec](../data/languages/AARCH64dart.pspec) 和 [AARCH64dart.cspec](../data/languages/AARCH64dart.cspec) 中，我们把 Dart VM 的物理约定写进了编译器模型：

- **托管栈与全局寄存器**：把 `<stackpointer>` 切换为 `x15`（重命名 `VMSP`，保留物理别名 `x15` 方便连调试器），把 `x21 (GDT)`、`x22 (NULL)`、`x26 (THR)`、`x27 (PP)`、`x28 (HBS)` 放进 `<global>`。顺带修掉一个烦人的细节：反编译器在 32 位比较后会把 `NULL (x22)` 拆成高低两半，打印出 `uRegister000040b4`，我们在 `.slaspec` 里直接给偏移 `0x40b4` 的高 32 位叠了个别名 `NULL_HI`（低 32 位 `NULL_LO`），不改任何位语义就把显示洗干净了。
- **四套调用契约分家**：
  - `__dart`：普通 Dart 托管调用。ARM64 Dart 寄存器参数从 `x1` 起排（`x1/x2/x3/x5/x6/x7` + `q0..q5` + `x15` 栈参），`x0`/`d0` 做返回值，并用 `<addr space="join" piece1="x1" piece2="x0" />` 表达 `kPairOfTagged` 16 字节双值返回。`x0`（闭包调用）、`x4 (ARGS)`（参数描述符）、`x8`（类型测试）、`x25`（写屏障槽地址）列为内部隐含输入，只按活跃度恢复，后续识别 `this` 指针时会显式把 `x4` 排除出位置形参计数。
  - `__dart_type_test`：TypeTestingStub 专属，成功时保留 `x0`/`x1`/`x2`/`x8`/`x21`/`x26`，失败直接抛异常，不把 SDK 随时会改的临时寄存器写死。
  - `__dart_runtime_entry`：给降级后的 C++ `RuntimeEntry` 用。AAPCS64 对超过 16 字节的结构体（`NativeArguments` 占 32 字节）采用间接传址，我们在 `.cspec` 里配了 `<datatype name="struct" minsize="17"/><convert_to_ptr/>`，让反编译器能直接看到按值拷贝进去的四个字段。
  - `__dart_native_entry`：给 `NativeCallInstr` 包装调用用，返回值直接落在当前 `x15` 托管栈顶，不虚构 CPU 返回寄存器。

在 [AARCH64dart.slaspec](../data/languages/AARCH64dart.slaspec) 里，只动了三处非常克制的指令特化，每一处都对应一个真实撞过的反编译硬伤：
1. **`b.al` 改为无条件 `goto`**：旧版 Dart 汇编器常用 `b.al` 当无条件跳转，官方 ARM64 规则会按通用条件分支生成 `CBRANCH true`，导致反编译器前的 CFG 误以为存在 fallthrough 假边，把相邻代码块串坏。特化 `br_cond_op=14` 直接发射 `goto Addr19` 彻底根治。
2. **`sbfx xD, xN, #1, #31` 显式改写为低位符号扩展再算术右移**：Dart 解包 Smi/整数时到处都是它，改写成 `low:4 = Rn:4; extended:8 = sext(low); Rd = extended s>> 1` 后，反编译器自己就能认出 32 位有符号语义，不用引黑盒算子。
3. **给 64 位 `ldr`（含无符号立即数和变址寻址）尾随 `dart_pool_value` userop**：
   ```text
   Rt_GPR64 = *addrUIMM;
   Rt_GPR64 = dart_pool_value(Rt_GPR64);
   ```
   原始 `LOAD` 原样保留。在仿真执行和机器码分析里（[DartPcodeUseropLibraryFactory.java](../src/main/java/ghidart/analysis/DartPcodeUseropLibraryFactory.java)），`dart_pool_value` 只是个恒等函数；进反编译器时，`callotherfixup` 才根据数据库里的常量池证据决定是发射 `COPY` 彻底隐身，还是替换成原生 `CPOOLREF`。

### 3. 给官方通用分析器装隔离栅栏

大一点的 Flutter App 一导入，还没轮到 Dart 分析，Ghidra 官方的 **Stack** 和 **Basic Constant Reference Analyzer** 就会把巨型 Dart 函数当成普通 C 函数反复扫，轻则卡几十分钟，重则耗尽符号地址空间直接炸掉。我们在 `.pspec` 里直接把这两个分析器的默认开关关掉，换成 [DartNativeStackAnalyzer.java](../src/main/java/ghidart/analysis/DartNativeStackAnalyzer.java) 和 [DartNativeReferencesAnalyzer.java](../src/main/java/ghidart/analysis/DartNativeReferencesAnalyzer.java)——根据已发布的 L1/L2/L3 边界记录把 Dart 托管函数过滤掉，只把真正的原生 C/C++ 函数交给官方分析器。

---

## 四、环节二：多源元数据恢复、启发式快照解码与三级降级

底座稳了，程序启动分析（[DartStartupAnalyzer.java](../src/main/java/ghidart/analysis/DartStartupAnalyzer.java)）进入 `analyzeProgram`。它的编排顺序不是按 L1 → L2 → L3 跑三遍，而是：

1. **先跑 L2（`DartSnapshotAnalyzer.publishSnapshot`）**：尝试解码快照并记下哪些代码区没拿到边界；
2. **再跑 L3（`B4aImportAnalyzer.importSidecar`）**：如果有匹配的 `b4a.json`，先做原文件 SHA-256 和加载后 RVA 字节抽检（防串库），再双遍 `scan`（第一遍全量预校验，第二遍单事务写入）补充名称、类布局、`THR` 字段和 Listing 注释；
3. **最后处理缺口（`Publication.recoverMissing`）**：如果数据库已有 b4a 导入则保留其边界；否则对未覆盖区域，先尝试绕过对象流读取独立 `InstructionsTable`，实在没有表或表坏了的区域再交给 L1 机器码发现。

### 1. 快照的两遍结构、三套坐标与字符串前缀

Dart 快照里 `Class`、`Function`、`Code` 互相循环引用，且按类分组（cluster）存放，`Code` 组可能排在 `Function` 后面。所以序列化分三段：**Alloc**（按 cluster 顺序分配连续 `refId`，顺带写入 `Mint` 等纯值）→ **Fill**（按同顺序填入字段引用、标量或原始字节）→ **Roots**（按固定顺序写入全局 `ObjectPool`、VM Stub、静态字段表、分发表），流末尾对齐后往往跟着只读数据映像（部分字符串和 `InstructionsTable` 存在这里）。

解码时三套数字绝不能混：`refId` 只在对应快照作用域的引用表里有效；`CID` 是类编号；`Code` 里的指令偏移是相对指令映像起点的偏移，加上映像基址才得到 Ghidra 地址。

字符串解码是个很直观的例子。拿前面 `greet` 的两段文字往前多看一字节：

```text
00015ad5   8f  60 4f 7d 59 20 00 44 00 61 00 72 00 74 00
000164c0   94  48 65 6c 6c 6f 20 44 61 72 74
```

`8f` 和 `94` 是无符号变长整数（每次读 7 位、最高位 1 结束），去掉最高位得 `0x0f` 和 `0x14`。在这一代内联格式里，最低位标示宽度（1 为双字节、0 为单字节），右移一位才是码元数：`0x0f` 代表 7 个双字节码元（14 字节 UTF-16LE `"你好 Dart"`），`0x14` 代表 10 个单字节码元（10 字节 Latin-1 `"Hello Dart"`）。按 C 字符串遇 `00` 截断会把第一行截在空格处、第二行则会吞掉下一个对象；换到旧内联格式或只读数据映像格式，宽度又由 CID 或对象头决定。所以插件严格区分前缀位置和正文位置，只把正文交给自定义显式长度类型 [DartLatin1DataType](../src/main/java/ghidart/datatype/DartLatin1DataType.java) / [DartUtf16DataType](../src/main/java/ghidart/datatype/DartUtf16DataType.java)。

### 2. L2 启发式快照解析算法：如何不靠 Hash 死绑，还绝不张冠李戴？

不编译 Dart SDK 却要跨 2.10 到 3.14.2 这么多版本、还要吃下未知 `snapshot_hash`，真正的难点不是“怎么读到文件末尾”，而是**“怎么防止挑错格式后凑巧读完却把几万个对象全解释歪了”**。

[DartSnapshotAnalyzer.java](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java) 和 [DartVersionProfile.java](../src/main/java/ghidart/snapshot/DartVersionProfile.java) 的做法是一套**封闭格式族矩阵 + 全链路刚性校验 + 语义摘要裁决**：

1. **公共信封嗅探**：`DartSnapshotHeader.inspect` 先读跨版本一致的外壳——魔数 `0xdcdcf5f5`、流总长、`aotKind`（2 或 3）、32 字符 `snapshotHash` 和 `featureFlags`。是不是 `arm64`、有没有开指针压缩，直接从样本自己的 `featureFlags` 里读，不靠版本号猜。
2. **25 个声明式 Profile 与候选排序**：把 2.10–3.14.2 之间实际演化的格式差异（三代 cluster 标签编码 `CID_INT32` / `CID_SHIFT_1` / `OBJECT_HEADER`、头部计数字段数 4/5/6、Fill 引用编码、CID 表、三种 Code 封装 `BARE_OFFSETS` / `INSTRUCTIONS_TABLE` / `MERGED_TABLE`、以及各类对象引用与标量布局）收敛为 25 个 `DartVersionProfile`。生成候选列表时按 `aotKind` 过滤并套用当前样本实际的指针压缩位；**如果 `snapshotHash` 命中已知表，只把它排到候选首位当加速提示，绝不当合法性证明**。
3. **全链路硬校验**：每个候选必须一口气跑通整条校验链：分离布局下 Isolate 的 `numBaseObjects == vm.numObjects`；Alloc 分配的 `refId` 总数精确等于头部 `numObjects`；Fill 期间利用格式自身冗余字段互校（如 Alloc 与 Fill 两处数组长度必须一致）；Roots 读完后游标必须精确落到 `s.remaining() == 0` 且 `object_store.global_object_pool` 的 CID 确为 `ObjectPool`；指令表所有 PC 必须 4 字节对齐且落在已映射可执行内存，有效 `Code` 对象数等于 `table.length - table.firstEntryWithCode`，算出的 `normal`/`unchecked`/`monomorphic`/`exception` 入口全落在所属载荷内。
4. **未知 Hash 下的语义一致性裁决（`interpretation()`）**：首位 hash-hint 候选全套通过可直接返回；但面对**未知 hash**（或 hint 失败），绝不在第一个跑到 EOF 的候选上停下，而是跑完所有兼容候选，把每个成功候选产出的完整语义事实——全部对象、指令表、`CodeUnit`、以及依赖布局算出的 `typeClassId` 和 `fieldStorage`（仅排除版本名等元数据）——序列化算 SHA-256 摘要。多个候选产出**完全一致的语义摘要**就放心采用；哪怕只有两个候选都能读到流末尾却解出了不同的对象或字段布局，直接抛 `ambiguous AOT layouts` 拒绝发布！
5. **按阶段倒序报错**：全员失败时，按推进深度 `Roots (3) > Fill (2) > Alloc (1) > Header (0)` 分组上报最深的那条失败原因，排查新 SDK 时一眼定位卡在哪个 cluster。

说实在话，这套启发式也不是什么凭空推演未知二进制的魔法：面对未知 hash、小版本微调、混淆和 Roots 局部漂移很稳；但如果未来 Dart SDK 在 Alloc/Fill 内部新增了从未见过的对象类型或改动核心 cluster 宽度，还是得补一行 Profile 定义——只是在这之前，后面的降级链已经把底兜住了。

### 3. Shorebird 实战踩坑与延迟加载单元

拿真实 App 里的 **Shorebird** `libapp.so`（含分离布局和 Dart 3.13.7 合并布局）跑这套解析器时，出现了一个很有意思的现象：**Alloc 和 Fill 全过了，偏偏全死在最后的 Roots**——有的报 `global_object_pool root does not identify an ObjectPool`，有的报 `unconsumed root data: 1 bytes`。

扒开流一看，Shorebird 魔改引擎在 Roots 里动了三处地方：第一，在 `ProgramSerializationRoots` 里增删了 VM Stub，固定下标一读，后面的 API 句柄和 `global_object_pool` 全线漂移；第二，观测到的两类 Dart 3.13.7 合并版 Shorebird 样本（不管 Stub 数变没变），分发表末尾都多出一个 `0x80`（VLE 编码的 0）；第三，自定义引擎还可能增删 `symbol.*` 预定义符号。

在 [DartClusterParser.java](../src/main/java/ghidart/snapshot/DartClusterParser.java) 和 [DartEngineStubs.java](../src/main/java/ghidart/snapshot/DartEngineStubs.java) 里，我们靠**结构锚点 + 引擎联动**把这三处干净拆掉了：

- **预定义符号区用 256 个单字符对象锁死终点**：Dart 序列化预定义符号末尾固定跟着 ASCII `0x00..0xFF` 的 256 个单字符对象。`readSymbols` 沿字符串引用读到第一个非字符串对象停下，倒数 256 项逐一校验值等于 `0..255`，前面增删多少符号都不会错位。
- **合并快照 Stub 表用三个已读 API 句柄锁死终点，再用 Fill 锚点复核顺序**：合并快照 Stub 表紧挨着 `true_api_handle`/`false_api_handle`/`null_api_handle`，而 `true_obj`/`false_obj`/`null_obj` 早在前面读出来了。`readMergedStubs` 沿 Code cluster 引用一直读到连续撞上 `(true_obj, false_obj, null_obj)` 三连击，精准切出边界，保住后面的 `global_object_pool` 和分发表。更狠的一条规则是：**就算 Stub 总数碰巧和官方 SDK 一样，也绝不盲信顺序**，必须核对 Fill 阶段独立记进 Code cluster 的 `LazyCompile` 和 `UnknownDartCode` 两个 `refId` 是否落在对应槽位；数量变了或锚点对不上，就老实留作 `stub[0]`、`stub[1]`…。
- **仅当预定义符号真的漂移时，才读同目录 `libflutter.so` 校准**：`DartEngineStubs` 先用 `snapshotHash + "\0"` 精确配对同目录的同架构 `libflutter.so`，再自动识别引擎内的 `StubNames` 表（同时兼容新版 `uint32` 表内偏移 + 紧邻 C 字符串，和旧版的 `R_AARCH64_RELATIVE` 或 `R_X86_64_RELATIVE` 重定位项），验证必含 `JumpToFrame`/`WriteBarrier`/`AllocateArray`/`StackOverflowSharedWithFPURegs` 且以 `UnknownDartCode` 结尾，再过 `LazyCompile`/`UnknownDartCode` 核对才绑定真实 Stub 名。
- **尾部 `0x80` 最小化放行**：只在“合并快照 + 存在分发表 + 恰好剩 1 字节且等于 `0x80`”时跳过，不放过任何其他多余字节。

目前 Shorebird 的真实支持情况很明确：**ARM64 基线 `libapp.so`（分离 VM/Isolate 对，以及标准/变动 Stub 数的 Dart 3.13.7 合并快照）可以完整跑通 L2 解析、对象池、字符串与原生反编译；但热更下发的 `.vmcode` / 解释器补丁包本身暂未解析，也不会自动证明每个 Shorebird 自定义 runtime helper 的调用约定。**

另外对于按需加载的**延迟加载单元**（如 `libapp.so-2.part.so`），[DartLoadingUnits.java](../src/main/java/ghidart/snapshot/DartLoadingUnits.java) 会沿父文件链（默认同目录或通过 **Dart → Settings…** 指定）先重建父引用表、核对程序身份，再通过 `readUnitRoots` 解码延迟 Code 补丁和全局池槽更新（`unitPoolPatches`）。

### 4. L2 失败时的三级降级：绝不盲跳，但也绝不白板

以前遇到过一个 `Int32x4` SIMD 常量在 Fill 阶段报错的样本。遇到不认识的 cluster 绝对不能盲跳——连长度都不知道，跳过只会让后面几万个 `refId` 全错位。所以 L2 拒绝流之后按三级保底：

1. **分离布局先保完好 VM 快照**：`readForPublication` 单独重验 VM 快照，保留独立的 VM 事实（状态标 `PARTIAL`）。
2. **绕过损坏对象流，直读只读区独立 `InstructionsTable`**：Dart 2.16+ 在快照头里另存了 `instructionTableDataOffset`，根本不需要穿过损坏的 Alloc/Fill 流。[DartInstructionsTable.independent](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) 核对四件事：`count - first == header.instructionsTableLen`（扣掉前段 Code 对象被裁掉的纯机器码项）、PC 严格递增且 4 字节对齐、栈映射偏移合法、以及**首个 PC 严格等于 `payloadStart`**（反向锁死 16 还是 32 字节载荷对齐，否则最后一段代码的上界都会算错）。确认多种表布局无冲突后，再由 [DartArm64Entries.normalEntryOffset](../src/main/java/ghidart/analysis/DartArm64Entries.java) 检查 ARM64 入口序列算出真正的主入口。
3. **最后兜底交给零快照依赖的 L1 机器码发现**：[DartFunctionAnalyzer.java](../src/main/java/ghidart/analysis/DartFunctionAnalyzer.java) 不 import 任何 `snapshot` 类。它在限定可执行区内按“已确认入口 / 直接调用目标 > 扫描序言 / 终止指令后候选”的强弱优先级跑 `Discovery.trace`：先吸收外层函数可达的内部帧防止把父函数切碎；遇到间接跳转结合 Ghidra 跳表和 `DartSsaValues.jumpTargets` 解有限目标；单独识别 FFI callback 表防止共享原生桩被当 Dart 函数切坏；共享返回尾段不硬归给任何单一函数；顺手恢复 `noReturn` 属性；并且通过 `ownsUnmodifiedBody` 记下自己建出的函数体与无返回状态，将来 L2/L3 补齐时可以安全替换，却绝不动用户手工改过的函数或局部变量。

---

## 五、环节三：边界协调、对象图存储与全局 `PP/THR` 轻量扫描

解出来的对象和 `CodeUnit` 如果直接乱灌进 Ghidra，马上会出三类事故：多入口函数被切碎、原生 XREF 被几十万条对象引用淹没、假地址污染调试器映射。这一环解决的就是**怎么把元数据干净地落进 Ghidra 数据库**。

### 1. 统一边界发布与多入口合并

L2 和 L3 最终都走 [DartAotAnalyzer.applyBoundaries](../src/main/java/ghidart/importer/DartAotAnalyzer.java)。它把 RVA 加上映像基址，按左闭右开 `[start, end)` 建立物理函数体：同一个 Code 载荷里可能同时有 `normal`、`unchecked`、`monomorphic`、`switchable_miss` 和 `exception` 入口，插件只在主入口建函数，其余入口全部打入口标签而不另建重叠函数——否则从 `unchecked` 入口单独反编译时，前面准备的值全丢了。

遇到已有函数时，`reconcileL1` 负责替换之前未改过的自动 L1 函数体，`relocateLoaderPlaceholder` 处理 Loader 误落在备用入口的占位，一旦检测到用户手工修改过，直接保留旧所有者。只要函数边界发生实质变更，立刻调 `DartValueAnalyzer.invalidate` 撤销旧的 SSA 事实，避免过期结论残留。

### 2. 对象图隔离、命名空间与类布局发布

早期偷懒把快照里的对象间引用（比如“实例引用字符串”、“池引用类”）也做成了原生 XREF，结果在关键字符串上查引用，下面一屏全是 `OTHER:...`，根本找不到真正读它的汇编指令。

现在彻底拆开了：
- **非加载 `OTHER` 空间的对象图**：[DartObjectGraph.java](../src/main/java/ghidart/snapshot/DartObjectGraph.java) 把每个快照作用域的逻辑对象身份放在非加载的 `DartObjects_vm` / `DartObjects_isolate` 块里（每对象 8 字节槽位），跟运行态堆地址和调试器模块映射彻底隔离；对象间关系只写入独立的双向属性索引，供 **Dart Records** 分页浏览，绝不污染原生 XREF。
- **命名空间与原生类结构**：[DartSnapshotSymbols.java](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) 和 [DartNamespaces.java](../src/main/java/ghidart/listing/DartNamespaces.java) 统一把 L2/L3 组织到 `Packages / SDK / App → URI → Class`（缺 URI 归 `UnknownSource`，缺声明归 `Unresolved`）。[DartSnapshotTypes.java](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) 按目标压缩词宽（4 或 8 字节）在 `/Dart/L2` 下为每个用户类建 Ghidra 原生 `StructureDataType`：偏移 0 填 8 字节 `tags` 对象头，沿父类继承链把继承字段也补齐；Tagged 槽故意用 `DartTagged32`/`DartTagged64` 整数 typedef 而非裸指针，因为槽里既可能是 Smi 也可能是带 `+1` 标记或压缩指针，套普通 C 指针反而会骗过反编译器。

### 3. 不反编译全程序，怎么建出全库 `PP` 字符串引用和 `THR` 导航？

大型 Flutter App 不能在导入时全量反编译，但用户导入完第一件事就是搜字符串看 XREF。于是我们做了两套纯 P-code 级别的轻量扫描：

- **全局 `PP` 扫描（[DartPoolReferences.java](../src/main/java/ghidart/analysis/DartPoolReferences.java)）**：在每个已确认不改写 `x27` 的代码载荷内，对直线基本块做轻量原始 P-code 追踪（遇到分支汇合或调用就清空临时寄存器，但能稳稳追踪像 `add x16, x27, #hi; ldr x0, [x16, #lo]` 这种跨指令大偏移拼装）。一旦确认读到了全局对象池的某个槽，立刻做三件事：把指令链接到 `DartObjectGraph` 和 `DartSlotViews`、在真实文件字节位置定义显式长度字符串、并建立**从读取指令指向字符串正文的原生 DATA XREF**。注意这里哪怕槽是 `patchable` 也允许建 XREF（指示初始字符串），至于能不能进反编译变成字面量，留给后面更严的 `DartConstantPool` 裁决。
- **非加载 `PP/THR` 偏移模型（[DartSlotViews.java](../src/main/java/ghidart/listing/DartSlotViews.java)）**：`PP` 和 `THR` 在文件里没有连续内存字节，于是我们在非加载覆盖空间创建未初始化的 `DartSlots_PP` 和 `DartSlots_THR` 块（组织在 `Library::PP` 和 `Library::THR` 下），在访问过的偏移处放一个 1 字节的 [DartSlotDataType.java](../src/main/java/ghidart/datatype/DartSlotDataType.java) 锚点挂槽值说明。这样从任意读写指令跳过去就能反查读写同一偏移的全部代码，同时原位诚实显示 `??`，绝不伪造文件字节。`publishThreadAccesses` 还会按 P-code 识别 `x26 (THR)` 访问；当 L2 和 L3 同时存在时，L2 直接复用全局池模型，不建第二套重复槽位。

---

## 六、环节四：按需调用邻域与物理 ABI / Helper / Runtime 契约恢复

导入建图跑完后，你就可以打开 Decompiler 看任意函数了。但这时函数的形参和返回值大概率还是空的——重活留到了你选中函数并点击 **Dart → Analyze Functions…** 这一步。

### 1. 有界调用邻域：为什么只扩 2 层？

如果函数 A 调了函数 B，而 B 还没有物理原型，Ghidra 反编译 A 时根本不知道 `bl B` 消耗了哪些寄存器、返回了什么。但也不能顺着调用图一路挖穿整个 App。[DartAbiAnalyzer.localCallGraph](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java) 做了个很务实的折中：**从选中的目标函数出发，沿调用图向下扩展最多 2 层、上限 128 个函数、总调度预算 30 秒**，跳过已有签名的函数，按调用依赖自底向上准备，并在 Console 诚实汇报是否触顶。

### 2. 必须在 `DecompilerParameterIdCmd` 之前跑完的三类契约识别

如果直接把原生 `DecompilerParameterIdCmd` 往 Dart 函数上糊，只要函数里调了一个栈溢出检查桩、分配桩或者 `CallToRuntimeStub`，参数推断立刻崩盘——因为这些运行时辅助调用保存/破坏的寄存器、甚至对栈帧的修改，跟普通 Dart 函数完全不一样。

所以在调官方参数识别之前，先按顺序跑三类专用识别器：

1. **元数据补强型 Helper（[DartStubContracts.java](../src/main/java/ghidart/analysis/DartStubContracts.java)）**：不看符号名，只看 `DartObjectGraph` 里经证实的根引用角色和 Type-owned Code 归属——把 Type 拥有的代码标成 `__dart_type_test`；把 `StackOverflowShared*`、`RangeErrorShared*`（含 `noReturn = true`，参数固定 `x0` 长度、`x1` 下标）、`AllocateMintShared*`、`InitStaticField*` 映射成精确契约。一个小细节很有代表性：`InitStaticField` 老 SDK 用 `x0` 传 Field，新 SDK 改成了 `x2`，我们绝不靠 snapshot hash 去赌版本，而是直接看目标 stub 开头那几条直线指令确认实际入参寄存器。
2. **纯机器码识别型 Helper（[DartArm64Helpers.java](../src/main/java/ghidart/analysis/DartArm64Helpers.java)）**：零快照依赖。直接检查被调用桩的真实保存/建帧/运行时调用/结果槽更新/恢复指令序列，以及本地栈检查与写屏障代码生成模式，再由 [DartThreadCalls](../src/main/java/ghidart/analysis/DartThreadCalls.java) 将调用约定写入每个调用者各自的命名空间，这样共用返回尾段的两个函数也能分别保留自己的原型。如果发现某个 helper 会直接改写调用方 `FP (x29)` 下的某个栈槽（`frameEffect`），立刻给目标挂上 `dart_caller_frame_effect` 动态 `callfixup`——反编译时保留原 `CALL`，紧接着发射 `x29 + slot`、`dart_frame_slot_after_call` 和一次 `STORE`，精准地只让那一个栈槽失效，不伪造值也不破坏其他局部变量。
3. **C++ `RuntimeEntry` 与 `NativeCallInstr`（[DartRuntimeCalls.java](../src/main/java/ghidart/analysis/DartRuntimeCalls.java)）**：用小型仿射求值器在原始 P-code 上证实 `NativeArguments` 四个字段写入、`x5` 间接目标和 `sp/x15` 栈切换，在栈上显式建立栈对象防止 Ghidra 的溢出启发式把字段优化删掉，写上 `__dart_runtime_entry` 调用点覆盖。随后触发 [DartPcodeInjectLibrary.RuntimeStub](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java)：不手写脆弱的 SDK 微码，而是把已验证直线 `RuntimeStub` 本体解码出来的官方 P-code（去掉最后一条 `RET`）搬过来，把里面的 `unique` 临时 varnode 重映射到私有 `uniqueBase`（容量 `1 << 16`，防冲突）内联进已准备好的调用点；未准备好的调用点自动退回普通 `CALL`（依赖官方递归守卫防止死循环）。`NativeCallInstr` 包装调用则单独绑定 `__dart_native_entry`，直接把 `x15` 当指针入参让反编译器自然看见栈顶写入。

### 3. 原生参数恢复、返回路径补充与纯 L1 内存形状

上述调用点全部打理妥当后，才真正调用 Ghidra 原生的 `DecompilerParameterIdCmd` 沿调用图自底向上恢复实际形参；接着 `DartAbiAnalyzer` 再做一遍有界的返回路径补充，处理恒定返回 `NULL_REG` 或透传调用结果等情况（遇歧义路径直接放弃）。

如果你手里连快照和 `b4a.json` 都没有，纯靠 L1 分析，还可以勾选可选的 [DartMemoryShapes.java](../src/main/java/ghidart/analysis/DartMemoryShapes.java)：在参数已由物理 ABI 恢复的前提下，借助 Ghidra 的 `FillOutStructureHelper` 从单一参数上收集观察到的字节偏移生成临时结构体。每次重跑 ABI 前它会按记录自动撤回自己生成的结构；而只要用户手工改过一次生成结构，插件立刻把它升级为 `USER_DEFINED` 永久保护起来。

---

## 七、环节五：SSA 符号求值、跨函数对象流与反编译器回写

到这一步，我们手里终于同时握住了两样东西：语义准确的 `HighFunction` SSA 图，和前面落库的快照类布局/池槽/分发表。这一环把两者真正焊在一起，跑完最后一公里闭环。

继续用 [tests/fixtures/main.dart](../tests/fixtures/main.dart) 里的三个函数走一遍全程：

```dart
class Frozen {
  final Object text;
  const Frozen(this.text);
  Object readSelf() => text;
}

Frozen make(bool flag) => flag ? const Frozen('first') : const Frozen('second');
Object use(bool flag) => make(flag).text;
```

### 1. SSA 符号求值器：同时解决分发表间接调用与二级 `THR` 槽

[DartSsaValues.java](../src/main/java/ghidart/analysis/DartSsaValues.java) 是一个不读文件内存、不改程序的轻量 SSA 求值器（单函数里同一个求值引擎既给 L1 解跳表，也给值分析追踪来源）。它把基址区分为 `PP:<来源>`、`GDT`、`THR`、`THR_TABLE:<off>`、`ARG:<slot>` 和 `LOCAL:<入口:偏移>`，多分支汇合最多保留 8 个常量候选（`ALTERNATIVES = 8`），超出直接放弃，绝不放任组合爆炸。

当它看到一条从 `GDT (x21)` 偏移加载的指令时，会按 ARM64 `DispatchTable::kOriginElement = 4096` 把偏移换算成序列化分发表槽位 `4096 + offset / 8`，再交给 [DartDispatchTable.java](../src/main/java/ghidart/snapshot/DartDispatchTable.java) 查询静态目标。这里有一个容易踩的大坑：**不同加载单元的同号分派槽可能指向不同函数**，所以 `DartDispatchTable` 会先沿调用方所在函数查到它所属 Code 的快照作用域，只在作用域唯一且目标函数已存在、无冲突时才返回目标，由 [DartValueAnalyzer.java](../src/main/java/ghidart/analysis/DartValueAnalyzer.java) 建立调用引用。

同理，当它看到先从 `THR + off1` 读出一张表指针、再按 `off2` 读写表项的两级访问时，会通过 `DartSlotViews.indirectSlot` 在 `Library::THR::pointer_<off1>` 下生成共享锚点，把所有读写同一线程表槽的指令用原生 XREF 串起来。

### 2. 常量池字符串闭环：`greet` 为什么变成字面量，又什么时候故意不给？

对开头的 `greet` 运行 **Analyze Functions…** 时，之前埋在 `.slaspec` 里的 `dart_pool_value` 触发 [DartConstantPool.java](../src/main/java/ghidart/analysis/DartConstantPool.java) 的 `evidence` 检查，必须连过四关：
1. 该指令只绑定到唯一一个经证实的池槽；
2. 槽位类型是 `TAGGED`，且快照属性位证实它不是运行时可改写的 `patchable` 槽（`DartObjectGraph.stableTagged`）；
3. 链接到唯一一段已加载、已初始化、非人造的真实文件字节；
4. 通过 `literalProblem` 检查：**不能含内嵌 `\0`，也不能含无法编码成合法 UTF-8 的孤立 UTF-16 代理码元（unpaired surrogate）**。原因很实在：Ghidra 原生 `CPOOL` 无论数据源是什么，最终统一按 NUL 结尾 UTF-8 打印，内嵌 `\0` 会被硬生生截断，孤立代理码元会被替换字符静默吃掉原字节。

四关全过，`PoolValue` 才发射 `CPOOLREF`，`DartConstantPool.getRecord` 返回 `DartStringRef`（兼容反编译器 `RuleTransformCpool` 二次带 `STRING_LITERAL` tag 的查询，绝不把它冒充成指向文件字节的 `char*`）。最终 `greet` 在原生 Decompiler 里直接长成这样：

```c
DartStringRef greet(uint param_1)
{
  DartStringRef DVar1;
  if ((param_1 >> 4 & 1) == 0) {
    DVar1 = "你好 Dart";
  }
  else {
    DVar1 = "Hello Dart";
  }
  return DVar1;
}
```

对照源码也能看出开头那个 `tbnz w1, #4` 的玄机：在这份代码里 `bit 4 == 0` 才对应 `flag == true`，如果顺手按 C 语言“非零即真”去读，正好把两条分支看反。

那道 `literalProblem` 卡关也在真实样本上立过功：一份 macOS Dart 3.11.5 样本里，指令 `00f61e44` 通过 L2 和 L3 都能精确对上池偏移 `0xa51d8` 和字符地址 `0274ba20`，XREF 也在，伪代码却故意保留内存读取。用 **Print Diagnostics… → Pool evidence** 一查，原文里含孤立 UTF-16 代理码元。保留字符 XREF 供人核对、反编译器不动原字节，才是严谨的静态分析。

### 3. 跨函数对象传播闭环：`make` → `use`，以及为什么 `Frozen.readSelf` 不能乱认

再看 `make` 和 `use` 的汇编：

```asm
// make: 除了池偏移加了 0x10，跟 greet 一模一样
117070  tbnz  w1, #4, 0x11707c
117074  ldr   x0, [x27, #0x5848]
117078  b     0x117080
11707c  ldr   x0, [x27, #0x5850]
117080  ret

// use
1170d8  bl    0x117070         // make（直接沿用了 use 自己的 x1，调用前没给 x1 赋值）
1170dc  ldur  w1, [x0, #7]     // x0 带 +1 堆对象标记，7 + 1 = 8 命中 Frozen.text
1170e0  add   x1, x1, x28, lsl #32   // HBS 拼回 64 位压缩指针
1170e4  mov   x0, x1
```

在 `use` 上跑 **Analyze Functions…** 时，[DartValueAnalyzer.java](../src/main/java/ghidart/analysis/DartValueAnalyzer.java) 先给附近邻域里的 `make` 生成轻量返回摘要（`SUMMARY`），记下其返回值来源表达式和当时的物理契约指纹 `contract`（后续调用方只有在原型契约一致时才允许代入实参表达式）；然后对目标函数 `use` 做完整分析（`FULL`），采集 `Use`、`ValueFlow`、`CallInput`、`ReturnValue` 并交给 [DartObjectUses.java](../src/main/java/ghidart/analysis/DartObjectUses.java) 做对象传播。

`DartObjectUses` 只认三类可证种子：
- 稳定池槽里的常量实例（`make` 两条分支各取一个 `Frozen` 常量实例，汇合后 CID 一致，于是证明 `make` 返回 `Frozen`）；
- Class 分配 stub 的返回值；
- 经过 `receiverStorage` 严格核验的方法接收者。

种子在 SSA 里只沿着副本、常量偏移算术、全分支一致的汇合点，以及同一基本块内中间无潜在内存改写的写读转发（store-to-load forwarding）传播。对读出的 4 字节压缩指针（`ldur w1`），在未看到 `HBS << 32` 解压前坚决保持整数，绝不伪造堆地址。

最后由 [DartTypeContracts.java](../src/main/java/ghidart/analysis/DartTypeContracts.java) 把单一、全宽、带 `+1` 标记的对象类包装成 Ghidra 原生 shifted pointer（`PointerTypedef` 抵消 `kHeapObjectTag = 1`）写回原型并刷新反编译——重跑前会先调 `restore` 和 `DartFunctionFacts.invalidate` 原子撤回上次插件自动写上的类型和名字，避免旧误判滚雪球，同时绝不覆盖用户手改。于是 `use` 在原生反编译器里闭合为：

```c
object_Frozen = make(param_1);
return (ulong)ADJ(object_Frozen)->text_8 + (HBS << 0x20);
```

如果把“纯 L2”和“叠加上 `b4a.json`”的结果放一块对比，`ADJ(object_Frozen)->text_8` 两边一模一样，区别只出现在函数开头的栈溢出检查：纯 L2 写 `thr_offset_48 = *(undefined1 **)(THR + 0x48)`，加上 `b4a.json` 后顺手变成了 `thr_stack_limit_48`。

而 `receiverStorage` 之所以写得那么苛刻，是被同一个样例里的 `Frozen.readSelf()` 教做人的。在 `0x117084` 这个同名入口里，汇编读的是 `[x0, #0x1f]`——可整个 `Frozen` 实例加起来才 `0xc` 字节！跟进去才发现 `0x117084` 是个包装入口，它里面调的 `0xec54c` 才是读 `[x1, #7]` 的本体，而 `0xec54c` 上竟然挂了整整 8 个不同方法的声明（多个简单 getter 共用一段机器码）。

因此 `receiverStorage` 坚决不按符号名认 `this`，而是要求：共享 Code 归属必须无歧义；剔除 `x4 (ARGS)` 后物理位置形参数量必须精确匹配声明；寄存器传参时 `this` 必须是完整 8 字节 `x1`（绝不把 `w1` 强行提升成对象）；纯栈传参时逻辑参数倒序压栈、`this` 必须在最高槽 `(required - 1) * 8`，一旦带可选参数，栈槽随运行时参数个数滑动，直接放弃推断。回归测试 [VerifyExportObjects.java](../tests/headless/VerifyExportObjects.java) 也把正反用例绑在一起：既验 `use` 必须还原出 `Frozen.text`，也验包装入口绝不能被误推接收者。

---

## 八、环节六：呈现分层与脚本 / MCP 统一出口

最后一步是把所有结果送到用户和自动化工具面前，核心原则只有一条：**不让展示文本污染反编译器，不让两套出口说出两种结论。**

- **Listing 专属列（[DartViewsPlugin.java](../src/main/java/ghidart/listing/DartViewsPlugin.java) + [B4aAnnotationFieldFactory.java](../src/main/java/ghidart/listing/B4aAnnotationFieldFactory.java)）**：池槽说明和导入的 `b4a` 文本 IL 全部放进 Listing 独立的 **Dart Analysis** 字段里，而不是写成 Ghidra 普通注释——这样打开反编译窗口时，伪代码干干净净，不会被几百行汇编级文本注释塞满。
- **分页对象浏览器（[DartObjectProvider.java](../src/main/java/ghidart/listing/DartObjectProvider.java)）**：**Dart → Browse Dart Records** 只读取已落库的事实，浏览时绝不后台触发反编译，并且对对象关系按页加载，防止一个被引用几万次的共享对象拖死界面。
- **脚本与 MCP 统一接口（[DartProgramFacts.java](../src/main/java/ghidart/snapshot/DartProgramFacts.java)）**：脚本或 AI/MCP 可以直接调 `DartProgramFacts.inspect(program, address, offset, limit)`，拿到的 `callInputs`、`valueFlows`、`sourceFacts`、`callTargets`、`returnValues`、`poolValues`、`referenceValues` 和 `Index.dispatchTarget` 跟界面看到的是同一份数据库记录，不另起第二套对象库。

---

## 九、实测范围、已知短板与上手

按老规矩，实测到哪就说到哪：

- **现状与环境**：项目仍处**实验阶段**，专注 **ARM64** 的 ELF（Android）和 Mach-O（iOS / macOS），基线环境 **Ghidra 12.2 PUBLIC**（从源码构建需 Java 25）。
- **已验证的数据**：
  - 发布基线 **Dart 3.14.2**，实测普通与混淆 ARM64 ELF 快照、SIMD 常量及未知 `snapshot_hash`；
  - 历史回归覆盖 **21 个选定 Dart 版本的 42 份 ELF 样本**，另验证过 2 份历史 Mach-O 样本（3.14.2 Mach-O 本轮未新增实测）；
  - L2/L3 交叉核对在 Android 3.13.3、Android 3.9.2、macOS 3.11.5 三份真实样本上分别比对了 153,994、166,357 和 395,259 处 `PP` 读取（合计超 71 万处指令地址与池偏移）；
  - Shorebird 已在分离布局和两类 Dart 3.13.7 合并布局的基线 `libapp.so` 上通过启动与对象池回归。
- **已知短板**：
  - 选中函数的原生反编译字符串字面量交付仍存在已知缺口（如 3.14.2 抽查中 12 处字符 XREF 全部命中，字面量交付为 11/12）；
  - 异常处理入口由 VM 直接分派，主入口控制流往往没有普通分支通向它，伪代码里看不到异常块时需从 **Analysis Status** 查入口地址跳回 Listing 看；
  - 运行态信息（`THR` 实时值、动态堆对象、Shorebird 热更补丁包本身）仍需配合调试器或动态手段。

### 快速上手

项目地址：<https://github.com/yzctzl/ghidart>

1. 从 Releases 下载对应 Ghidra 版本的 ZIP，在 Ghidra 中通过 **File → Install Extensions** 安装并重启。
2. Android ELF 导入选 **Dart AOT ELF**（遇到自定义或 Shorebird 引擎提示预定义符号漂移时，把同版本、同架构的 `libflutter.so` 放同目录即可）；Mach-O 用原生加载器选 ARM64 slice，手动选语言 `AARCH64:LE:64:dart` 和编译器 `dart`（仅 Dart 2.13 时代 `x23` 堆基址老样本选 `dart-r23`）。
3. 在 CodeBrowser 打开程序，保持 **Dart Program Analysis** 开启（如有匹配的 `b4a.json` 可在 **Dart → Settings…** 指定，没有也没关系）。定位到目标函数打开 Decompiler 后，运行 **Dart → Analyze Functions…** 做按需 ABI 和值流恢复，配合 **Dart → Browse Dart Records** 查对象图与值链。

如果手里有解析报错的版本安装包或者 `libapp.so` 和 `libflutter.so`、魔改引擎样本，或者遇到反编译把参数/字段推歪的案例，欢迎带样本下载链接、复现步骤和 Console 报错来提 Issue，一起把各个环节的边界越补越严实。
