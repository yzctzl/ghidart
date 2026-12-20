# b4a 数据格式（版本 1）

[English](B4A_INTERFACE.md) · **简体中文**

`b4a.json` 是 `b4a.py` 产出的公共交换文档，供 Ghidra、IDA、Frida 等下游工具共享使用。它同时包含快照事实与可用的分析结果，但不包含原始可执行文件本身。

原生分析器先写出私有的 `.b4a.raw.json`；Python 层补充原始文件身份与段映射、校验文档结构，并以原子方式发布 `b4a.json`，随后清理私有临时文件。完整流程请统一通过 `b4a.py` 运行。

## 文档分区

| 字段 | 含义 |
| --- | --- |
| `format`, `version` | 固定为 `"b4a"` 与 `1`；消费端必须拒绝不支持的版本 |
| `producer` | 生成器名称与可选修订号（允许为 `null`） |
| `dart` | SDK 报告的 Dart 版本字符串 |
| `target` | 目标架构、操作系统、字宽、压缩指针、现有脚本使用的 SDK 寄存器角色、快照兼容哈希与标志位 |
| `image` | 原始文件身份、所选架构切片、内存段映射、四个快照段位置以及辅助代码字节校验 |
| `registers` | SDK 定义的物理寄存器：Dart/原生 SP、FP、LR、THR、PP 与参数描述符寄存器 |
| `codeUnits` | 原始 Code 负载区间与已知入口点，按相同存储区间合并去重 |
| `coverage` | 导出诊断信息与声明分析计数；并非整程序恢复覆盖率 |
| `analysisState` | 运行了分析器时为 `available`，`--no-analysis` 时为 `not_run` |
| `constants` | 来自对应 SDK 的 Class-ID 与标签常量 |
| `classes`, `topClasses` | 内置/用户对象布局、继承关系、对象大小、字段位图、实例/静态字段与可用声明 |
| `functions` | 旧脚本视图：`[entry, size, displayName]`，含额外入口标签与 stub |
| `structures` | Thread 与 ObjectPool 成员：`[byteOffset, name, description]` |
| `operands` | THR/PP 访问观察：`[instruction, operandIndex, structureName, delta]` |
| `analysis` | 声明记录：`[normalEntry, body]`；同一地址出现多条记录属于有意设计 |

所有分区始终存在，但其数据可能按如下规则缺省或部分可用。已有名称和说明属于展示数据，不是待执行指令。原生分析算法不会因该导出格式而改变。

## 地址与身份校验

所有地址字段均使用小写 `0x` 十六进制字符串表示无符号 64 位目标 RVA，而非分析宿主进程指针。所有区间均为左闭右开 `[start, end)`。整数大小与偏移单位均为字节，且大小必须是小于 $2^{53}$ 的精确 JSON 整数。带符号的 FP/局部参数偏移保留原有有符号字节含义。

版本 1 接受小端、零基址的 ELF/Mach-O 快照镜像。`arch` 为 `arm64`、`arm` 或 `x64`；`os` 为 `android`、`ios`、`macos`、`linux` 或 `windows`。这描述的是既有 b4a 组合，不代表任意组合均已支持。PE 与 arm64e 仍不受支持，ARM 仅限 Android ELF。

`target.wordSize` 在 ARM 上为 4，其余为 8。`slotSize` 为压缩对象槽宽度：启用压缩指针时为 4，否则等于 `wordSize`。ObjectPool 槽位与机器栈槽不属于压缩对象槽。`entrySlots` 是 SDK 相对于入口 SP 的最后一个参数槽，并非参数总数。

`target.snapshotHash` 是 32 位快照兼容哈希，不是应用指纹或唯一 SDK commit。`snapshotFlags` 保留实际标志位。`image.sha256` 是原始所选镜像的 64 位 SHA-256：对 ELF 或单架构 Mach-O 是整文件哈希，对 FAT32/FAT64 是精确的对应架构切片字节哈希，而不是重定位后内存或 LIEF 重写二进制的哈希。

`image.preferredBase` 为 `"0x0"`。`fileSize` 为所选镜像字节长度，`sliceOffset` 定位其在原始容器中的偏移。段的 `fileOffset` 相对于所选切片而非外层容器。每个段包含 `rva`、`memorySize`、`fileOffset`、`fileSize` 及三字符权限（如 `r-x`）。段映射互不重叠且按 RVA 排序：ELF 使用非空 `PT_LOAD` 段，Mach-O 排除 `__PAGEZERO`，BSS 不含文件字节。

`image.vmData`、`vmInstructions`、`isolateData`、`isolateInstructions` 是快照符号 RVA，而非首个函数地址。对于合并式 Data/Text 快照，VM 字段为 `null`，isolate 字段指向合并后的数据与代码区。Closure 布局暴露 `contextOffset`，或暴露 `elementsOffset`、`lengthOffset` 与 `lengthShift`（context 位于解码长度的最后一个元素）。`checks` 保存辅助的 `[rva, sixteenBytesAsHex]` 字节观察供既有脚本校验，但这少量字节不能替代导入数据时的原始文件身份核验。

静态位置等于已加载镜像基址加上 RVA。消费端应校验原始段映射与重基址状态，而非从最低内存块猜测。运行时映射必须独立建立，不得对重定位后的运行时数据做哈希来验证原始文件。映射未知或镜像不匹配时，绝不能修改数据库。

## 代码单元与寄存器

每个 code unit 包含 `start`、`end`、`source`、`kind`、`primaryEntry` 与 `entries`。区间直接来自原始 Code 负载元数据并排除对象头，不使用分析器切分的 stub 长度、相邻入口或显示名称。`source` 当前固定为 `snapshot`；`kind` 为 `dart`、`stub`，或在共享 Code 对象意见冲突时为 `unknown`。分类本身不构成调用约定。

`entries` 包含 `{rva, kind}` 记录，`kind` 取值为 `normal`、`monomorphic`、`unchecked` 与 `monomorphic_unchecked`。可选的 `additionalEntries` 使用相同结构，提供 `switchable_miss` 与 `exception` 反汇编种子。同一地址可拥有多个角色。`primaryEntry` 为已知常规入口或 `null`。所有保留入口均位于负载区间内，负载起点本身不足以证明可调用入口。ARM 入口与区间按 4 字节对齐。相同负载区间会合并而不丢失入口角色。

可选的 Code 属主事实作用于常规主入口：`allocationCid` 表示 Class 拥有的分配 stub，`typeTest: true` 表示 Type 拥有的类型检查 stub，`receiver` 包含 `cid`、`required`、`optional` 与 `stackOnly`（`required` 包含 `this`）。当共享 Code 存在冲突时省略这些事实。ghidart 将其与原生 ABI 分析结合，以确定真实的参数与返回存储位置。

Code unit 必须位于文件支撑的可执行映射内。`coverage.codeUnits` 报告已导出区间、被略过的未映射区间、无效入口观察与重叠区间。不同的重叠区间会作为证据保留而非静默截断，消费端必须显式消解或拒绝，不能自动构造重叠函数。不可用或已丢弃的函数体不得编造长度。

单个负载区间可能包含填充字节、数据、额外入口与共享慢路径；它是归属边界，而非现成的 Ghidra 函数体或要求逐字节反汇编的指令。该导出并不证明所有 `.text` 字节或运行时 stub 都已恢复，也不提供异常栈展开/stack-map 语义。带 `scope: "vm"` 的 Code unit 属于独立 VM 镜像，不使用应用全局 PP。

`registers` 包含 `dartSp`、`nativeSp`、`fp`、`lr`、`thread`、`pool` 与 `argumentsDescriptor`。ARM64 使用 `x0..x30/sp`，ARM 使用 `r0..r15`，x64 使用物理寄存器名（x64 下 `lr` 为 `null`）。这些角色来自匹配的 SDK。旧分析观察中的 `fp/lr/sp` 别名指目标架构寄存器，而非 Ghidra 处理器规格中的展示名。

调用约定轮廓、调用破坏规则、原生切换以及 stub 契约均由消费端自行实现。单函数参数观察属于可选证据，不是消费端原生 Dart ABI 实现的前置条件。

## 分析结果与完备性

新版导出包含两个独立于分析器的可选分区：

- `pool` 按未打标（untagged）字节偏移 `offset` 列出应用全局 ObjectPool 槽位。`kind` 为 `tagged`、`immediate` 或 `runtime`。`tagged` 槽位可附带从零开始的 `string` 索引、Code `entry` RVA，或用户类的 `instanceCid`。该 CID 仅描述初始值，ghidart 仅在已证明读取稳定槽位时将其作为类型证据。`stable` 标识 VM 未标记为可修补（patchable）的可快照 tagged 槽位。
- `strings` 保留原始 `content`（包括内嵌 NUL）、`encoding`（`latin1` 或 `utf16le`）以及原始文件镜像中可选的字符 `rva`。

每条 `analysis` 记录均保留既有声明、源码位置、签名、标志、负载/单态入口位置、CID/库及 `analyzed` 标志。已分析的函数体进一步补充恢复出的参数/入参观察、部分标记、栈帧观察、闭包/类型参数观察、IL 与注释。未知签名或类型记为 `null` 而非 `void`；`analyzed=false` 不表示函数无参数。

多个声明可共享同一入口或负载区间。必须完整保留全部记录，不能将该数组压成“后者覆盖前者”的地址字典。`functions` 保存清洗后的旧展示名，原始 Dart 名称请读取声明记录。旧视图中的零长度表示标签或不可用函数体，而非零字节函数；原始存储区间以 `codeUnits` 为准。

IL 记录格式为 `[start, end, kind, text]`。`kind` 属于当前内部枚举，并非跨版本稳定的语义操作码。文本、注释及打印出的 Dart 类型名仅用于展示，严禁将其解析为 ABI、C 类型、交叉引用或替代 P-code。已有字段若标明推断/恢复/部分信息，必须保留该区分，不得把未标记的旧观察升级为已证事实。部分旧版 pool 描述包含分析宿主进程地址或运行时缓存值，它们仅是不透明展示文本，不是持久目标地址或对象身份。

`coverage.declarations` 与 `analyzedDeclarations` 统计所有导出的声明（含别名），而非去重后的 code unit 数量。`available` 仅代表运行过分析，不代表所有函数或参数都已恢复。`--no-analysis` 保留快照/布局数据与 code unit，将状态标为 `not_run` 且所有声明保持未分析。

## 消费端与演进原则

`python scripts/generate_scripts.py output/b4a.json` 可派生 Frida 脚本、IDA 脚本/头文件以及 `script_analysis.jsonl`。后者仅是包含生成 ID 和按函数分组正文/别名的脚本缓存，不承载额外分析事实，也不再冗余拷贝 Thread/ObjectPool 与操作数记录。如需重新生成旧脚本，仍可手动提供历史 `script_data.json`。

ghidart 通过 **Dart b4a Import**（L3）直接读取 `b4a.json`：先校验原始镜像身份与已加载 RVA 字节检查，再应用 Code 边界，最后以流式方式将语义记录发布到分层的库/类命名空间、原始布局与仅限 Listing 的注释中。完整声明与别名保存在真实代码地址的 `ghidart.b4a` 属性中，可通过 **Dart → Browse Dart Records** 查看。L2 与 L3 共享 `Packages / SDK / App → URI path → class` 目录树，来源未知的库归入 `Packages → UnknownSource`，运行时辅助例程与未知属主位于独立根节点。序列化对象身份与池关系维护在私有双向索引中，不污染 Symbol Tree 标签或原生交叉引用，由 **Dart → Browse Dart Records** 与真实代码/数据引用分轨浏览。

`Library::THR` 与 `Library::PP::<scope>::pool_<id>` 提供具名偏移模型，用于字段/槽位浏览和真实访问点的原生交叉引用。仅 b4a 来源的池使用 `PP::Export`；当 L2 具备精确池身份时会直接复用全局池模型。模型覆盖层（overlay）是非加载且未初始化的，其坐标不是运行时地址；原生 XREF 可指向具名模型，但不会指向任意序列化对象身份。描述信息显示在仅限 Listing 的字段中，不构造合成文本/零字节内存镜像。启动时优先读取 L2，L3 补充名称与缺失边界；新版导出可将已证明的全局 PP 访问关联到结构化值及精确的文件支撑字符位置，其类布局与 Code 属主事实也会输入 **Dart Value Uses** 以改善原生反编译。即使快照解码不可用，导出文件也可独立工作；任意顺序手动导入都会保留用户编辑并复用既有函数体。

当前 IL 行仅包含 `[start, end, kind, text]`，尚未包含结构化操作数或完整机器副作用。未来的语义消费端需要显式输入/输出、宽度、内存/控制副作用与版本化操作定义；展示文本不能充当可执行交换格式，机器 P-code 仍是语义基线。

打印类型、IL 与 pool 描述仅作展示证据，不参与 P-code 替换、物理调用契约、字符串地址或宿主指针推断。ghidart 的 ABI 分析保持独立。导入过程事务化执行：保留用户修改、跳过相同生成批次、拒绝变更批次而不覆盖已发布数据。旧 `ImportB4a.java` 脚本已退役。

消费端可流式读取分区或自行构建本地索引，并忽略未知的可选字段。任何不兼容的语义或类型变更都必须升级 `version`，旧消费端须拒绝未知版本。共享快照与分析事实中不应加入特定工具私有的字段；新增事实应进入共享导出器，而非另起一套 Ghidra/IDA 专用导出器。完整发布独立于脚本生成。
