# ghidart

[English](README.md) | 简体中文

用于分析 ARM64 和 x64 Dart AOT 的 Ghidra 扩展，支持 ELF 和 Mach-O。可以恢复 Dart 函数边界和调用约定、读取快照对象，并在 Ghidra 的 Listing 和原生反编译窗口里追踪类、字段、池值和字符串。已有匹配的 `b4a.json` 时，也可以导入其中的分析结果。

## 安装

从 [Releases](https://github.com/yzctzl/ghidart/releases) 下载 ZIP，使用发布说明指定的 Ghidra 版本。在 **File → Install Extensions** 添加 ZIP，再重启 Ghidra。

从源码构建需要 Ghidra 12.2 PUBLIC、Java 25 和仓库自带的 Gradle Wrapper。

```sh
export JAVA_HOME=/path/to/jdk-25
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew --no-daemon buildExtension
```

安装 `dist/` 下的 ZIP，或者运行 `./gradlew --no-daemon installExtension`，然后重启 Ghidra。

如果 VS Code 在 Java 扩展更新后提示找不到扩展的 `init.gradle`，在命令面板运行
**Java: Clean Java Language Server Workspace**，选择 **Reload and delete**。
这会重建 Java 工程缓存，不会删除源码。必要时再运行 **Java: Reload Projects**。
仅重载窗口可能仍会保留失效的 Gradle 导入设置。

## 分析文件

Android 通常只需 `libapp.so`。如果快照里的预定义符号数量发生变化，插件会尝试从同目录的同架构 `libflutter.so` 读取 Stub 表，核对变化后的根引用。

1. ELF 选择 **Dart AOT ELF**。Mach-O 使用 Ghidra 原生加载器，选择对应架构的切片。ARM64 使用 `AARCH64:LE:64:dart`，x64 使用 `x86:LE:64:dart`，编译器都选 `dart`。对已确认用 x23 作为独立堆基址的 Dart 2.13 时代样本，选 `dart-r23`。ELF 的快照标记经过修改时，可以在原生 ELF 加载器中手动选择 Dart 语言。
2. 在 CodeBrowser 中打开程序，接受 Ghidra 的分析提示，保持 **Dart Program Analysis** 开启。它先读取快照对象和函数范围，再从匹配的 `b4a.json` 补充名称和布局。快照解码失败时仍可使用导出的边界。两者都无法提供边界时，插件先检查独立指令表，再对剩余的 Dart 代码做机器码分析。**Dart Native Stack** 和 **Dart Native References** 单独处理原生函数。在 **Dart → Analysis Status** 和 Console 查看结果。
3. 在函数上打开 Decompiler。需要深入恢复 ABI 和值来源时，使用 **Dart → Analyze Functions…**。没有框选时默认分析当前函数，有框选时分析与范围相交的函数；对话框会显示数量。分析全部函数必须显式选择范围。

**Dart → Analyze Program…** 始终作用于整个程序，不受当前地址选择限制。Dart 任务不再重复出现在 **Analysis → One Shot** 中。后来增加导出数据或需要补齐阶段时，可以重新运行；已有有效结果和用户修改会保留。

### 常用选项和排错

- **Dart → Settings…** 保存程序与函数设置。可指定 `b4a.json`，或为延迟加载单元指定父 AOT 文件。函数设置包括仅恢复 ABI、单函数超时（默认 20 秒）、PP/THR/HBS 命名，以及可选的内存访问形状推断。自动分析与菜单任务共用程序设置。
- **Dart → Browse Dart Records** 与 **Dart Explorer** 提供总览、函数入口、值链、PP/THR、常量实例字段解码、库/类树浏览和原始记录视图。它们只读取已有事实；缺少函数分析时，可用 **Analyze Function…** 补齐。浏览不会启动反编译。
- **Dart → Advanced** 保留仅边界导入、指定代码区域的机器码恢复、单独的 b4a/快照阶段及 Console 诊断。这些用于特殊恢复和排查，不是正常分析前必须逐个运行的步骤。
- Dart 界面通过 Ghidra 原生 CodeBrowser 插件配置加载。若曾被禁用，在 **File → Configure** 启用 **Dart analysis and records** 并保存工具。打开 Dart 程序时添加 Listing 的 **Dart Analysis** 字段。**Advanced → Print Diagnostics…** 可选择向 Console 输出原始记录、函数值使用、池证据或完整字符。已知地址、长度和编码时，可应用 `dart_chars8` 或 `dart_chars16le`，在 **Bytes** 修改原始码元。
- **旧数据库。** 接受语言升级后保存。边界或原型改变后重跑 **Analyze Functions…**；旧分析设置在首次使用时迁移。更换 JSON 代次或快照映射时，应重新导入到新数据库。Dart 2.10–2.18 的数据库若早于入口修正，也应重新导入。
- **大型 b4a 导出。** 临时空间不足时，启动 Ghidra 设置 `-Djava.io.tmpdir=/path/on/disk`。

## 兼容性与验证

**项目仍处于实验阶段，正确性和稳定性只在选定样本上验证过。**

x64 已接入 Dart 托管调用、快照和 b4a 导入，以及直接从对象池加载常量的分析。进入原生运行时的调用和 FFI 回调表目前只有 ARM64 的专门规则。分析 Windows Flutter 应用时，请导入 ELF 格式的 `data/app.so`（目前不支持将 PE 作为 AOT 主目标二进制导入，但支持读取匹配的 PE `flutter_windows.dll` 引擎以对齐 Stub 表）。

ARM64 机器码分析以 Dart 2.10 为目标起点，快照解析覆盖已适配的格式。发布基线为 **Dart 3.14.5**（x64 ELF 实测 3.14.5，ARM64 ELF 实测 Flutter 3.50.4 / Dart 3.14.4；3.14.2–3.14.5 之间无 VM/快照变更），已实测普通、混淆及未知快照 hash 变体，并通过 corpus/dispatch/arguments/returns 语义套件。历史回归覆盖 **21 个选定版本的 42 份 ELF 样本**，此前另有两份 Mach-O 样本通过验证。并非每个 SDK 版本和平台组合都已实测，本轮也未新增 3.14.5 Mach-O 验证。 [各类验收分别能说明什么](doc/GUIDE.zh-CN.md#这几种验收分别能说明什么)。

## 文档

- [Dart AOT 分析的整体流程](doc/ANALYSIS.zh-CN.md)（[English](doc/ANALYSIS.md)）
- [在 Ghidra 中追踪和验收一个函数](doc/GUIDE.zh-CN.md)（[English](doc/GUIDE.md)）
- [快照解码与发布](doc/SNAPSHOT.zh-CN.md)（[English](doc/SNAPSHOT.md)）
- [架构与实现深度解析](doc/ARTICLE.zh-CN.md)（[English](doc/ARTICLE.md)）
- [源码地图](doc/SOURCE-MAP.zh-CN.md)（[English](doc/SOURCE-MAP.md)）
- [b4a 接口约定](doc/B4A_INTERFACE.zh-CN.md)（[English](doc/B4A_INTERFACE.md)）

## 问题反馈

报告 Bug 或请求分析某个二进制时，请附安装包或 AOT 二进制的下载链接、环境、复现步骤和 Console 错误。 [提交 Issue](https://github.com/yzctzl/ghidart/issues/new/choose)。

## 许可证

本项目采用 [GNU Affero General Public License v3.0 only（AGPL-3.0-only）](LICENSE) 协议开源，版权与第三方声明见 [NOTICE](NOTICE)。此前已发布的 `0.5.1` 及更早版本仍保持原 Apache-2.0 许可。
