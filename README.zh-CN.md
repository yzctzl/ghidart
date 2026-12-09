# ghidart

[English](README.md) | 简体中文

用于分析 ARM64 Dart AOT 的 Ghidra 扩展，支持 ELF 和 Mach-O。可以恢复 Dart 函数边界和调用约定、读取快照对象，并在 Ghidra 的 Listing 和原生反编译窗口里追踪类、字段、池值和字符串。已有匹配的 `b4a.json` 时，也可以导入其中的分析结果。

## 安装

从 [Releases](https://github.com/yzctzl/ghidart/releases) 下载 ZIP，使用发布说明指定的 Ghidra 版本。在 **File → Install Extensions** 添加 ZIP，再重启 Ghidra。

从源码构建需要 Ghidra 12.2 PUBLIC、Java 25 和仓库自带的 Gradle Wrapper。

```sh
export JAVA_HOME=/path/to/jdk-25
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew --no-daemon buildExtension
```

安装 `dist/` 下的 ZIP，或者运行 `./gradlew --no-daemon installExtension`，然后重启 Ghidra。

## 分析文件

1. ELF 选择 **Dart AOT ELF**。Mach-O 使用 Ghidra 原生加载器，选择 ARM64 slice、语言 `AARCH64:LE:64:dart` 和编译器 `dart`。对已确认用 x23 作为独立堆基址的 Dart 2.13 时代样本，选 `dart-r23`。ELF 的快照标记经过修改时，可以在原生 ELF 加载器中手动选择 Dart 语言。
2. 在 CodeBrowser 中打开程序，**Dart Startup Analysis** 会在后台开始。它先验证二进制旁边的 `b4a.json`（L3）。找不到导出或验证失败时，改读快照（L2）。快照格式无法识别时，如果能确认 Dart 指令范围，就从这段机器码恢复函数（L1）。结果可在 **Dart → Show Analysis Status** 和 Console 查看。
3. 在函数上打开 Decompiler。用 **Dart → Analyze Current Function** 在后台恢复当前函数的 ABI 和值使用关系。要处理多个函数，选中后运行 **Dart Value Uses**，并包含需要恢复返回值的被调用函数。**Show Analysis Status** 会提示尚未分析的 ABI、未接入普通控制流的异常入口，以及未解析的间接跳转。

也可以从 **Analysis → One Shot** 单独运行某一步。**Dart b4a Import** 可以通过 **b4a.json path** 指定导出。**Dart AOT Objects** 可以读完整的快照对象图，分析单独打包的延迟加载单元时可用 **Parent AOT file** 指定父文件。如果无法确认托管代码区域，手动选中对应范围再运行 **Dart Machine Code Functions**。只需恢复存储和调用约定时用 **Dart ABI**。想自己选择步骤，可以在程序的分析选项里关闭 **Dart Startup Analysis**。

### 常用选项和排错

- **Dart → Show Analysis Status** 显示已保存的结果。如果 Dart 菜单或 Listing 的 **Dart Analysis** 字段没出现，在 **File → Configure** 检查 **Dart fact views** 插件。
- **Value Uses** 会逐个反编译选中的函数，单函数默认超时 20 秒。**Recover ABI before value analysis** 控制是否先恢复 ABI。**Name L2 pool values**、**Name THR values** 和 **Name heap-base expressions** 控制自动命名。缺少类数据时，**Dart ABI → Infer observed memory shapes** 可以展示经参数观测到的成员偏移。
- **检查原始字符。** 已知地址、长度和编码时，可以应用 `dart_chars8` 或 `dart_chars16le`。用 **Dart → Show Characters** 查看内嵌 NUL 和孤立 UTF-16 码元，用 **Bytes** 修改原始 UTF-16 码元。
- **旧数据库。** 接受语言升级后保存程序。函数边界或原型变动后，对相关函数重跑 **Value Uses**。如果 Dart 2.10–2.18 的 ARM64 样本是在入口修正前分析的，或者后来换了 JSON 导出或快照映射，请导入到新数据库。同一份 JSON 可以重跑以升级旧版展示。
- **大型 b4a 导出文件。** 如果临时目录空间不足，启动 Ghidra 时设置 JVM 参数 `-Djava.io.tmpdir=/path/on/disk`，让临时文件写到磁盘。

## 兼容性与验证

**项目仍处于实验阶段，正确性和稳定性只在选定样本上验证过。** ARM64 机器码分析以 Dart 2.10 为目标起点，快照解析覆盖已适配的格式。发布基线为 **Dart 3.14.2**，已实测普通与混淆的 ARM64 ELF 快照、SIMD 常量及未知快照 hash。历史回归覆盖 **21 个选定版本的 42 份 ELF 样本**，此前另有两份 Mach-O 样本通过验证。原生反编译抽查仍保留已知的字符串字面量交付缺口。并非每个 SDK 版本和平台组合都已实测，本轮也未新增 3.14.2 Mach-O 验证。 [各类验收分别能说明什么](doc/GUIDE.zh-CN.md#这几种验收分别能说明什么)。

## 文档

- [Dart AOT 分析的整体流程](doc/ANALYSIS.zh-CN.md)
- [在 Ghidra 中追踪和验收一个函数](doc/GUIDE.zh-CN.md)
- [快照解码与发布](doc/SNAPSHOT.zh-CN.md)
- [源码地图](doc/SOURCE-MAP.zh-CN.md)
- [b4a 接口](B4A_INTERFACE.md) · 英文

## 问题反馈

报告 Bug 或请求分析某个二进制时，请附安装包或 AOT 二进制的下载链接、环境、复现步骤和 Console 错误。 [提交 Issue](https://github.com/yzctzl/ghidart/issues/new/choose)。

[许可证](LICENSE)
