The ARM64 and x64 language definitions in languages/ select the Dart processor
and compiler specifications. The .slaspec files extend the instruction sources
from the selected Ghidra installation. Gradle compiles them during the build.

Edit the base .cspec files for the managed ABI and gradle/compiler-specs.gradle
for fixed VM helper conventions. The generated -managed and -r23 files are
loaded when the decompiler opens a program.
