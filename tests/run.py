"""Run the built ZIP in a disposable Ghidra profile. No GUI installation required."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

home, archive, suite, *inputs = sys.argv[1:]
home = Path(home).resolve()
scripts = Path(__file__).resolve().parent / "headless"
work = Path("build/headless", suite).resolve()
work.mkdir(parents=True, exist_ok=True)
props = dict(line.split("=", 1) for line in
             (home / "Ghidra/application.properties").read_text().splitlines() if "=" in line)
version = "ghidra_" + props["application.version"] + "_" + props["application.release.name"]


def runtime_files(jar):
    # Ghidra regenerates dated help indexes even when all Java classes are unchanged.
    with zipfile.ZipFile(jar) as z:
        return {n: z.read(n) for n in z.namelist() if not n.startswith("help/")}


def run(name, binary, checks, auto=False, *, processor=None):
    with Path(binary).open("rb") as stream:
        header = stream.read(20)
    x64 = ((header.startswith(b"\x7fELF") and header[18:20] == b"\x3e\0")
           or header.startswith(bytes.fromhex("cffaedfe07000001")))
    language = (processor or ("x86" if x64 else "AARCH64")) + ":LE:64:dart"
    cmd = [str(home / "support/analyzeHeadless"), str(profile), name,
           "-import", str(binary), "-processor", language, "-cspec", "dart",
           "-scriptPath", str(scripts), "-deleteProject"]
    if not auto:
        cmd.append("-noanalysis")
    for script, _, *args in checks:
        cmd.extend(["-postScript", script + ".java", *args])
    log = work / (name + ".log")
    with log.open("w") as output:
        result = subprocess.run(cmd, env=env, stdout=output, stderr=subprocess.STDOUT)
    text = log.read_text(errors="replace")
    missing = [marker for script, marker, *_ in checks if script + ".java> " + marker not in text]
    if result.returncode or missing or "\nERROR " in text or "AssertionError:" in text:
        print("\n".join(line for line in text.splitlines() if line.startswith("ERROR "))[:1500])
        print(text[-1500:])
        raise SystemExit(f"{log}: exit {result.returncode}, missing {missing}")
    print(name, "passed", flush=True)


with tempfile.TemporaryDirectory(dir=work) as temp:
    profile = Path(temp)
    with zipfile.ZipFile(archive) as package:
        installed = home / "Ghidra/Extensions/ghidart"
        if installed.is_dir():
            for name in package.namelist():
                if name.startswith(("ghidart/data/", "ghidart/lib/")) and not name.endswith(("/", ".zip")):
                    path = home / "Ghidra/Extensions" / name
                    expected = package.read(name)
                    if path.is_file() and name.endswith(".jar"):
                        if runtime_files(path) == runtime_files(io.BytesIO(expected)):
                            continue
                    if not path.is_file() or path.read_bytes() != expected:
                        raise SystemExit(f"Installed {name} differs. Run installExtension first.")
        else:
            package.extractall(profile / "ghidra" / version / "Extensions")
    env = dict(os.environ, JAVA_TOOL_OPTIONS=f'-Dapplication.settingsdir="{profile}" '
               f'-Dapplication.cachedir="{profile}/cache" -Djava.io.tmpdir="{profile}"')
    if suite == "integrationTest":
        # The tests build their own ProgramDB. Import one return instruction per processor.
        seed = profile / "ret.bin"
        seed.write_bytes(bytes.fromhex("c0035fd6"))
        run("arm64", seed, [("VerifyDartTaskFlow", "DART_TASK_FLOW_PASS"),
                            ("VerifyDartObjectChain", "DART_OBJECT_CHAIN_PASS")])
        seed.write_bytes(bytes.fromhex("c3"))
        run("x64", seed, [("VerifyDartX64", "X64_PASS")], processor="x86")
        run("pool-thr", seed, [("VerifyDartPoolAndThr", "POOL_THR_PASS")], processor="x86")
        run("lifecycle", seed, [("VerifyDartLifecycle", "LIFECYCLE_PASS")], processor="x86")
    elif suite == "corpusTest":
        for i, binary in enumerate(inputs):
            print(binary, flush=True)
            run(f"corpus-{i}", binary, [
                ("VerifyDartStartup", "STARTUP_PASS L2", "L2"),
                ("VerifyDartUpgrade", "END_TO_END_UPGRADE_PASS"),
                ("VerifyDartCorpus", "CORPUS_PASS", "dump"),
            ], True)
    elif suite == "argumentsTest":
        for i, binary in enumerate(inputs):
            print(binary, flush=True)
            run(f"arguments-{i}", binary, [("VerifyDartArguments", "ARGUMENTS_PASS")], True)
    elif suite == "dispatchTest":
        for i, binary in enumerate(inputs):
            print(binary, flush=True)
            run(f"dispatch-{i}", binary, [("VerifyDartDispatch", "DISPATCH_PASS")], True)
    elif suite == "returnsTest":
        for i, binary in enumerate(inputs):
            print(binary, flush=True)
            run(f"returns-{i}", binary, [("VerifyDartReturns", "RETURNS_PASS")], True)
    elif suite == "regressionTest":
        binary, sidecar, *entries = inputs
        if {item.split("=")[0] for item in entries} != {"make", "method", "greet", "use"}:
            raise SystemExit("Expected RVAs for make, method, greet and use")
        image = profile / "app.so"
        shutil.copyfile(binary, image)
        meta = profile / "b4a.json"
        meta.write_text("{}")
        run("invalid", image, [("VerifyDartStartup", "STARTUP_PASS L2", "L2")], True)
        shutil.copyfile(sidecar, meta)
        run("combined", image, [("VerifyDartStartup", "STARTUP_PASS L2 + L3", "L2 + L3")], True)
        for mode in ("l2", "l3", "l23", "l32", "partial"):
            run(mode, binary, [("VerifyExportObjects", "OBJECT_PASS " + mode, mode, sidecar, *entries)])

        def facts(mode):
            return sorted(row for row in (work / (mode + ".log")).read_text().splitlines()
                          if "VerifyExportObjects.java> OBJECT_FACT " in row)

        if not facts("l23") or facts("l23") != facts("l32"):
            raise SystemExit("Object uses depend on import order")
    elif suite == "compatibilityTest":
        for i, binary in enumerate(inputs):
            print(binary, flush=True)
            run(f"snapshot-{i}", binary, [("VerifyDartStartup", "STARTUP_PASS L2", "L2")], True)
    elif suite == "tableTest":
        for i, binary in enumerate([*inputs, inputs[0]]):
            stage = "Invalid" if i == len(inputs) else ("Alloc", "Fill", "Roots")[i % 3]
            image = profile / f"table-{i}.so"
            shutil.copyfile(binary, image)
            run(f"table-{i}", image, [("VerifyTableRecovery", "TABLE_PASS " + stage, stage)])
