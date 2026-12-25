"""Read-only checkout overview. No SDK download, Gradle invocation or sample analysis."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[4]


def git(*args):
    result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def installation():
    # Hints only. Gradle can also get properties from its launcher or init scripts.
    user = Path(os.environ.get("GRADLE_USER_HOME", Path.home() / ".gradle"))
    for directory in (user, ROOT):
        path = directory / "gradle.properties"
        if path.is_file():
            for line in path.read_text(errors="replace").splitlines():
                key, _, value = line.partition("=")
                if key.strip() == "GHIDRA_INSTALL_DIR" and value.strip():
                    return str(path), value.strip()
    return "environment", os.environ.get("GHIDRA_INSTALL_DIR")


def manifests():
    suites = ("argumentsTest", "dispatchTest", "returnsTest", "corpusTest",
              "regressionTest", "engineTest", "compatibilityTest", "tableTest")
    missing = []
    for suite in suites:
        path = ROOT / "local" / (suite + ".json")
        if not path.is_file():
            missing.append(suite)
            continue
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(items, list) or not items or not all(isinstance(x, str) for x in items):
                raise ValueError("expected non-empty array of strings")
            if suite == "regressionTest":
                if len(items) != 6:
                    raise ValueError("expected image, sidecar and four RVAs")
                items = items[:2]
            found = sum((ROOT / item).is_file() for item in items)
            print(f"  {suite}: {found}/{len(items)} files present")
        except (ValueError, OSError) as error:
            print(f"  {suite}: {error}")
    if missing:
        print("  No default manifest:", ", ".join(missing))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", nargs="?", help="local Git ref for comparison")
    args = parser.parse_args()
    if not (ROOT / "build.gradle").is_file():
        parser.error("Run the copy under this checkout's .agents/skills/")
    print("Checkout:", ROOT)
    if shutil.which("git") and git("rev-parse", "--is-inside-work-tree"):
        print(git("status", "-sb"))
        print(git("log", "-6", "--oneline", "--decorate"))
        base = args.base or git("describe", "--tags", "--abbrev=0", "--match", "[0-9]*", "--match", "v[0-9]*")
        commit = base and git("rev-parse", "--verify", "--end-of-options", base + "^{commit}")
        if commit:
            print(f"Committed diff {base}..HEAD:", git("diff", "--shortstat", commit, "HEAD") or "none")
        elif args.base:
            parser.error("Unknown local ref: " + args.base)
        else:
            print("No reachable tag. Supply a local comparison ref if available.")
        print("Staged:", git("diff", "--cached", "--shortstat") or "none")
        print("Unstaged tracked:", git("diff", "--shortstat") or "none")
    else:
        print("Git history unavailable")
    print("JAVA_HOME:", os.getenv("JAVA_HOME", "unset"), " PATH javac:", shutil.which("javac"))
    source, path = installation()
    print(f"Ghidra hint ({source}):", path or "unset")
    if path:
        for file in ("support/buildExtension.gradle", "support/analyzeHeadless",
                     "Ghidra/Extensions/ghidart/lib/ghidart.jar"):
            print("  ", file, "present" if (ROOT / path / file).is_file() else "not found")
    print("Optional manifests (existence only, no tests run):")
    manifests()


if __name__ == "__main__":
    main()
