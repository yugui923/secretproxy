"""Exercise the installed tools in a disposable project without resolving packages."""

import json
import subprocess
import tempfile
from pathlib import Path


def run(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        args, cwd=cwd, text=True, capture_output=True, timeout=60, check=False
    )
    if result.returncode:
        raise RuntimeError(
            f"{args[0]} failed ({result.returncode}): {result.stdout}{result.stderr}"
        )
    return result.stdout.strip()


def check_languages(project: Path) -> None:
    (project / "test_sample.py").write_text(
        "def double(value: int) -> int:\n    return value * 2\n\n"
        "def test_double() -> None:\n    assert double(21) == 42\n"
    )
    run(project, "mypy", "--strict", "test_sample.py")
    run(project, "pytest", "-q", "test_sample.py::test_double")
    (project / "sample.ts").write_text(
        "const double = (x: number): number => x * 2;\nconsole.log(double(21));\n"
    )
    run(
        project,
        "tsc",
        "--strict",
        "--target",
        "es2022",
        "--module",
        "nodenext",
        "--outDir",
        "out",
        "sample.ts",
    )
    for tool, script in [("node", "out/sample.js"), ("tsx", "sample.ts")]:
        if run(project, tool, script) != "42":
            raise RuntimeError(f"{tool} returned the wrong result for {script}")


def check_npm_hooks(project: Path) -> None:
    # Stage a real node_modules tree by hand. `rebuild` operates on that tree;
    # it needs no tarballs, lockfile resolution, package installation or registry.
    name = "unapproved-hook-fixture"
    dependency = project / "node_modules" / name
    dependency.mkdir(parents=True)
    (project / "package.json").write_text(
        json.dumps(
            {
                "name": "private-smoke",
                "version": "1.0.0",
                "private": True,
                "dependencies": {name: "1.0.0"},
            }
        )
    )
    (dependency / "package.json").write_text(
        json.dumps(
            {
                "name": name,
                "version": "1.0.0",
                "scripts": {"postinstall": "touch hook-ran"},
            }
        )
    )
    tree = json.loads(run(project, "npm", "ls", "--offline", "--json", "--depth=0"))
    if tree["dependencies"][name]["version"] != "1.0.0":
        raise RuntimeError("npm did not recognize the synthetic dependency")
    # Do not pass --ignore-scripts or add a fixture policy: test the image's default.
    result = subprocess.run(
        ["npm", "rebuild", "--offline"],
        cwd=project,
        check=False,
        text=True,
        capture_output=True,
        timeout=60,
    )
    if (dependency / "hook-ran").exists():
        raise RuntimeError("npm executed the unapproved dependency postinstall")
    if result.returncode:
        message = result.stdout + result.stderr
        if "ESTRICTALLOWSCRIPTS" not in message or name not in message:
            raise RuntimeError(f"npm rebuild failed for an unrelated reason: {message}")


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        project = Path(directory)
        check_languages(project)
        check_npm_hooks(project)
    print("mypy, pytest, tsc, node and tsx passed; unapproved npm hook did not run")


if __name__ == "__main__":
    main()
