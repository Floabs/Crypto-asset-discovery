"""Repository-level guards for invariants in openspec/project.md that code review alone misses."""
import ast
import os
import subprocess
import sys
import sysconfig

from conftest import ROOT

PKG = os.path.join(ROOT, "pqcinv")


def stdlib_modules():
    """Top-level standard-library module names of the running interpreter (3.8+)."""
    names = set(sys.builtin_module_names)
    if hasattr(sys, "stdlib_module_names"):          # 3.10+
        return names | set(sys.stdlib_module_names)
    for base in {sysconfig.get_paths()["stdlib"], sysconfig.get_paths()["platstdlib"]}:
        for d in (base, os.path.join(base, "lib-dynload")):
            if not os.path.isdir(d):
                continue
            for entry in os.listdir(d):
                if entry in ("site-packages", "dist-packages"):
                    continue
                name = entry.split(".")[0]
                if entry.endswith((".py", ".so")) or os.path.isfile(os.path.join(d, entry, "__init__.py")):
                    names.add(name)
    return names


def imported_modules(source):
    """Top-level names of absolute imports in a Python source string."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


def non_stdlib_imports(paths, allowed=("pqcinv",)):
    # "compression" is standard library since Python 3.14 (PEP 784); ociimage imports it guarded (0013)
    std = stdlib_modules() | set(allowed) | {"compression"}
    bad = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for name in sorted(imported_modules(f.read()) - std):
                bad.append("%s: %s" % (os.path.relpath(path, ROOT), name))
    return bad


def package_files():
    for dirpath, _, files in os.walk(PKG):
        for f in files:
            if f.endswith(".py"):
                yield os.path.join(dirpath, f)


def test_stdlib_detection_is_sane():
    std = stdlib_modules()
    for name in ("os", "json", "ssl", "subprocess", "hashlib", "sqlite3"):
        assert name in std, name
    for name in ("pytest", "requests", "cryptography", "yaml"):
        assert name not in std, name


def test_runtime_imports_are_standard_library_only():
    files = list(package_files())
    assert len(files) > 5
    assert non_stdlib_imports(files) == []


def test_guard_catches_third_party_import(tmp_path):
    p = tmp_path / "bad.py"
    p.write_text("import os\nfrom requests import get\nimport pqcinv.core\n"
                 "def f():\n    import cryptography.x509\n")
    assert sorted(b.split(": ")[1] for b in non_stdlib_imports([str(p)])) == ["cryptography", "requests"]


def test_no_skip_mode_fails_on_skipped_test(tmp_path):
    t = tmp_path / "test_x.py"
    t.write_text("import pytest\n\ndef test_ok():\n    pass\n\n"
                 "@pytest.mark.skip(reason='tool missing')\ndef test_skipped():\n    pass\n")
    conf = os.path.join(ROOT, "tests", "conftest.py")
    (tmp_path / "conftest.py").write_text(open(conf, encoding="utf-8").read())
    env = dict(os.environ, PQC_CI_NO_SKIP="1")
    run = lambda e: subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(t)],
                                   cwd=str(tmp_path), env=e, capture_output=True, text=True, timeout=120)
    r = run(env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "test_x.py::test_skipped: tool missing" in r.stdout
    env.pop("PQC_CI_NO_SKIP")
    assert run(env).returncode == 0
