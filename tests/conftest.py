import os
import shutil
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def need(*tools):
    missing = [t for t in tools if not shutil.which(t)]
    return pytest.mark.skipif(bool(missing), reason="missing tools: %s" % ", ".join(missing))


@pytest.fixture
def ctx(tmp_path):
    from pqcinv.core import Context
    c = Context(str(tmp_path / "out"), roots=None, probe_network=False)
    yield c
    c.cleanup()


# CI sets PQC_CI_NO_SKIP=1: a skipped test means an optional tool or library is missing on the
# runner, so a check silently did not run (the CBOM schema test did exactly that before 0004).
def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("PQC_CI_NO_SKIP") != "1":
        return
    rep = session.config.pluginmanager.get_plugin("terminalreporter")
    skipped = rep.stats.get("skipped", []) if rep else []
    if skipped:
        if rep:
            rep.ensure_newline()
            rep.write_sep("=", "PQC_CI_NO_SKIP=1: %d test(s) skipped, failing the run" % len(skipped), red=True)
            for r in skipped:
                reason = r.longrepr[2] if isinstance(r.longrepr, tuple) else str(r.longrepr)
                if reason.startswith("Skipped: "):
                    reason = reason[len("Skipped: "):]
                rep.write_line("  %s: %s" % (r.nodeid, reason), red=True)
        session.exitstatus = 1
