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
