"""Invariant 3: the same host state yields the same output, independent of PYTHONHASHSEED and registration order."""
import itertools
import json
import os
import subprocess
import sys

from conftest import ROOT
from pqcinv.core import Inventory

# Raw names that normalise to "RSA" with different primitives (pke vs. signature), as `openssl list` reports them.
RSA_RAW = ["rsaEncryption", "RSA", "RSA-SHA256", "rsa", "ssh-rsa", "RSASSA-PSS"]


def test_algorithm_classification_independent_of_order():
    seen = set()
    for perm in itertools.permutations(RSA_RAW, 4):
        inv = Inventory()
        for raw in perm:
            inv.algo(raw, source="library")
        a = inv.algorithms["RSA"]
        seen.add((frozenset(perm), a["primitive"], a["recommendation"]))
    by_set = {}
    for names, prim, rec in seen:
        by_set.setdefault(names, set()).add((prim, rec))
    assert all(len(v) == 1 for v in by_set.values()), {k: v for k, v in by_set.items() if len(v) > 1}


def test_algorithm_classification_uses_smallest_raw_name():
    inv = Inventory()
    inv.algo("rsa", source="library")          # pke
    inv.algo("RSA-SHA256", source="library")   # signature, sorts before "rsa"
    assert inv.algorithms["RSA"]["primitive"] == "signature"
    assert inv.algorithms["RSA"]["raw_names"] == {"rsa", "RSA-SHA256"}


SNIPPET = r"""
import json, sys
sys.path.insert(0, %r)
from pqcinv.core import Inventory
inv = Inventory()
for raw in set(%r):           # set iteration order depends on PYTHONHASHSEED
    inv.algo(raw, source="library")
print(json.dumps({k: [v["primitive"], v["status"], v["recommendation"]] for k, v in sorted(inv.algorithms.items())}))
"""


def test_algorithm_classification_independent_of_hash_seed():
    code = SNIPPET % (ROOT, RSA_RAW + ["ECDSA", "ecdsa-with-SHA256", "id-ecPublicKey", "DH", "dhKeyAgreement"])
    outs = set()
    for seed in range(12):
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
        outs.add(r.stdout)
    assert len(outs) == 1, outs
    assert json.loads(outs.pop())["RSA"][0] == "pke"     # "RSA" is the smallest raw name
