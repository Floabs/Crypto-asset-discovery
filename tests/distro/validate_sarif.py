"""Validate SARIF files against the official SARIF 2.1.0 JSON schema (runs on the host / CI runner).

Schema: tests/fixtures/sarif-schema-2.1.0.json (OASIS, errata 01). Needs: pip install jsonschema
(pulled in by tests/requirements-unit.txt).
Usage: validate_sarif.py FILE [FILE ...]
"""
import json
import os
import sys

try:
    import jsonschema
except ImportError:
    sys.exit("missing dependency: pip install jsonschema")

SCHEMA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fixtures", "sarif-schema-2.1.0.json")
with open(SCHEMA, encoding="utf-8") as f:
    validator = jsonschema.Draft4Validator(json.load(f), format_checker=jsonschema.Draft4Validator.FORMAT_CHECKER)

bad = 0
if not sys.argv[1:]:
    sys.exit("FAIL no SARIF file given")
for path in sys.argv[1:]:
    if not os.path.isfile(path):
        bad += 1
        print("FAIL %s: missing" % path)
        continue
    with open(path, encoding="utf-8") as f:
        errors = list(validator.iter_errors(json.load(f)))
    if errors:
        bad += 1
        for e in errors[:10]:
            print("FAIL %s: %s: %s" % (path, "/".join(map(str, e.path)), e.message[:300]))
    else:
        print("PASS %s: valid SARIF 2.1.0" % path)
sys.exit(1 if bad else 0)
