"""Validate CBOM files strictly against the CycloneDX 1.6 JSON schema (runs on the host / CI runner).

Needs: pip install "cyclonedx-python-lib[json-validation]"
Usage: validate_cbom.py FILE [FILE ...]
"""
import sys

try:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
except ImportError:
    sys.exit('missing dependency: pip install "cyclonedx-python-lib[json-validation]"')

validator = JsonStrictValidator(SchemaVersion.V1_6)
bad = 0
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as f:
        err = validator.validate_str(f.read())
    if err:
        bad += 1
        print("FAIL %s: %s" % (path, str(err)[:2000]))
    else:
        print("PASS %s: valid CycloneDX 1.6 (strict)" % path)
sys.exit(1 if bad else 0)
