# Test fixtures

- `sarif-schema-2.1.0.json`: the official JSON schema of SARIF 2.1.0 (OASIS Standard, errata 01),
  `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`, copied unchanged
  from the OASIS SARIF TC repository (`oasis-tcs/sarif-spec`, `sarif-2.1/schema/sarif-schema-2.1.0.json`).
  SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`, pinned in
  `tests/unit/test_sarif_html.py`. Used only by tests to validate `findings.sarif`; never loaded at runtime.
  Copyright OASIS Open, distributed under the OASIS IPR Policy.
