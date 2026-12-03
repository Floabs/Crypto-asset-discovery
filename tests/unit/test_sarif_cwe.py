"""Change 0015-sarif-cwe-taxonomy: CWE taxonomy (run.taxonomies) for the SARIF rules."""
import json
import re

from pqcinv import sarif
from test_i18n import _ctx
from test_sarif_html import END, hostile_ctx, results, validate

# Rules without a weakness of their own: embedded symmetric crypto/hashes (P4, informational: AES-256 or SHA-256
# implemented inside a binary is not a weakness) and the fallback rule.
NO_CWE = {"pqc/embedded-symmetric-crypto", sarif.OTHER}


def run_of(log):
    return log["runs"][0]


def test_every_rule_but_the_listed_exceptions_maps_to_a_known_cwe():
    ids = {rid for rid, _, _ in sarif.SARIF_RULES}
    assert set(sarif.RULE_CWES) <= ids, "RULE_CWES has ids that are no rule: %r" % (set(sarif.RULE_CWES) - ids)
    unmapped = ids - set(sarif.RULE_CWES) - NO_CWE
    assert not unmapped, "SARIF rules without CWE mapping (add to sarif.RULE_CWES or NO_CWE): %r" % sorted(unmapped)
    for rid, cwes in sarif.RULE_CWES.items():
        assert cwes and len(cwes) == len(set(cwes)), rid
        for c in cwes:
            assert re.fullmatch(r"[1-9][0-9]*", c) and c in sarif.CWE_NAMES, (rid, c)
    assert set(sarif.CWE_NAMES) == {c for cwes in sarif.RULE_CWES.values() for c in cwes}   # no stale names


def test_rule_ids_unchanged_by_taxonomy():
    # the rule ids of 0007 are the contract with code-scanning dashboards; the taxonomy adds, never renames
    assert [r[0] for r in sarif.SARIF_RULES][:4] == ["pqc/world-readable-private-key", "pqc/broken-algorithm-in-use",
                                                      "pqc/classical-kex-exposed",
                                                      "pqc/unencrypted-service-exposed"]


def test_taxonomy_holds_exactly_the_referenced_cwes_and_validates():
    for lang in ("de", "en"):
        log = sarif.build_sarif(_ctx(lang), end=END)
        validate(log)
        run = run_of(log)
        (tax,) = run["taxonomies"]
        assert tax["name"] == "CWE" and tax["organization"] == "MITRE" and tax["version"] == sarif.CWE_VERSION
        assert run["tool"]["driver"]["supportedTaxonomies"] == [{"name": "CWE", "index": 0}]
        used = {c for rule in run["tool"]["driver"]["rules"] for c in sarif.RULE_CWES.get(rule["id"], ())}
        assert [t["id"] for t in tax["taxa"]] == sorted(used, key=int) and used
        for t in tax["taxa"]:
            assert t["name"] == "CWE-" + t["id"] and t["shortDescription"]["text"] == sarif.CWE_NAMES[t["id"]]
            assert t["helpUri"] == "https://cwe.mitre.org/data/definitions/%s.html" % t["id"]


def test_rule_relationships_point_at_their_taxa():
    run = run_of(sarif.build_sarif(_ctx("de"), end=END))
    taxa = run["taxonomies"][0]["taxa"]
    for rule in run["tool"]["driver"]["rules"]:
        cwes = sarif.RULE_CWES.get(rule["id"], ())
        rels = rule.get("relationships", [])
        assert [r["target"]["id"] for r in rels] == list(cwes)
        for r in rels:
            assert r["target"]["toolComponent"] == {"name": "CWE", "index": 0} and r["kinds"] == ["relevant"]
            assert taxa[r["target"]["index"]]["id"] == r["target"]["id"]
        tags = [x for x in rule["properties"]["tags"] if x.startswith("external/cwe/")]
        assert tags == ["external/cwe/cwe-%s" % c for c in cwes]


def test_world_readable_key_is_cwe_732():
    run = run_of(sarif.build_sarif(_ctx("de"), end=END))
    (rule,) = [r for r in run["tool"]["driver"]["rules"] if r["id"] == "pqc/world-readable-private-key"]
    assert [r["target"]["id"] for r in rule["relationships"]] == ["732"]
    assert "external/cwe/cwe-732" in rule["properties"]["tags"]


def test_taxonomy_is_language_neutral():
    de = run_of(sarif.build_sarif(_ctx("de"), end=END))
    en = run_of(sarif.build_sarif(_ctx("en"), end=END))
    assert de["taxonomies"] == en["taxonomies"]
    assert [r.get("relationships") for r in de["tool"]["driver"]["rules"]] == \
        [r.get("relationships") for r in en["tool"]["driver"]["rules"]]


def test_no_taxonomy_without_results_or_without_mapped_rules():
    ctx = _ctx("de")
    ctx.inv.assets.clear()
    log = sarif.build_sarif(ctx, end=END)
    validate(log)
    assert "taxonomies" not in run_of(log) and "supportedTaxonomies" not in run_of(log)["tool"]["driver"]
    ctx = _ctx("de")
    for a in ctx.inv.assets:                       # only findings whose rule has no CWE
        if a.get("priority"):
            a["priority_reason"] = "unbekannter Grund"
    log = sarif.build_sarif(ctx, end=END)
    validate(log)
    assert results(log) and "taxonomies" not in run_of(log)
    assert all("relationships" not in r for r in run_of(log)["tool"]["driver"]["rules"])


def test_hostile_inventory_with_taxonomy_validates():
    log = sarif.build_sarif(hostile_ctx(), end=END)
    validate(log)
    assert json.dumps(log).count('"name": "CWE"') >= 2      # taxonomy + at least one relationship
