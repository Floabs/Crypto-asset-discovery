## Context

The 0.1.0 classifier returns one status per algorithm. PQC schemes of different mathematical families are all `safe`.
After the 2026-11 module-lattice results the family matters for planning, but not (yet) for urgency.

## Decisions

1. **Orthogonal attribute, not a new status.** `basis` and `advisory` are added next to `status`. A new status would
   change `worst()`, exit codes and every downstream consumer, and would rank ML-KEM-768 near RSA, which the evidence
   does not support. Alternative considered: status `pqc-watch` - rejected for that reason.
2. **Default basis derived in `_r()`**: `classical` for Shor-affected (`threat == "Shor"` or status vulnerable),
   otherwise `symmetric`; PQC branches set it explicitly. Keeps the diff small and every result populated.
3. **Priority only at P4.** Pure structured-lattice schemes below level 5 and long-lived lattice-only signatures get a
   P4 reason; P1-P3 logic is unchanged. Hybrids are excluded from the level rule (they already hedge the classical side).
4. **Fixed dated wording.** Advisory texts carry "2026-11" so a report is self-explaining when read later; the doc page
   holds the sources. When the assessment changes, a follow-up change edits `ADV_*` and the doc.
5. **No new external tools** - nothing to fall back from.

## Risks

- The assessment can change quickly (CIRG expects improvements). Mitigation: rule and texts live in one place
  (`classify.py` `ADV_*`, `output.py` `BASIS_NOTE`), the doc is dated.
- NTRU/Falcon impact is unresolved; marked as "ungeklaert" rather than guessed.
