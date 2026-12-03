# Contributing to pqc-inventory

pqc-inventory is spec-driven. Behaviour is defined in [`openspec/specs/`](openspec/specs/), work is
planned in [`ROADMAP.md`](ROADMAP.md), and every change is an [OpenSpec](https://github.com/Fission-AI/OpenSpec)
change in `openspec/changes/`. Contributions, from people and from coding agents, enter through the
same door: **a change-proposal issue**.

```
explore the repo  ->  change-proposal issue  ->  triage: ROADMAP row  ->  one change = one PR  ->  archive
   (you)               (you)                       (maintainer)            (maintainer or you)
```

## 1. Explore before you propose

Install OpenSpec (Node 20+) and explore the repository against your problem:

```sh
npm install -g @fission-ai/openspec
git clone https://github.com/Floabs/Crypto-asset-discovery && cd Crypto-asset-discovery
openspec list --specs            # the nine capabilities
openspec show <capability>       # current requirements and scenarios
```

With a coding agent, run its OpenSpec explore mode (`/opsx:explore` or the `openspec-explore` skill
that ships in `.agents/skills/`) and describe your problem: what you scanned, what the tool reported,
what you expected. Explore mode reads the specs and code with you and helps answer:

- Is this already specified? Then it is a **bug**: file a bug report, not a proposal.
- Is it already on the [roadmap](ROADMAP.md)? Then comment on that row's issue instead.
- Which capability does it touch? Which invariant in [`openspec/project.md`](openspec/project.md)
  could it strain? Which distribution families are affected?

Do **not** create a directory under `openspec/changes/` in your fork and open a PR with it.
Change numbers are assigned on the roadmap; unsolicited change directories collide.

## 2. File a change-proposal issue

Use the **Change proposal** issue form. Its fields map one-to-one onto an OpenSpec proposal, so the
maintainer can turn an accepted issue into `openspec/changes/NNNN-<slug>/` without rewriting it.

A proposal is ready when:

| Field | Bar |
|---|---|
| Problem | Observable, from a real host or a reproducible fixture. Paste redacted output, never secrets. |
| Proposed slug | kebab-case verb phrase, e.g. `detect-wireguard-keys` |
| What changes | Bullets of behaviour, not implementation. |
| Capabilities | Existing names from `openspec list --specs`, or "new: `<name>`". |
| Invariants | Each of the six project invariants you touch, and why it still holds. |
| Distro families | Debian, RHEL/Fedora, SUSE, Arch, Alpine, or all. |
| Scenarios | At least one `WHEN ... THEN ...` per new or changed requirement. |
| Out of scope | What this proposal deliberately does not do. |
| Evidence | Sources for crypto claims (standards, papers, advisories). |

One problem per issue. If explore splits it into several slices, file several issues and say how
they depend on each other.

## 3. Triage

The maintainer reviews proposals and labels them:

- `accepted`: a row is added to ROADMAP.md with a reserved change number and a link to the issue.
- `needs-info`: questions are asked on the issue; the row is not created until they are answered.
- `declined`: with the reason, usually a conflict with an invariant.

Accepted rows are worked through in roadmap order. Implementation is done by the maintainer or, if
you offer it on the issue and the maintainer agrees, by you.

## 4. Implementing an accepted change

1. Branch from `main` named after the change: `NNNN-<slug>`.
2. `openspec new change NNNN-<slug>` with the number from the ROADMAP row, then write proposal,
   design (if needed), delta specs and tasks. `openspec validate NNNN-<slug> --strict` must pass.
3. Implement task by task. Every task group adds unit tests under `tests/unit`; behaviour that
   differs per distribution adds a container test under `tests/distro`.
4. The final task updates the ROADMAP row (status + evidence).
5. Open one PR for the one change, using the PR template. Archive (`openspec archive NNNN-<slug>`)
   happens when it merges.

## CI

Every pull request runs [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

| Job | What it checks | Run it locally |
|---|---|---|
| `lint` | ruff (syntax errors + pyflakes, Python 3.8 target), shellcheck, `openspec validate --all --strict`, YAML of `.github/` | `tests/lint.sh` (tools: `pip install -r tests/requirements-lint.txt`, shellcheck, Node.js) |
| `unit` | `pytest` on Python 3.8 to 3.14, CBOM schema validation, standard-library-only imports; any skipped test fails | `pip install pytest "cyclonedx-python-lib[json-validation]"` then `PQC_CI_NO_SKIP=1 python3 -m pytest -q -rs` |
| `distro` | `install.sh` + full scan in a fresh container per distribution, CBOM against CycloneDX 1.6 | `tests/distro/run.sh <name>` (Docker or Podman) |
| `ci-ok` | all of the above succeeded | (the one status to require) |

Without `PQC_CI_NO_SKIP=1`, tests and lint steps whose tool is missing on your machine are skipped
with a note; CI never skips. Actions are pinned to commit SHAs and updated by Dependabot.

## Non-negotiables

These come from [`openspec/project.md`](openspec/project.md) and are checked in review:

- **Read-only.** The scanner never modifies the host.
- **No secret material** in any output, test fixture, issue or PR. Use generated throwaway keys.
- **Deterministic and offline.** No AI or remote service at runtime.
- **Standard library only** at runtime; every external tool is optional with a documented fallback.
- **Valid output.** The CBOM validates against CycloneDX 1.6.
- **Distribution-neutral** behaviour.

Bugs in existing behaviour: use the **Bug report** form. Security issues: do not open a public
issue; use GitHub's private vulnerability reporting on this repository.

Contributions are accepted under the repository's MIT licence.
