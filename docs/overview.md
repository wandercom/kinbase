# Kinbase overview

Status: [v0.1.2 CLI release][cli]; the brownfield outcome experiment has not
run. A Wander project. The pitch and proof condition live at
[kinbase.tools](https://kinbase.tools); this is the technical summary. The
[specification][spec] is the authority for its claims.

<!-- Edit docs/repository-url.txt and run python3 tools/doc_links.py from the repository root. -->
<!-- BEGIN repository links -->

[cli]: <https://github.com/wandercom/kinbase/releases/tag/v0.1.2>
[spec]: <https://github.com/wandercom/kinbase/blob/main/spec/README.md>
[rulings]: <https://github.com/wandercom/kinbase/blob/main/spec/amendment-003-ruling-contract.md>
[no-hidden-truth]: <https://github.com/wandercom/kinbase/blob/main/spec/amendment-009-no-hidden-truth.md>
[grok-build]: <https://github.com/wandercom/kinbase/blob/main/spec/amendment-009-grok-build-host.md>

<!-- END repository links -->

## What it is

Kinbase is the Company product of a three-store Kindex system:

| Store | Product | Holds | Authority |
|---|---|---|---|
| personal | Kindex | your conversations, decisions, and context, in SQLite on your machine | you, the principal |
| codebase | Kindex | the repository's git-tracked `.kin/`: decisions, constraints, code maps | the codebase maintainer, for one stable repository identity |
| company | Kinbase | engineering direction, architecture, standards, ownership, history | the Company steward; scoped authorities such as the chief architect |

A coding session composes company and codebase. It never mounts personal. The three
stores have separate roots; the shared writer process is denied the personal root by
OS policy before it starts, and the projection layer checks again. Kindex and
Kinbase interoperate; they are separately released tools.

## What it is specified to do

- **Ingest heterogeneous evidence** with provenance: Codex and Claude Code
  transcripts, code and interface declarations, tests and results, git history,
  documentation and ADRs, issues and pull requests, runtime and configuration
  evidence, existing Kindex and `.kin/` facts, and signed human answers. Re-ingest is
  idempotent; a changed source produces a new observation, never a silent mutation.
- **Atomize and classify.** One source item may yield zero or more minimal atoms
  (decision, constraint, observation, question, rationale), each with scope,
  confidence, provenance, taint, and proposed destinations. The classifier has no
  write authority. Under [Amendment 003][rulings], eligible facts are admitted
  directly as signed, revocable events, with independent destination receipts
  and no cross-store transaction.
- **Keep taint non-clearable.** Secrets, credentials, configured canaries, and
  forbidden identifiers are hard-blocked from every shared candidate, even when a
  model paraphrases them. Private-to-shared refusal remains in force. Detection
  is deterministic for registered classes and measured, not promised, beyond them.
- **Ask the named authority.** When the evidence cannot settle a load-bearing fact,
  the question is shown as an open unknown and routed to the authority registered
  for that scope. Signed answers carry scope, date, and validity, and can be
  superseded; a later revocation reopens dependent facts as apology Unknowns.
- **Never hint at what it holds back** (proposed in
  [Amendment 009 (no hidden truth)][no-hidden-truth]). What anyone says comes back
  to them and to readers of the scope they said it under, marked as said and not
  settled. A record a reader may not see changes nothing in their answers, counts
  or refusals. A dispute is sent to the authority the public registry names for
  that scope. The amendment lists what a reader can still tell.
- **Project only what the task needs.** A decision-conditional selector supplies a
  bounded working set of admitted facts, re-checking revocation and validity at
  every projection, not only at session start.
- **Give rulings standing.** A ratified fact outranks repeated observations. The
  old shared-write approval cadence is not a limit on questions sent to decision owners.
- **Run on the ordinary Codex, Claude and Grok Build lifecycle.** Host adapters
  present the same protocol and hold no publication authority. Grok Build is a
  proposed addition to the specification in [Amendment 009 (Grok Build)][grok-build].

## What it does not claim

- General detection of private meaning. Hard blocks are deterministic only for
  registered canaries and identifiers, credential formats, explicit secret fields,
  and configured source classes.
- That a human authority's answer is correct. It claims the answer is signed,
  scoped, dated, and supersedable.
- Future protocol stability. Kindex ships under its own versioning.
- Production hosting, multi-region replication, enterprise identity, a web UI, or
  billing. Those are deliberate omissions of the proof of concept.

## Where the proof stands

The proof is a blinded brownfield experiment with eleven arms on the same commits,
scored against a fully informed spec-fed arm. The conditions are listed in plain
words in [proof.md](proof.md). Implementation and release are separate from
evidence of improved outcomes.

## Names

Kinbase is the development name and appears throughout the specification, the
CLI contract, and every ratified artifact; renaming ratified bytes would change
their digests. Kinbase is the public name. They are one thing.
