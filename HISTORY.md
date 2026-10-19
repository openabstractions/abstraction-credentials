# History: abstraction-credentials

Linked from [CONTRACT.md](CONTRACT.md)'s "Reading this page."

## 0.9.0 next versions (ruling 2026-11-24, item 32 addendum)

- `manager@1`, `applier@3` and `reader@2` replace `holder@1`/`holder@2`,
  `applier@1`/`applier@2` and `reader@1`, which stay served until 0.10.0
  (CRED-S7). They carry D86's `not_permitted`, the shared `rights.Subject`
  (P13), `wait_ms` on Store and Rotate, and the store's availability on
  `unavailable`. The Divergences row on names, refusals and Subject is held
  until the replaced versions retire.
- The CLI's `credentials add` and `rotate` call `manager@1` and wait up to two
  minutes inside `--timeout` for the person to unlock a locked store.

## 0.9.0 CRED-B4 amendments (ruling 2026-11-24, item 32)

- CRED-B4's title names an admitted Store or Rotate: any program the
  person's rules admit makes the call (amendment 1).
- The unlock backoff is kept per calling program, and an unlock ends every
  program's backoff, so one program's misses never block another's Store
  (amendment 2). The Go seam `PersonStarted`/`Prompt` became
  `WaitForUnlock`/`UnlockWait`, which carries the caller's wait.

## 0.8.0 remote credential use

Internal Check and Apply accept a canonical remote leaf-key subject under
the receiving account and explicit credential permission. The native applier
RPC retains native subject binding. Store, Rotate, Revoke, Metadata and raw
Read retain native manager/reader subjects. Registration provenance remains
native; a remote Use audit entry keeps its canonical remote program.

## 0.8.0 contract truth pass (W0-02, 2026-10-21)

- Opening paragraph: outdated rule. It states three authorities, management,
  raw Read (CRED-S2) and use (credentials audit 3.1 item 4).
- Consumers table gains `abstraction.router/router@1`: outdated rule (audit
  3.1 item 1).
- The `consumers` seed and the `SecureStore` enum in `credentials.thrift`
  lag the source (six consumer rows, two store words): code defect, TODO.md
  repair row with W1-23a. `abstraction.inference/image@1` without a declared
  consumer: code defect, a TODO.md repair row. "Not built" names each
  missing entry and points at its row; the contract body states neither.
- Not built names missing artifacts; the former lines are scope statements
  and moved to "Scope". Store selection is this module's
  (`go/select.go` `OpenPlatformStore`, `go/select_choice.go`
  `WriteLinuxStoreChoice`; `serve` only calls `OpenPlatformStore`), and Not
  built names no gap there. README versions and service table: outdated
  (audit 3.1 item 5); Obtain names the `go/v*` tag series.
- `catalogue_test.go` keeps the Consumers table, the generated seed
  `Consumers` and the store words in step with the source: a declared
  consumer outside the seed, or a store word outside `SecureStore`, must be
  named in Not built. Both tests fail against the contract before this pass.
  `SecureStore` membership itself waits for the enum change (TODO.md,
  W1-23a).

## Superseded ids

None retired this release. `CRED-H1`..`CRED-H6` and `CRED-A1`..`CRED-A6`
keep their numbers, converted from `- **CRED-H1.**` bullet form to
`**[CRED-H1] Title.**` form (`research/vocabulary/RENAME-PLAN.md`
credentials step 1, `research/vocabulary/DECISION.md` S3/S4). `CRED-R1` is a
new id: the former "Rule answers" item 4 ("Catalogues") cited it in prose
and `credentials.thrift`'s `resource_actions` constant already carried
`closed_by = "CRED-R1"`, but no rule paragraph ever declared it. This
release gives it one.

## Design records

- 2026-10-05 native Mac rights-playground requirement: add an explicit native
  default-user login-Keychain backend for the unsandboxed receiver, while
  preserving the existing data-protection constructor and store name. Native
  encryption/ACLs and data-protection access groups have distinct protection
  models. A durable runtime marker binds both the selected backend and the
  native OS-selected Keychain path. A changed account default cannot rebind
  existing records. Legacy unmarked state remains data protection; unknown or
  unbound login markers stay unavailable. Native
  success, compatible signed upgrades and different-identifier refusal require
  executed owner-session qualification. The retained account's locked Keychain
  and failed Developer ID key use are availability evidence, not a success
  receipt. CRED-H/A rule ids and named Use semantics stay unchanged.

- `research/vocabulary/DECISION.md` D4, D18, D19, D26, D30, D35, D45, D59,
  D60, D79 — service (not wire contract), `Scope` kept in the OAuth sense,
  per-user and machine-wide, credential manager, deprecated, the platform's
  credential store, remove (not retire), gateway key, inference gateway,
  host (URL sense). Applied this release: D26 (credential manager in prose;
  `holder@1`, `holder.manage` and `holder.read` stay on the wire, table in
  "Reading this page"), D19 (machine-wide), D35 (the platform's credential
  store), D45 (removed in prose; the audit event word stays `retired`),
  D59/D60 (inference gateway, gateway key, inside `CRED-R1`).
- `research/vocabulary/DECISION.md` §3 (S1-S13) — the contract shape this
  page and its "Reading this page" section follow.

## Reviewed and applied

- `research/reviews/inference-facade-2026-09-23.md` finding 8 — the
  credential consumers seed and the README's worked setup excluded every
  inference modality but chat, so a credential scoped to the seed could
  never serve `/v1/embeddings` or the other modalities. The Consumers table
  now lists `abstraction.inference/embed@1`, `transcription@1`, `speech@1`,
  `image@1` and `live@1` alongside `chat@1`; README.md's worked `credentials
  add` example names all six. `INF-W5`'s own amendment, naming which
  consumer a gateway key admits for `/v1/embeddings` and `/v1/realtime`,
  belongs to `abstraction-inference` and is not this worker's to make.
- `research/live-runs/2026-10-02-walkthrough.md` D7 — a Panel built from
  source was refused every question and rule unless it was copied to
  `Abstraction Panel.exe` beside the runtime before the runtime started.
  `CRED-H2` now states which programs are a host's operators and adds one:
  an isolated runtime (`serve runtime --isolated <name> --state-dir <dir>`)
  takes `--operator-program <absolute path>`, refused without `--isolated`,
  in installed-parent mode, with the account's default state directory, or
  for a path that names no file. The default state directory is compared by
  file identity (`os.SameFile`), so a junction, an 8.3 short name or a
  `\\?\` prefix is refused too. The check runs before the isolated state
  directory is created, comparing each path's nearest existing ancestor
  through its final resolved name, so a refusal leaves nothing behind, and
  again by identity once it exists. A share or device state directory
  (`\\host\share\…`, `\\?\UNC\…`, `\\.\…`) is refused before anything is
  created, since it resolves apart from the drive path of the installed
  folder and the check before creation could not compare the two. So is a
  drive letter mapped to a share: its drive type is remote, or its nearest
  existing folder resolves to a share name. It
  catches another name for the
  installed runtime's folder; a link planted inside the state directory, or
  made after the check, takes a process of this account, which this
  contract's opening paragraph leaves out of scope. Operator programs
  compare as subject programs do everywhere else
  (`identity.SameSubjectProgram`). The isolated runtime's rights policy and
  credentials namespace are its own, so the named program administers
  nothing the installed runtime holds. A runtime-launched Panel was the
  other option; the runtime would still have to be told the Panel's path,
  and it would add process launch to the runtime for no stronger check.
- Review of the live-grant revocation work, 2026-10-07 — once a running
  inference job's subject loses its rule (abstraction-inference INF-A6), the
  job executor sends its plan's headers once more to cancel the paid
  upstream work, and that use left no audit entry. CRED-A7 now permits that
  one cancel and requires a `cancel` entry; `Holder.RecordCancel` appends it
  without reading the secret, and the runtime calls it through inference's
  `Config.CancelledWith`. Test: `go/cancel_audit_test.go`.

## Reviewed and not changed here

- `research/reviews/inference-facade-2026-09-23.md` finding 2 — one
  credential's daily cap lives in two records (`INF-H3`, `REG-1`). The
  finding names `abstraction-inference` and `abstraction-facade` rules;
  nothing in `abstraction-credentials` duplicates the cap, so no change was
  made here.

## Generation record

`- **CRED-R1.**` did not exist as a declared rule before this release. The
former "Rule answers" section answered the ten rules of "Writing a
contract", and an eleventh, before generation. Its content is recorded here;
the ongoing behavioral content moved into the contract's own sections:

1. Outcomes — folded into the Outcomes table.
2. Retained records — revision, tombstone and audit-retention language moved
   into Bounds.
3. Failures — folded into the Outcomes section's own closing sentence.
4. Catalogues — became `CRED-R1`.
5. Identity fields — folded into Bounds.
6. Bounds — became the Bounds section.
7. Unknown members — folded into Bounds.
8. Entry points — folded into "Reading this page".
9. Duplicate keys — folded into Bounds, one sentence.
10. First definition — recorded here only: a "none" entry in
    `docs/BASE-PROTOCOL-CHANGES.md`; rules 1 to 6 were answered before
    generation.
11. Reserved words — recorded here only: `Check` and `Apply` take `usage` as
    a parameter name, since `use` is a Rust keyword; no other name in this
    definition maps to a reserved word.
