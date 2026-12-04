# Changelog

All notable changes to this project are documented here (Keep a Changelog style).

## [Unreleased]

### Added

- **Companion layout v2 (0.4.0).** `tools/layout.py` compiles a repository's `layout.json` tree and
  resolves companion paths by address: `fleet_guards.runtime.layout(source_root=...)` with `path`,
  `read_path`, `write_path`, `entries` and `owner`, plus `python -m fleet_guards.layout_cli` for
  launchers. `storage_contract.py` is unchanged except that it refuses a repository that also has
  `layout.json`. Grammar: `docs/STORAGE_CONTRACT.md`, "Version 2".
- `resolve_config_root(skill, source_root=..., explicit=None)` (and the same method on
  `companion_resolver`) returns the configuration root with its source: an explicit directory,
  `$<SKILL>_CONFIG`, `$<SKILL>_DATA_DIR` only when it ends in `data` and its parent is a proven
  companion, then the proven sibling. The two existing resolvers are unchanged.
- `docs/DATA_BOUNDARY.md` states the rules an author of a public repository follows: the data
  boundary, synthetic identifiers, history rewrites and what no check can close.

### Changed (0.3.0)

- **Wheels carry the canonical tools.** `tools/` is packaged as `fleet_guards._tools`
  (editable installs map it to the checkout), and `fleet_guards.runtime` finds
  `datadir.py` and `storage_contract.py` through that package. A regular wheel, as the
  runtime generation builds, used to fail with `ImportError` because the loader looked
  for `tools/` beside the installed package.

### Removed

- `CompanionResolver.data_path`, `datadir.data_path` and `DataDirNotInitialized` (no consumer
  called or caught them; an uninitialized machine answers None from `resolve_data_dir`); the
  `stem.example.ext` schema spelling (`<path>.example` is the one name `check_data_has_schema`
  accepts); `data_boundary`'s own `GitError`, `tracked`, `gitlinks` and `_repo_root` (it uses
  pii_guard's); the repeat path validation in `check_data_absent_from_worktree` that
  `validate_declarations` already runs; the unused `root`/`None` form of `_in_submodule`.
- Unused options and old shapes: `create` on `resolve_data_dir`/`data_path` (no caller ever
  passed it), the `assert_outside_own_repo` wrapper (the function now carries that name), the
  `_armed` manifest key (only `_audited` counts), `data_boundary --require-hit`,
  `read_private_companion_git` (now `recheck_private_proof`, run once at the end of a PRIVATE
  scan), the dict-shaped visibility entry, and the custom loader in `fleet_guards.runtime`
  (a plain import of `fleet_guards._tools` replaces it).
- Compatibility and unused surface: the `support-egress-v1` credential policy (canary and
  entropy checks) and its `entropy_threshold` keyword; the `python -m fleet_guards` CLI and
  the `fleet-guards` console script; `assert_same_volume`/`CrossVolumeError`; the private
  `_sync_directory` alias (the function is now `sync_directory`); the unused `ScanResult`
  type; legacy v1 denylists and bare-string exemptions in `pii_guard.py`; the
  `PII_DENYLIST` override, the `vis_path` test parameter, `Policy.of`, the `strict=`
  keyword of `scan_text` and the unused `DOMAINS`; the `datadir.py` CLI; the
  `<SKILL>_CONFIG_DIR` alias (only `<SKILL>_CONFIG` names a companion);
  `storage_contract._relative_path`; and the never-flipped `phase_blocking` branch of
  `data_boundary.check_run_shape_probes`.
- `pii_guard.py --range` and `scan_range()`: only the retired machine-level push
  scan used them. Commit runs `--staged`, push runs `--tree --history`.
- `fleet_guards.filesystem.exclude_file_writes` and `delete_if_identity_matches`,
  which nothing called.
- **No submodule, no CI, no automatic sync.** The kit now runs only from one
  local checkout per machine, named by the global git config key `fleet.guards`;
  consumers opt in with `.githooks/` shims that read that key and block when it
  is unset. Deleted: `ci/pii-guard/action.yml`, every workflow under
  `.github/workflows/` (the kit's own gate and the three fleet-sync workflows),
  `tools/fleet_sync.py`, `docs/AUTOMATIC_SYNC.md`, `templates/`, `setup.py`, the
  wheel's `_canonical` package mapping and `docs/2026-09-22-spec-adaptation.md`.
  `publication_guard.py` loses its `ci` phase and the GitHub API visibility
  client it used; `prove_private_companion` loses its `visibility_map` argument.
- **Commit scans staged changes only.** The pre-commit phase runs
  `pii_guard.py --staged` instead of `--tree --staged`; pre-push still runs
  `--tree --history`.
- **No inferred source root.** Every `tools/datadir.py` entry point requires
  `source_root`, and the CLI requires `--source-root`. The walk that found the
  consumer above a `guards/` submodule is gone.

### Added (2026-10-15)

- `fleet_guards.runtime.storage_contract()` returns the canonical
  `tools/storage_contract.py` module. `fleet_guards.runtime` loads both tools
  from the editable checkout and raises `ImportError` naming
  `pip install -e "$(git config --get fleet.guards)"` when they are missing.
- `.githooks/pre-commit` and `.githooks/pre-push` in this repository, with
  `core.hooksPath=.githooks`, so the kit checks its own commits.

### Removed (earlier)

- **No semantic layer in `hooks/pre-push`.** The block that called an optional
  machine-local semantic gate after the structural scan, including its baseline
  subtraction for rewritten histories, is gone. It was advisory by design and
  passed whenever its backend was missing or unsure. `publication_guard.py`
  therefore no longer returns status 10 for a verified PRIVATE pre-push, since
  that status existed only to skip the semantic layer; a pass is 0 again.
- **No `hooks/commit-msg` forwarder.** The optional `.githooks/commit-msg` shim,
  its README and AUTOMATIC_SYNC instructions, its test and the
  `write_commit_message_rule` fixture are removed. It forwarded a personal
  prose rule, not a security property.
- **No runtime PRIVATE proof for consumers.** `fleet_guards.runtime` no longer
  exports `prove_private_companion` or `authorize_artifact_write`, and
  `tools/storage_contract.py` no longer has `authorize_artifact_write` or
  `ArtifactWriteAdmission`. COMPANION.md no longer tells consumers to prove
  before writing. Proving on every write cost dozens of git/gh subprocesses per
  call. Companions are not wired to fleet-guards and nothing checks their
  visibility; `publication_guard` still calls
  `data_boundary.prove_private_companion` on the opted-in repository being
  committed to, only to select structural-only scope.

### Changed

- **PRIVATE companion proofs accept Git's native hook helper path.** SSH and
  HTTPS share a read-only check against the selected Git executable's default,
  queried with `GIT_EXEC_PATH` removed only from the probe environment. Custom
  paths, filesystem aliases and failed probes remain UNKNOWN; other transport
  overrides retain their existing checks. Synthetic commits exercise real hooks.

- **Concrete artifact paths accept literal square brackets.** Write admission
  permits bracketed filenames while continuing to reject wildcard characters;
  declared path patterns retain their existing character-class semantics.

- **PRIVATE companion proofs respect explicit proxy bypass rules.** When a
  supported proxy is bypassed for every GitHub transport route, the proof
  validates that effective route instead of rejecting the unused proxy.
  Ambiguous or unproved overrides remain refused; synthetic fixtures cover
  both the permitted bypass and blocked transport cases.

- **docs: unify repo structure (Skill Repo Spec v1).** The README keeps its substance and takes the
  spec's section order, philosophy first, with an honest badge row. `README_CN.md` was added as a
  section for section counterpart, and the mandatory `ROADMAP.md` and `CHANGELOG.md` alongside it.
  Nothing about the kit's behaviour changed, so no functional version was bumped.

  Six requirements of that spec are deliberately not met, each because meeting it would claim
  something untrue of a guard kit rather than a skill, and all six are argued in
  `docs/2026-09-22-spec-adaptation.md` rather than left as a silent gap: no
  `.claude-plugin/plugin.json`, no `SKILL.md` and therefore no L0 or L1 documentation layer, no
  license badge until a `LICENSE` file exists, no `.pii-allow` until there is an exemption to argue
  for, no dash-guard workflow because this repository carries no `style/` submodule, and five of the
  nine fingerprint topics refused. The base nine is read here as a base three: `ai`, `ai-agent` and
  `agent` are carried; `claude-code`, `claude-plugin`, `claude-skill`, `claude` and `skill` are not,
  and `llm` is judged against because nothing here makes a model call.

### Added

- **Automatic synchronization follows private or custom upstreams.** A consumer
  declares extra upstreams through the new optional `sources` input of
  `sync-consumer.yml`, each with its gate workflow and branch; the built-in kits
  stay on `main` with their own gates and cannot be redeclared. Declarations are
  validated strictly, the `.gitmodules` branch must match, and a notification for
  an undeclared repository is rejected instead of widening into a full sync. The
  fetch credential reaches git only through process-scoped environment config.
  `dispatch-consumers.yml` gains `workflow` and `branch` inputs, and
  `templates/upstream-notify.yml` shows a synthetic private upstream notifying its
  consumers. Both updater checkout pins advance to the reviewed commit.

- **Package runtime API 0.2.1.** `fleet_guards.runtime` binds canonical companion
  discovery to an explicit consumer root and exposes current PRIVATE proof and
  artifact admission. Wheels map the existing source modules without a second
  implementation; isolated installed-wheel tests cover discovery, source
  rejection, PRIVATE evidence and undeclared destinations.

- **Source-owned artifact write admission.** `tools/storage_contract.py` holds
  the validation and matching primitives shared with Smith and a read-only
  `authorize_artifact_write` API. It requires a unique declared owner, an exact
  PRIVATE versioned companion root, safe path topology, and effective ignore
  checks before a write. Explicit source `persistence: transient` with a concrete
  reason permits ignored temporary artifacts; rebuildable retention alone does
  not. Publication routes and source policy are rechecked before returning.
  Equivalent unrestricted root-glob spellings are rejected by the shared validator.
  Windows case aliases, NTFS short names, and reserved console/device names cannot
  bypass declaration ownership or address Git metadata.
  The synthetic admission suite runs in the shared CI action. See
  `docs/STORAGE_CONTRACT.md` for the API and its concurrency boundary.

- **Claude Code transcript shapes in `data_boundary.py`.** Check 4 did not recognise a session
  transcript, so a real conversation committed into a public repository passed. Four shapes now
  cover it: a `<uuid>.jsonl` or `.jsonl.gz` session file (and the `.fork-<uuid>.tmp` staging copy),
  a `subagents/**/agent-<id>.jsonl` subagent transcript or its `.meta.json`, a `<uuid>/` directory
  holding `subagents/`, `tool-results/` or `workflows/`, and anything under an encoded project
  directory (`C--Users-<x>-<y>/`, `-home-<x>-<y>/`) or `.claude/projects/`. Each needs something no
  hand-written file carries, so a bare `*.jsonl` fixture does not match. Before promotion the list
  was scored against every tracked file of every local repository: no consumer gains a finding, and
  the only new hits across 240 repositories are genuine session-tree files in a private one. Negative controls and over-rejection controls are in `tools/test_data_boundary.py`; a
  transcript-shaped fixture stays possible through `fixture` plus a generator, as for any other.

- **Runner choice for the shared sync workflow.** `sync-consumer.yml` takes an optional `runs-on`
  input, a JSON string of one label or a label array, read with `fromJSON`. The default is
  `"ubuntu-latest"`, so consumers that pass nothing run exactly as before. It exists for private
  consumers whose GitHub-hosted jobs no longer start and must sync on a self-hosted runner.

- **A declared version, at 0.1.0.** This repository declares no version in code, in packaging
  metadata or in any manifest, so the spec's four way version agreement had nothing to agree with.
  The floor is set here and in `ROADMAP.md`, and the gap is recorded rather than papered over: with
  no literal to read, the three prose copies are held in step by attention, which `ROADMAP.md` lists
  as planned work rather than as a solved problem.

### Fixed

- **A declared upstream can no longer take a built-in kit's place.** `.gitmodules` entries that share a path or nest one inside another (case-insensitively) stop every run, whichever upstream is selected, and a declared upstream at, inside or around a built-in kit's path is refused with its own error, so a fork can never be checked out where the commit gate runs fleet-guards code. The commit gate also requires the fleet-guards path to be a tracked gitlink. A declared upstream that names a built-in kit's repository is refused wherever a declaration is consumed, and the tip check recognises a kit in any letter case.

- **Custom upstream branches are unambiguous.** A declared branch may not be a full ref (`refs/...`) or a 40- or 64-character hexadecimal name. Upstream tips are read from the branch endpoint (`repos/<owner>/<repo>/branches/<branch>`), and the answer must name the declared branch and a full commit id; the built-in kits keep following `main`.

- **The fetch environment also empties unscoped extra headers.** An unscoped `http.extraheader` reset now precedes the github.com-scoped one. Measured with real git against a local server: the github.com-scoped empty value already drops both persisted forms, the unscoped reset keeps unscoped persisted headers from reaching any other host, and a header persisted for a narrower URL scope replaces the updater's credential rather than joining it. That remaining limitation is documented.

- **The updater is exercised end to end.** The recorded consumer double now runs through ancestry, checkout, staging, the commit gate, commit and push, covering built-in updates on `main`, a full run over a declared `master` upstream and a kit, obsolete notifications through `update_consumer`, and the SSH rewrite. Every new assertion was shown to fail against a deliberately broken updater.

- **docs: private upstreams and fail-closed coupling.** `docs/AUTOMATIC_SYNC.md` now states that a private upstream belongs only in private consumers, and that in scheduled and manual runs a failing declared upstream or a malformed `sources` value also holds back the built-in kits, with recovery steps.

- **No process the kit starts can open a console window.** A daemon running under `pythonw` proved
  its private companion on every log line. Each proof ran about 19 git commands through
  `data_boundary.py`, none of them asked for a hidden console, and a process with no console hands
  every console child a new one, which Windows shows as a window: roughly 9,000 terminal windows in
  eight hours. Every spawn in `tools/` now passes through `_no_window()`, which adds
  `CREATE_NO_WINDOW` when the caller has no console and changes nothing when it has one, because a
  shared console never opens a window and hiding it would swallow a hook's unredirected findings
  (measured: an unredirected child's output is lost under the flag). `DETACHED_PROCESS` and
  `CREATE_NEW_CONSOLE` are refused. `tools/test_no_console_window.py` checks every copy of the
  helper, scans every Python file in the kit for a spawn that bypasses it with thirteen planted
  bypasses as negative controls, and runs the companion proof, its read-only queries, the resolver
  lookup, the fixture check and the scanners' git runners with `Popen` recorded. On Windows it also
  runs the incident's own shape for real: `pythonw` calling `data_boundary._run`, whose child must
  have a console and no visible window.

## [0.1.0] - 2026-09-22

### Added

- The guard kit as a git submodule: the allowlist scanner, the data boundary, the companion
  resolver, their tests, the commit and push hooks, and the composite CI action every consumer
  references by local path.
- Automatic submodule synchronization, dispatching verified upstream updates to enrolled consumers.

### Changed

- **The kit stopped being copied into every consumer.** Seventeen files and 7,643 lines, times 22
  repositories, were resynced by an installer that worked from a hand written list. A repository
  missing from that list received the appearance of a gate and none of the maintenance, which is
  how two public repositories came to sit on a fail open pre-push hook, found on 2026-08-31. The
  list is replaced by a pointer that lives in the consuming repository.
- **The kit's own workflow runs the shipped action rather than a second copy of it.** Two copies of
  the same argument, one shipped and one proving the source repository green, is how a shipped path
  breaks while its origin keeps passing.
- **The style gates moved out.** `dash_guard` and `load_budget` were 17.5% of this repository and
  neither was about keeping an identifier out of a public history. They live in `fleet-style`, which
  answers a different question about which repositories must carry it.

### Fixed

- **Steps that skipped themselves when their file was absent.** Gate steps wrapped in `if [ -f ... ]`
  went green in a repository whose copy had gone missing. Absent is now a failure, verified on
  2026-07-31 by deleting each file and watching the step exit non-zero.
- **A contract that ran nowhere.** `test_companion_contract.py` is a script rather than a pytest
  module, so every job that looked like it covered the kit collected nothing from it. It was failing
  when it was found on 2026-09-04, because a resolver change had made the document stale, which is
  exactly the drift it exists to catch.
