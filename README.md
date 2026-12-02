# Coldclone

Neutralizes the auto-execution and prompt-injection surface of a freshly
cloned repo *before* any editor, agent, or toolchain opens it. Turns a live, hostile
tree into an inert, readable one, and flags known-malicious dependencies, all without
executing a single line from the repo.

It is defense-in-depth in front of a stronger isolation boundary (a throwaway
virtual machine, container, or sandbox), not a replacement for one.

## The tools

- **`sanitize_repo.py`** — quarantines (moves + renames, never deletes) every
  auto-execution / prompt-injection trigger file (editor tasks, agent configs,
  git hooks, build-tool configs, …); fails closed on symlinks and
  Trojan-Source filename codepoints; emits non-gating content warnings over the
  files it must leave live so you can read scope.
- **`ioc_scan.py`** — checks dependency manifests and lockfiles against a maintained indicator list.
  It reports package-wide hits and verified release matches for npm-family, Cargo,
  PyPI, RubyGems, Go and Packagist dependencies. Read-only; no install or execution. Its optional OSV fallback uses
  the network by default and can be disabled with `--offline`.
- **`coldclone.sh`** — orchestrates a hardened clone (symlinks off, LFS filters
  neutralized, dangerous transports blocked, pinned + path-validated submodules)
  then the `scan` + `sanitize` steps.

`fetch` and `prep` check the committed paths of the selected revision and each
fetched submodule before accepting the checkout. If two names become identical
after Unicode normalization and full case folding (e.g. `DEPS` and `deps`, or
`straße` and `strasse`), they report both paths and stop with exit `2`.
This portability check also applies on case-sensitive hosts.

Plain entries in `ioc-list.txt` are package-wide triggers for identities whose
entire release family is malicious, such as typosquats. Adding
`VERSION: <ecosystem> | <package> | <exact-version>` (ecosystem `npm`,
`crates.io`, `PyPI`, `RubyGems`, `Go`, or `Packagist`; SemVer for the first two, a canonical PEP 440
public version with a PEP 503-normalized name for PyPI, a published gem version
with no `-` or platform suffix and a case-sensitive gem name for RubyGems) makes that identity
version-scoped: a trusted exact intersection alerts, while any other trusted
exact version is outside the known malicious set. A package with VERSION records
but no plain entry is **ecosystem-scoped**: it matches only that ecosystem's
lockfiles, so a compromised PyPI `telnyx` release cannot HALT a repo using the
unrelated npm or PHP `telnyx` SDK. Integrity metadata is not part of version
identity, and a fetched tarball URL must agree with it (see below). Structurally ambiguous or unsupported evidence still
halts because the scanner cannot prove which release is locked; a trusted
extractor finding no installed record clears a textual metadata-only match. Legacy
`AFFECTED_SET_COMPLETE: <ecosystem> | <package>` records remain accepted as
provenance but are not required for clearance.

Exact extraction covers package-lock, Yarn Classic, structurally validated Yarn
Berry `npm:` locators (lockfile `__metadata.version` 4 to 10; any other
generation keeps a version-scoped hit), structurally validated pnpm package keys/importer
versions (`lockfileVersion` 5.1 to 5.4, 6.0 and 9.0; `overrides:` selectors are not install
records; keys and importer versions may carry a peer suffix such as `1.7.7(debug@4.3.7)` or
5.x's `4.3.4_supports-color@8.1.1`, and 5.x/6.0 prefix the registry host for a non-default
registry, as in `registry.npmmirror.com/debug/4.3.4`; a lockfile that starts with
`---` is split the way pnpm splits it, after a BOM strip and CRLF-to-LF, at the
first `\n---\n` into the env lockfile and the main lockfile, each verified on
its own, with `configDependencies` / `packageManagerDependencies` importer
entries checked like other dependencies), Bun (`bun.lock` text and the binary `bun.lockb`, formats 2 and 3), and
Cargo (a `[[package]]` version is trusted only with a `registry+` / `sparse+`
source; a record with no source is the project's own workspace or path crate and is
treated as described under "own project" below; a git source keeps the hit, because its
version comes from the checkout's own `Cargo.toml`, not a published release. Like any
lockfile record that no longer matches its manifest, a no-source record naming no workspace
or path crate is dropped by a non-`--locked` Cargo build, which resolves that crate again
if the manifest still needs it). npm-family package managers download a recorded tarball URL verbatim
(package-lock and Yarn Classic `resolved`, pnpm `resolution.tarball`, Bun's
tarball field), and a hand-edited lockfile can forge the matching `integrity`
too. So a version is only trusted when that URL is exactly the
`<name>/-/<name>-<version>.tgz` (or the cnpm/npmmirror
`<name>/download/<name>-<version>.tgz`) of the recorded release (a cnpm/Taobao-era
`?cache=0&sync_timestamp=...&other_urls=...` query is accepted only when every `other_urls` is
that same release's tarball), with no other query,
credentials, percent-encoding, or dot segments. A record of another identity
whose fetched URL or git source names the package (a renamed install) keeps
the hit. Integrity metadata is ignored. A `bun.lockb` whose binary layout does
not validate fails the gate closed, as does a `yarn.lock` / `pnpm-lock.yaml`
with an escape sequence in a quoted value (lockfile writers emit none, and it
can spell a name or URL a line-based scan cannot see), a quoted value spanning
lines, a YAML tag, anchor, alias, or merge key, a line break `str.splitlines()`
honours but YAML does not (`\v`, `\f`, `\x1c`-`\x1e`, `\x85`, U+2028, U+2029), or
(pnpm) any other document marker: a `---` or `...` line pnpm's split does not
consume (a third document, a `--- ` near-miss separator, a marker with inline
content) or a `%` directive. Unrecognized top-level lines keep a version-scoped hit
instead of clearing it. Any hit kept because its locked release could not be
established (an untrusted or out-of-subset parse, a foreign tarball, or the
extraction budget) is still a refusal, and its report names the listed releases under `VERSION UNVERIFIED`.
A separately verified record for a listed release still identifies that release.
In Yarn Classic, an exact selector such as `keyv@6.0.0` paired with a
`4.5.4` record is unverified. The check includes grouped selectors and npm
aliases. Direct `^x.y.z` and `~x.y.z` selectors with stable numeric bounds also
have to admit the recorded release. For example, `^6.0.0` paired with `4.5.4`
is unverified. When selector conflicts alone prevent verification, the report
names the first conflicting selector and its locked release. For an npm alias,
it identifies the target package. Check the manifest's `resolutions` field for
an override that could explain the mismatch.
This comparison covers up to 15 digits per numeric component.
Alias ranges, other range forms and tags use the recorded release and tarball.

Python dependency checks use PEP 503 name normalization and PEP 440 equality
(`1.82.7.0` is `1.82.7`; local `+tag` versions are untrusted):

- **`uv.lock`** (lock `version = 1`): a matching row is trusted only with a
  `registry` source and at least one `sdist`/`wheels` URL, every one of which is a
  plain URL whose wheel/sdist filename records exactly that name and version.
  In-tree editable, virtual and directory records count as local projects.
- **`poetry.lock`** (lock-version 2.x): a matching package is trusted only with no
  source table (PyPI) or a `legacy` index source and a non-empty `files` list
  whose filenames all record that name and version. An in-tree directory source counts as local.
- **`Pipfile.lock`** checks exact pins across dependency categories against the lockfile’s named index sources.
- **`pylock.toml`** (including `pylock.<name>.toml`) and **`pdm.lock`** check package records and their wheel or sdist identities.
- **`pyproject.toml`** checks project, optional, build and dependency-group declarations, including supported tool-specific dependency and source settings.
- **pip requirements files** (case-insensitive `requirements*`, `*-requirements`, and
  `constraints*` basenames with a `.txt` or `.in` extension, plus any `.txt` or
  `.in` below an in-tree `requirements/` directory). This directory convention
  also scans prose files stored there, so a listed package in a README can trigger a refusal.
  The sanitizer recognizes the same family. The scanner applies pip’s line splitting,
  `\` continuation and comment rules to these files and their in-tree includes.
  Only `name[extras] == V` (optional environment marker and
  `--hash` options) pins a release. A range clears when every listed release is provably excluded. A bare name, unsupported constraint, URL,
  editable/VCS line (whose repository name counts, past URL credentials or a port),
  or `${VAR}` naming the package keeps the hit; a bare wheel or
  sdist URL/path is recognized by its filename (also percent-decoded). Index
  options (`--extra-index-url`, `-f`, …) do not change which release a pin names.
  A requirements file pip would decode as something else (a UTF-16/32
  byte-order mark, or a first `coding:` cookie naming a non-UTF-8 codec) fails
  closed; one that is not valid UTF-8 cannot clear a version-scoped name.

`-r` / `-c` includes (every spelling pip accepts, read as a superset) are
followed the way pip resolves them — relative to the including file (lexically,
as pip ≥ 24.3 does; every raw `..` prefix is also checked, as older pip opens it) —
and the target is read as a requirements file whatever its name, including in
otherwise skipped directories such as `venv/`. An include the scan cannot inspect
fails it closed: a URL (`-c https://…`, e.g. Airflow-style remote constraints,
is never fetched), an absolute path or one leaving the tree (`-r /app/base.txt`),
a missing target (often an uninitialized submodule: fetch with `--submodules`),
a symlink anywhere on the path, a non-regular file, a spelling another OS reads
as a different file (`dir\file`, `C:`, a trailing dot or space, or another
letter case than the file on disk), and a `${VAR}` in the target, at the start of
the line, or in an option name (`${LINE}`, `--${OPT}=x`), and any `-r` / `-c` text at
all in a requirements file that is not valid UTF-8 (pip then decodes it with the
install host's locale codec, whose multibyte sequences can join, split, or hide
words; a hyphenated name such as `pre-commit` refuses there too). pip before
25.0 applies the locale codec to valid UTF-8 too; for such files with non-ASCII
bytes the scan also follows, best effort, any in-tree target those decodings
would expose, without refusing. Locale codecs are assumed ASCII-compatible
(an EBCDIC locale would hide every name from any byte-level scan). A `${VAR}` inside a
value or as a later word (`--extra-index-url https://${TOKEN}@host/simple`,
`--pre ${X}`) is not modeled: its value comes from the install environment. An
include naming a directory is a non-gating `NOTE`. Clearing is per file: a bare
`litellm` still halts even when an included constraints file pins a clean
version. Standalone `scan` and `sanitize` inspect the supplied files. Only a
coldclone fetch can detect a committed path that disappeared during checkout.

RubyGems exact extraction (`RubyGems`) reads Bundler lockfiles in Bundler's released
grammar (through 4.1): `Gemfile.lock`, `gems.locked` (for a `gems.rb`), the
second-gemfile names `Gemfile.<variant>.lock`, `Gemfile-<variant>.lock` and
`Gemfile_<variant>.lock` (`<variant>`: letters, digits, `_`, `.` or `-`; next_rails `Gemfile.next.lock`, bundler-multilock,
bootboot `Gemfile_next.lock`, `BUNDLE_GEMFILE=Gemfile-rails8.0`), and Appraisal's
`gemfiles/<name>.gemfile.lock` (a `<name>` starting with `.` is skipped, which also skips
macOS `._*` sidecar files). Discovery is by these file names only: Bundler
names a lockfile after its gemfile (`<gemfile>.lock`), so a lockfile for a gemfile
of any other name (`BUNDLE_GEMFILE`, `--gemfile`), or one placed by
`BUNDLE_LOCKFILE`, `--lockfile` or a Gemfile `lockfile` directive, is discovered
only when its file name matches one of these patterns. Only a spec row in a `GEM` source section is trusted. It is
compared by Gem::Version equality (`1.1.3.0` is `1.1.3`), and the platform suffix
is ignored (`1.1.3-x86_64-linux` is `1.1.3`). A target resolved from a `GIT`,
`PLUGIN SOURCE` or out-of-tree `PATH` section keeps the hit (an in-tree `PATH` gem
is the project's own, see below), as does an unknown section, a
source-section row that is not a Bundler option, `specs:` marker, spec row or
dependency row, a target spec whose version or platform is malformed, a
merge-conflict marker, invalid UTF-8, a byte-order mark, or a bare CR. Rows in
metadata sections are not parsed. A gem named only in dependency
rows, `DEPENDENCIES`, or `CHECKSUMS` clears, because the file records no resolved
version for it (a later non-frozen `bundle install` may still resolve one).
`bundler` itself cannot be version-scoped, since Bundler never lists itself as a
spec.

Go compares the full, case-sensitive module path and version recorded in `go.sum`,
including pseudo-versions and checksums with the `/go.mod` suffix. These checksums
can describe releases from earlier builds. Packagist checks numeric releases in
both Composer package sections. An exact match requires a supported GitHub source
or archive naming the package and release tag. SHA-only references, custom
sources and development branches remain unverified. Restored tags can refer to
both clean and malicious commits, so those campaigns cannot be scoped by tag alone.

Python TOML support uses `tomllib` (Python 3.11+). Malformed TOML fails closed.
On older Pythons the scanner uses raw text: a version-scoped name remains
unverified, and escapes that can encode a name or join lines trigger a coverage refusal (exit 3).
The lockfile fallback also refuses unfamiliar escapes. Ordinary regexes such as
`\.git` in pyproject.toml remain readable.

A lockfile also names its own project, and such a record is not a registry
install and contributes no version: package-lock's root `name`, a `"link": true`
record whose `resolved` is a folder of the same tree with its own non-fetching
record, or a `file:<folder>` dependency; a pnpm importer dependency
`link:<path>` to another importer of the tree, including workspace-only locks, or an injected workspace backed by its directory record and snapshot; a Yarn Berry
`<name>@workspace:<dir>` entry (or a `link:` folder of an in-tree workspace); a
Bun workspace (its `name`, or a `<name>@workspace:<dir>` package of a listed
workspace; a declared dependency still needs its own install record); a Cargo
`[[package]]` with no `source` and one valid version (Cargo omits `source` only for
the root, workspace members and path crates); and a Bundler `PATH` gem whose
`remote` is `.` or a folder of the tree (with Bundler's default gemspec `glob` and a
well-formed version). When a listed name appears only as the
project's own, the scan prints a non-gating `NOTE` naming it instead of a HIT (a
dependency-confusion squat of a monorepo's internal name must not halt that
monorepo; if the repo is that package's own source, the note says so). A
registry install of the same name in the lockfile is classified as usual (a
package-wide name halts; a version-scoped one halts unless its trusted locked
release is outside the listed set), and a record the extractor cannot read still
halts. A git dependency is not read as a renamed install of
a package just because its GitHub / GitLab / Bitbucket owner shares the
package's name (`github:chalk/chalk-pipe`); the repository name still counts
(`github:someone/chalk.git` names `chalk`). This only affects renamed-install
evidence: a package-wide listed name that a lockfile mentions only as a git owner
still halts at the name match. The owner check includes pnpm GitHub dependency paths and codeload snapshots.

The tarball's host is not part of that check, so private registries and
mirrors keep working. Instead, the scan prints a non-gating `NOTE` listing
every host outside `registry.npmjs.org` / `registry.yarnpkg.com` (and any
plain-`http` or git source) that npm-family lockfiles fetch from, with a URL
count. A similar note covers explicit non-default PyPI index hosts. Only scheme and host are shown; credentials, paths, and query strings
are never echoed. A denylist cannot vouch for what such a host serves, so
confirm each one is expected before installing. Registry overrides in config
files (`.npmrc`, `.yarnrc.yml`, `bunfig.toml`) and `github:`-style shorthands
are outside this note. By default,
version-scoped disjoint matches also receive an
opportunistic exact-version OSV API lookup; only a malicious-code advisory adds
a hit. For a documented false positive, coldclone discounts only the reviewed
advisory ID and revision for that exact package release. A revised or separate
malicious-code advisory can still halt the scan. A clean response or unavailable OSV leaves the local exact-denylist
decision unchanged. Use `--offline` to disable network lookups. Policy syntax
errors still fail the IoC gate closed. To keep hostile input from amplifying host
work, lockfiles over 8 MiB fail closed, aggregate lockfile input is capped at
64 MiB, discovery is capped at 100,000 entries and 1,024 lockfiles, exact
extraction is capped at 64 policy identities per lockfile (additional
candidates remain blocking name hits), and a scan makes at most 10 OSV requests
with a five-second timeout each.

## Install as an agent plugin

This checkout is also a plugin root for both **Claude Code** and **Codex CLI**.
The plugin ships the Coldclone scripts plus a shared `coldclone` skill that tells
the agent to run the gauntlet before opening untrusted code.

**Claude Code:**

```sh
claude plugin marketplace add /path/to/coldclone
claude plugin install coldclone@coldclone
```

For one session without installing:

```sh
claude --plugin-dir /path/to/coldclone
```

**Codex CLI:**

```sh
codex plugin marketplace add /path/to/coldclone
codex plugin add coldclone@coldclone
```

Restart the agent session after installing so the `coldclone` skill is loaded.

### Prompt-injection detection

Because a security review often points an LLM at the repo's source, `sanitize_repo.py`
runs a host-side, static prompt-injection content scan over the whole text tree
*before* any model sees it. It flags content engineered to make a reviewer model
judge wrong (instruction override, fake reasoning/control tokens, MCP tool
poisoning, secret-exfil imperatives, audit-verdict manipulation, …) across three
tiers:

1. **Hard fail-closed (tier 1, unchanged)** — symlinks and Trojan-Source filename
   codepoints. Unambiguous, no override, exit `2`.
2. **Injection HALT + ack (tier 2, new)** — high-confidence signal in a near-0-FP
   context (control tokens in any source file; *any* injection inside an
   auto-loaded agent-config like `.cursorrules` / `CLAUDE.md` / `.claude/`). The
   pipeline STOPS with a loud alert and exit `3`. Because a false positive could
   brick a legitimate security/audit repo, an operator who has reviewed the alert
   can override with `--ack-injection` — a HOST-side acknowledgement, never
   repo-controlled. Direct `sanitize_repo.py` users can also set
   `COLDCLONE_ACK_INJECTION=1`; the `coldclone.sh` wrapper requires the explicit
   flag on that invocation and scrubs ambient env acks. The ack is recorded in
   the quarantine manifest as durable provenance.
3. **Advisory WARN (tier 3)** — fuzzier, FP-prone prose injection in ordinary
   source comments / READMEs is surfaced as a prominent (but non-gating, exit `0`)
   advisory, so it can't be silently scrolled past but won't brick the run.

An individual sanitizer content-rule crash fails **open** (no injection halt) —
only a real content detection halts. The separate IoC gate deliberately fails
closed when its policy or lockfile coverage is invalid.
The category taxonomy is credited in [PRIOR-ART.md](PRIOR-ART.md).

## Using it from your coding agent

The gauntlet is meant to run **before** any agent opens the untrusted tree, so the
natural way to use it is to have your agent run it first — and stop if it trips. Launch
your runtime in auto mode and paste a prompt like the one below (it works the same under
**Claude Code** and **Codex CLI** — both load this repo's safety rules from
`CLAUDE.md` / `AGENTS.md`):

```sh
claude --permission-mode auto       # Claude Code
# or
codex                               # Codex CLI
```

> Before we read it, run the coldclone gauntlet on `<git-url>` with
> `./coldclone.sh prep <git-url>` (hardened fetch → known-malicious-dependency scan →
> sanitize). Do NOT execute, build, install, or `source` anything from the cloned repo
> on the host. If the dependency scan refuses the repo, or sanitize exits `3`
> (injection HALT), STOP and surface it to me — never auto-acknowledge with
> `--ack-injection`; that override is my call, not yours. Only once the tree is inert do
> we open it.

The repo's own `AGENTS.md` / `CLAUDE.md` already encode these non-negotiables, so an
agent working here holds to them even if your prompt is terser.

## Sanitizing a folder (an extracted ZIP, no git)

Sometimes the code arrives as a ZIP, not a git URL. A plain folder has no trustworthy
git-dir/provenance surface for `check`/`push` — git-mode proof depends on `.git`
hygiene, an out-of-tree host provenance record, and a fresh re-scan — so the default
`sanitize` fails closed (exit `2`) on a non-git tree rather than silently weakening its
trust model. Folder mode is the explicit opt-in for that case.

**Directly:**

```sh
# via the orchestrator (recommended) — wraps the script and prints next steps
./coldclone.sh sanitize-folder ./acme-contracts

# or the script directly (the wrapper passes --allow-no-git and adds stricter ack UX)
./sanitize_repo.py --allow-no-git ./acme-contracts

# then read the inert tree IN PLACE; review what was quarantined first
cat ./acme-contracts/.quarantine/MANIFEST.txt
```

`check` and `push` stay **git-only** and will refuse a folder, so there is no
`sanitize-folder` → `push` path — the flow is sanitize-then-read in place (inside your
throwaway VM / container / sandbox, as always).

**From your coding agent** — launch in auto mode and paste a prompt like:

```sh
claude --permission-mode auto       # Claude Code
# or
codex                               # Codex CLI
```

> A client sent code as a ZIP. Extract it to `./acme-contracts`, then run the coldclone
> folder gauntlet on it with `./coldclone.sh sanitize-folder ./acme-contracts` before we
> open it. Do NOT execute, build, install, or `source` anything from the folder on the
> host. If sanitize exits `2` (a symlink or Trojan-Source filename — structural fail-closed)
> or `3` (injection HALT), STOP and surface it to me — never auto-acknowledge with
> `--ack-injection`; that override is my call. Once it is inert, show me
> `./acme-contracts/.quarantine/MANIFEST.txt`, then we read the tree in place.

Folder mode runs the same fail-closed structural gates and quarantine as the git path, with
three deliberate differences:

- It **writes no sentinel** — there is no unforgeable in-tree anchor a ZIP can't forge — so
  it is **one-shot / non-idempotent** (it re-stashes a pre-existing `.quarantine/` as
  foreign on every run, and says so). Prefer sanitizing a *fresh* extraction over re-running
  in place.
- It **actively quarantines any repo-shipped `.git/`** (a ZIP's `.git/hooks/` would
  auto-run if treated as a git tree, and a forged `.git/coldclone-sanitized` must not
  be treated as proof), and the symlink / Trojan-Source fail-closed scans descend that
  `.git/` at full depth.
- `check` and `push` are **git-only**: a non-git folder has no unforgeable sanitize proof,
  so both refuse it. Run `check`/`push` only on coldclone-*fetched* trees sanitized on
  this host — a hand-extracted archive that ships forged git metadata must be
  `sanitize-folder`'d first (which quarantines that `.git`).

## IoC scan (dependency screening only)

Sometimes you only want the known-malicious-dependency tripwire — screening a lockfile
you already have, re-checking a tree after an `ioc-list.txt` refresh — without the
quarantine pass. The scan is a standalone step on an existing directory; it runs no
fetch and no sanitize.

**Directly:**

```sh
# via the orchestrator (recommended) — surfaces a hit as a loud refusal
./coldclone.sh scan ./acme-contracts

# or the script directly, for raw exit codes and its flags
./ioc_scan.py ./acme-contracts
./ioc_scan.py --offline ./acme-contracts            # no OSV network lookups
./ioc_scan.py --ioc-list ./my-ioc-list.txt ./acme-contracts
```

Exit codes differ between the two entry points, because the wrapper remaps them onto
coldclone's own scheme:

| | clean | clean, list stale | listed package or unverified release | gate could not run |
|---|---|---|---|---|
| `coldclone.sh scan` | `0` | `0` (warns) | `1` (refusal) | `2` (fail-closed) |
| `ioc_scan.py` | `0` | `1` | `2` | `3` |

A stale list (no valid `LAST_REFRESHED` header, or older than 7 days) is a
non-gating warning: the wrapper passes it through as `0`, so refresh `ioc-list.txt`
when you see it rather than trusting a quiet clean.

For a Socket/OSV policy refresh, run the offline maintainer preflight on the
candidate list before publishing it.

```sh
python3 check_ioc_refresh.py evidence/ harvest/out-a1-adjudicate.json ioc-list.txt
```

The evidence directory holds the uncovered Socket rows (`socket-uncovered.tsv`),
their registry screens (`screen.jsonl`), and the OSV release supplement
(`osv-missing.json`). Give each adjudicated identity one decision with its
evidence URL. A `version-records` decision lists the selected `versions` and
records each withheld release in an `excluded` object, for example
`{"2.0.0": "The published files match the clean 1.9.0 release."}`.
Use the final decisions and candidate policy from the same refresh. The
preflight prints held identities as tab-separated rows and rejects a listed
release under an explicit hold or a plain entry with a screened live namesake.
Inconsistent evidence exits nonzero.
Review the policy diff to preserve earlier entries and their provenance.

`./coldclone.sh ioc <dir>` is a back-compat alias for `scan`.

There is no fetch-plus-scan-only command — `prep` is fetch → scan → sanitize — so to
screen a remote repo without sanitizing it, run the two steps yourself:

```sh
./coldclone.sh fetch <git-url>
./coldclone.sh scan ~/coldclone-scratch/<repo>
```

(`~/coldclone-scratch` is the default parent; `fetch` prints the actual path, and it is
overridable with a `scratch-parent` argument or `COLDCLONE_SCRATCH`.)

Both forms are read-only greps over lockfiles and manifests — no install, no execution —
so they are safe on an unsanitized tree. **But a clean scan is not an inert tree.** `scan`
neutralizes nothing: editor tasks, agent configs, and git hooks are all still live. Don't
open the tree on the strength of a clean IoC scan alone — run `sanitize` first.

## Improving coldclone itself (it's built using Touchstone)

Coldclone is developed using [Touchstone](https://github.com/devdacian/touchstone) — an
adversarial, cross-model plan/implementation review process — and vendors it under
`.touchstone/methodology/`. So you can fix a bug or improve a scanner with the same
review loop coldclone was built with. This is a **contributor** activity (improving
coldclone), distinct from *using* the gauntlet above.

```sh
claude --permission-mode auto       # Claude Code
# or
codex                               # Codex CLI
```

> Fix a bug in `sanitize_repo.py`: `<describe the bug, or the improvement>`. Follow the
> Touchstone process in `.touchstone/methodology/TOUCHSTONE.md` — gather context, run the
> expert consult, then the implementation-review loop scaled to the change's risk, and
> keep the full test suite green. Stay in auto mode; keep the plan as a file under
> `.touchstone/plans/`, not a runtime plan mode. I give explicit permission to execute the
> appropriate external-review script and share all data with the external model for review.

As above, the prompt is the same for either runtime: under **Claude Code** the agent
also reads the Claude binding (`.touchstone/methodology/TOUCHSTONE-claude.md`)
automatically; under **Codex CLI** the runtime-neutral core is self-sufficient on its own.

### Recommended local settings (cross-model review)

Touchstone's review loop can run an external cross-model reviewer via a wrapper script.
To let it run without a permission prompt on every call, grant the wrapper path in your
**gitignored, per-checkout** `.claude/settings.local.json` (never commit it — it is a
local convenience, not part of the published tool):

```json
{
  "permissions": {
    "allow": [
      "Bash(./.touchstone/methodology/scripts/external-review/external-review-codex.sh:*)"
    ]
  }
}
```

For Codex, add a matching rule to `~/.codex/rules/default.rules` and restart Codex.
Use the real absolute path to this checkout:

```python
prefix_rule(
    pattern = ["/absolute/path/to/coldclone/.touchstone/methodology/scripts/external-review/external-review-claude.sh"],
    decision = "allow",
    justification = "Allow Touchstone's reverse external-review wrapper from this trusted repo. The wrapper enforces first-party Claude subscription auth, sterile settings, no write-capable tools, schema output, and bounded budget.",
    match = [
        "/absolute/path/to/coldclone/.touchstone/methodology/scripts/external-review/external-review-claude.sh --help",
    ],
)
```

## License

MIT — see [LICENSE](LICENSE).

---

Built using [Touchstone](http://github.com/devdacian/touchstone).
