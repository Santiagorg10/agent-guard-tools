#!/usr/bin/env node
/* Phase DOC-FRESH-1 — COMMIT-PINNED DOCUMENTATION FRESHNESS.
 *
 *   node scripts/doc-freshness.cjs                 # --check: HARD rules + advisory backlog
 *   node scripts/doc-freshness.cjs --check         # (same; explicit)
 *   node scripts/doc-freshness.cjs --list          # every governed doc + its status, one per line
 *   node scripts/doc-freshness.cjs --json          # machine-readable, for the weekly delta-check
 *   node scripts/doc-freshness.cjs --delta <sha>   # only docs whose deps changed since <sha>, + new docs
 *   node scripts/doc-freshness.cjs --ref <rev>     # evaluate a rev other than HEAD (mutation arms)
 *                                                  # the corpus is read from <rev>'s tree, not the working tree (DOC-FRESH-REF-1)
 *   node scripts/doc-freshness.cjs --prepare-pin <doc> [--paths a,b] [--phase id]   # PREPARE a same-PR pin (never commits)
 *   node scripts/doc-freshness.cjs --prepare-repin <doc> [--paths a,b] [--phase id] # the same, and retire an EXPIRED parking
 *
 * ── WHY ────────────────────────────────────────────────────────────────────────────────────────
 * An external auditor read 1,104 markdown documents across six repositories and could not prove a
 * single one was current. Measured here at `origin/main`, positive-controlled and
 * negative-controlled:
 *     verified-against:  0        <- the finding
 *     type:            467        <- positive control: the query CAN match this corpus
 *     zzz-no-such-key:   0        <- negative control: a synthetic key returns the same 0
 * The zero is verified metadata ABSENCE, not a claim that 561 documents are wrong. It means every
 * "is this page still true?" is a human re-read, and nothing in the corpus can answer it.
 *
 * ── WHAT THIS IS NOT ───────────────────────────────────────────────────────────────────────────
 * 🚫 NOT a second dead-path gate. `scripts/dead-path-gate.cjs` already owns "does a cited path
 * resolve", over the auto-loaded governing surface, with its own baseline and its own printed
 * skip taxonomy. This tool asks a DIFFERENT question — "has the code this doc was verified
 * against MOVED since a human last checked it" — and it asks it only about paths a human
 * EXPLICITLY declared. The `historical` mutation arm exists to prove the distinction holds: a doc
 * that deliberately records retired material cites dead code ON PURPOSE and must stay green.
 *
 * 🔻 DELIBERATE DIVERGENCE FROM THE DESIGN PROPOSAL, stated because a silent one is drift.
 * The proposal specified: "merge explicit `verified-paths` with extracted backticked paths, model classes,
 * route method/path pairs and cross-repo citations". **This version resolves `verified-paths`
 * ONLY.** Three reasons, in ladder order: (1) rung 1 — the pilot is 12 docs, and auto-extraction
 * is only needed to scale to 347; (2) auto-extraction silently WIDENS a doc's dependency set, so
 * an unrelated citation in a long doc reddens it and the author cannot tell why — the pin stops
 * being a human's declaration and becomes a grep's opinion; (3) it would rebuild the dead-path
 * gate inside this one, which is the failure the `historical` arm is written to catch. Extraction
 * is the natural v2 IF the pilot proves the contract; it is registered, not smuggled in.
 *
 * ── THE CONTRACT ───────────────────────────────────────────────────────────────────────────────
 * A governed doc MAY declare, inside its frontmatter fence and nowhere else:
 *
 *     verified-paths: [ backend/routers/signatures/_core.py, backend/models/signatures.py ]
 *     verification-mode: code        # code | prose-only | historical
 *
 * CI-PIN-CHURN-1.S1: only a committed docs/.pins/<DocName>/<PHASE>--<token>.pin
 * supplies the four values repository, sha, verified-at and verified-diff. The
 * newest change to a surviving record along the first parent wins. Two PRs
 * can pin the same doc at the same base and carry without a merge driver.
 *
 * `historical` is MANDATORY for deliberately-retired material and `prose-only` must be EXPLICIT.
 * Neither is ever inferred from a missing field — the corpus already contains CORRECT retirements
 * (`API-Surveys.md`, `Feature-Surveys.md` both carry a ⚠️ RETIRED banner in PROSE), and a
 * detector that reds on those is wrong. Inferring the mode would also make the absence of a field
 * mean two different things, which is R146 — the defect this same phase fixes one file over.
 *
 * ── THE SIX STATUSES (closed set; scripts/lib/doc-corpus.cjs pins the list) ─────────────────────
 *   CLEAN            pinned, sha reachable, every declared path resolves at the pin AND at HEAD,
 *                    and nothing under those paths changed between them
 *   REVIEW_REQUIRED  a declared dependency CHANGED since the pin — or the doc itself was edited
 *                    after its pin without the pin moving. A human re-reads and re-pins
 *   BROKEN_REF       a declared path does not resolve at HEAD (renamed or deleted)
 *   UNPINNED         no record in the store. Advisory only for an allowlisted doc that declares NO mode;
 *                    HARD for a doc with no allowlist entry, and for one that declares `code` (unless its
 *                    entry is a parking): deleting a record never turns a code doc green
 *   HISTORICAL       `verification-mode: historical` — retired on purpose. Never red
 *   UNVERIFIABLE     `verification-mode: prose-only` — declared to have no code dependency
 *
 * ── FAIL-CLOSED ────────────────────────────────────────────────────────────────────────────────
 * A pin whose sha is not 40 hex, is unreachable from HEAD, or sits in a shallow clone is a SETUP
 * ERROR and NEVER `CLEAN`. "I could not check" and "I checked and it is fine" are different facts
 * and only one of them is safe to report green — the same contract CI-5's runner-disk metric
 * follows when it writes nothing rather than a zero it did not measure.
 *
 * ── 🔴 A SETUP ERROR HAS TWO OWNERS, AND THEY GET DIFFERENT EXIT CODES (Phase WF-21, item ①) ────
 * Until WF-21 both causes exited 2, and one exit code cannot carry two verdicts. `pre-push` mapped
 * that single 2 to `gate_skipped`, so the case NOTHING downstream can repair — an author pinning a
 * sha that was never published — was the one waved through locally, while
 * `.github/workflows/doc-integrity.yml` hard-failed on the identical code. One cause, two planes,
 * opposite verdicts, and the disagreement was invisible because both planes looked like they were
 * working.
 *
 *   exit 3  THE AUTHOR'S DEFECT — a human wrote this sha and no environment can fix it: no `sha:`,
 *           not 40 hex, not a commit object here, not reachable from the ref, or a declared path
 *           that did not exist AT the pin. `pre-push` BLOCKS. Fix the pin.
 *   exit 2  THE ENVIRONMENT'S — a shallow clone (asked of `git rev-parse --is-shallow-repository`
 *           since O28.1, NOT stat'd at `.git/shallow`, which a linked worktree never has), no
 *           resolvable main ref, or a parking whose expiry cannot be resolved: reachability is not
 *           decidable at all. `pre-push` SKIPS and names the plane that CAN decide it (CI checks
 *           out with `fetch-depth: 0`). Blocking here would reject a legitimate push for a
 *           condition the pusher did not create and cannot repair.
 *
 * When both are present the AUTHOR's wins: 3 is the actionable one, and a shallow clone never
 * makes a fabricated sha acceptable. `setupExitCode` also defaults an unlabelled setup error to
 * the AUTHOR class, so a future cause added without a `kind` blocks rather than skips — the
 * fail-closed direction. CI is unchanged and deliberately so: it has a full clone, so it has no
 * shallow case, and every non-zero is already a hard failure there.
 *
 * ── 🔴 NEVER PIN TO A COMMIT FROM YOUR OWN UNMERGED BRANCH ─────────────────────────────────────
 * `main` is REBASE-MERGE ONLY (`allow_squash_merge:false`, `required_linear_history:true`), so
 * every branch commit is REWRITTEN to a new sha at merge. A pin naming a sha that exists only on
 * the branch therefore becomes unreachable THE MOMENT THE PR LANDS — deterministically, not
 * occasionally — and this gate is fail-closed, so `main` goes red and STAYS red until a human
 * re-pins. That is not a hypothetical: DOC-FRESH-1's own re-pin commit pointed all seven pilots
 * at `6f9c9eb45c4e`, its own immediate parent on `aud/doc-fresh-1-pinned-freshness`. The rebase
 * rewrote that parent to `ad43a181` and the gate failed on every push to `main` for three runs.
 *
 * ⇒ THE RULE: `sha:` MUST name a commit that is ALREADY an ancestor of `origin/main` when you
 * write it. Check it before you commit — one command, and it is the whole contract:
 *
 *     git merge-base --is-ancestor <sha> origin/main   # exit 0 = safe to pin
 *
 * The awkward case is real: a phase that CHANGES code and documents it in the same PR cannot pin
 * to `main` with a classic pin (the code is not there yet) and cannot pin to its own branch (the
 * sha dies). 🔻 UNTIL PHASE CI-FIX-doc-parking THIS PARAGRAPH TOLD SUCH A DOC TO SIT OUT THE PR ON
 * THE ADVISORY BACKLOG AND BE PINNED AFTERWARDS, and the `[author · NOT ON MAIN]` message below said
 * the same: lanes copied it word for word into allowlist reasons, parked under their OWN phase, and
 * the parking was BORN EXPIRED (the `verified-diff:` section below has the measurement). That
 * recipe is RETRACTED: the doc pins the merge-base AND the delta it read, in the same PR, with
 * `--prepare-pin <doc>`. A pin is a claim about published history; a branch has no published
 * history yet.
 *
 * ⚠️ THIS PARAGRAPH IS PROSE, AND PROSE IS NOT A CONTROL (R83). The control that should have
 * caught it did not: gate 28 treated exit 2 as `gate_skipped`, so the push carrying the doomed pin
 * was WAVED THROUGH locally while CI treated the identical exit 2 as a hard failure. The skip named
 * `backend/tests/test_doc_fresh_1_contract.py` as its compensating control, and that file had NO
 * test for reachability at all (measured at 89b4ed41: 9 tests, `grep -ciE "reachab|shallow"` -> 0).
 * ✅ CLOSED BY PHASE WF-21: an unreachable pin now exits 3 and BLOCKS the push, the shallow case
 * keeps exit 2 and skips naming a plane that can actually decide it, and that same test module
 * gained the six arms it was already being credited for — including the positive control that
 * proves the harness can still fail. The prose above is now backed by a test, which is the only
 * version of it that is a control.
 * 🔻 AND WF-21 CLOSED THE WRONG HALF, which is worth saying plainly. It split exit 2 from exit 3
 * and made an UNREACHABLE-FROM-HEAD pin block. But THE RULE above says "ancestor of origin/main",
 * and a branch-local pin IS reachable from HEAD — so it still read CLEAN and still passed pre-push.
 * Measured at O28 pre-flight on the real detector: a pilot doc pinned at a fresh branch-local
 * commit → CLEAN · exit 0. Model-RouteReassignment.md was re-pinned by six commits across four
 * PRs chasing exactly that, then un-pinned. ✅ CLOSED BY PHASE O28: reachability from MAIN_REF is
 * now its own arm with its own verdict, `[author · NOT ON MAIN]`, exit 3. The sentence three
 * paragraphs up is finally a control rather than advice.
 *
 * ── 🔴 `verified-diff:` — A PIN THAT SURVIVES THE REBASE-MERGE, SO NO PARKING IS BORN EXPIRED ─────
 * (Phase CI-FIX-doc-parking; the core of Phase WF-41.6's design in docs/workflow/WO-WF-MERGE-FLOW-REDESIGN.md)
 *
 * THE FAILURE. A PR that changes code a pinned doc describes AND rewrites the doc has NO satisfiable pin:
 * a merge-base pin sees the PR's own code change (arm (a) below -> REVIEW_REQUIRED) and a branch pin is
 * NOT ON MAIN (`shaProblem`). So every such PR parked its doc with `removal_after_phase: <its own phase>`,
 * and the PR's own `Phase:` trailer satisfies `phaseIsOnMain` — the parking was BORN EXPIRED, red on the
 * very push that landed it. Measured 2026-09-29 -> 10-02: six red windows on `main`, 33 min to 18 h 21 min,
 * each one this detector working as written, each ended by a re-pin PR that edits an allowlist (so it is
 * policy-class: it waits for an independent verifier and a hand-merge).
 *
 * THE KEY. Each record carries:      verified-diff: <sha256 hex | none>
 * It is the hash of exactly the delta the pin's committer READ:
 *     sha256( the sorted `<raw meta>\t<path>` lines of
 *             git diff --raw --no-renames --no-abbrev <sha>..<intro> -- <verified-paths> )
 * `sha` is PUBLISHED history (the merge-base — rule 4 is unchanged) and `intro` is the commit that
 * added or modified the governing record. The records are (mode, old blob, new blob, status, path), NOT
 * `git patch-id`: patch-id is whitespace-blind and indentation is semantics in Python (measured: the same id
 * for `+    y = 2` and `+y = 2`). Blob ids are content, so the hash survives a carry over unrelated paths
 * (`.gitattributes` normalises blobs to LF). `--no-abbrev` is load-bearing: a plain `--raw` abbreviates blob
 * ids to a length that depends on the repository's SIZE, so two clones would disagree. An empty delta is the
 * explicit sentinel `none` — never an absent key.
 *
 * THE VERDICT. Recompute over `sha..intro`: a MISMATCH is REVIEW_REQUIRED (code the committer did
 * not read moved in between — another lane touched those paths first, or a hunk was re-indented in a conflict
 * resolution). A match applies arm (a) over `intro..REF` instead of `sha..REF`, so code that moves AFTER the
 * pin still reds. Arm (b), a doc edit after the pin, is unchanged. A path the delta ADDED is judged at `intro`,
 * not at `sha`. Missing or illegal verified-diff is BROKEN_REF. Body lines credit nothing (R140).
 *
 * THE TOOL. `--prepare-pin <doc>` takes `M = git merge-base HEAD <main>` from the resolver already required
 * above (no new caller), PRINTS the diff `M..HEAD` over the doc's `verified-paths` for the committer to READ,
 * and writes this PR's record. `--prepare-repin <doc>` also deletes the doc's EXPIRED
 * parking entry from the allowlist. Neither ever commits (rule 3: the pin's value is the act of reading, then
 * committing, then an independent verifier re-reading the same diff). A precondition refusal exits 4: the doc or the
 * verified paths carry uncommitted edits (this gate reads committed blobs only), no paths to hash, a path
 * that does not resolve at HEAD, a doc declared historical/prose-only, a parking that has NOT expired (or
 * does not exist) for `--prepare-repin`, an allowlist not in its canonical 2-space form (an edit would
 * reformat other entries). Nothing here is an unattended restamp: a bot that opened re-pin PRs would stamp
 * pins nobody read, which is exactly the green that cannot fail.
 *
 * ── COMMITTED BLOBS ONLY ───────────────────────────────────────────────────────────────────────
 * Every read is `git show <rev>:<path>`, never `fs.readFileSync` of the doc. Not a nicety here:
 * the web lane and the mobile lane are editing this working tree concurrently, so a disk read
 * would make this gate's verdict a function of another lane's half-finished edit — R185, a
 * verdict that is a function of ambient machine state, which WF-12 already paid for once in
 * dead-path-gate.
 *
 * Exit codes: 0 = ok · 1 = hard violation · 2 = setup error the ENVIRONMENT owns (shallow clone,
 * skippable) · 3 = setup error the AUTHOR owns (unreachable/malformed pin, must block). 2 and 3
 * were one code until WF-21; see the FAIL-CLOSED section above for why splitting them was the fix.
 * 4 = a `--prepare-pin` / `--prepare-repin` REFUSAL (usage or precondition; the hook never runs those
 * modes, so 4 never reaches a gate's skip-or-block mapping). An ambiguous PR record exits 2.
 * cwd-independent. Node stdlib + git. No dependency (js-yaml is in no package.json — checked).
 *
 * Every byte this tool prints goes through writeWhole() below, which finishes the write before any
 * process.exit(). See "EVERY BYTE IS WRITTEN BEFORE THE EXIT" for why.
 */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

const {
  REPO, governedDocs, governedDocsFromPaths, VERIFICATION_MODES, FRESHNESS_STATUSES, frontmatterBlock,
} = require("./lib/doc-corpus.cjs");

const ALLOWLIST = path.join(REPO, "scripts", ".doc-freshness-allowlist.json");

// ── EVERY BYTE IS WRITTEN BEFORE THE EXIT (Phase FIX-DOCFRESH-PIPE-1) ───────────────────────────────
// The VEH-EDIT-1 lane diagnosed this from Woodpecker pipeline 1330. On Linux, process.stdout writes to
// a pipe ASYNCHRONOUSLY: the kernel takes what fits in the pipe buffer (64 KiB), libuv queues the rest,
// and process.exit() throws the queue away. So `console.log(big); process.exit(rc)` delivered exactly
// 65,536 bytes of a 65,605-byte --json document to `$(node scripts/doc-freshness.cjs --check --json)`
// in the agent image, and the weekly runner reported «could not parse the detector's JSON». Main's
// document stood at 65,222 bytes, 314 below the cut. Windows pipes are synchronous, so no local run
// could show it.
// The cut is not limited to one big write. Once the pipe is full, every later console.log joins the
// same queue. A reader that falls behind for a moment (a busy CI host) therefore loses the tail of
// line-by-line output too: the --check findings, the --list rows, the diff --prepare-pin prints.
// That is why EVERY output path of this tool, stderr included, goes through writeWhole(), and none
// through console.*. Mixing the two would also reorder the output: fs.writeSync would overtake bytes
// still queued on the stream.
// fs.writeSync hands the kernel every byte before it returns. EAGAIN (a non-blocking pipe that is full)
// waits 5 ms and retries rather than dropping the tail. EPIPE (the reader has gone, as in `| head`)
// stops writing to that fd and keeps the exit code. A terminal keeps the stream path: it is synchronous
// on POSIX, and on Windows it is what renders Unicode in a console.
const WRITE_PAUSE = new Int32Array(new SharedArrayBuffer(4));
const readerGone = new Set();
function writeWhole(fd, text) {
  if (readerGone.has(fd)) return;
  if (require("node:tty").isatty(fd)) { (fd === 2 ? process.stderr : process.stdout).write(text); return; }
  const buf = Buffer.from(text, "utf8");
  for (let off = 0; off < buf.length;) {
    try {
      off += fs.writeSync(fd, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === "EPIPE") { readerGone.add(fd); return; }
      if (e.code !== "EAGAIN") throw e;
      Atomics.wait(WRITE_PAUSE, 0, 0, 5);
    }
  }
}
/** One line to stdout: what `console.log(<one string>)` printed, without the queue. */
function printLine(text) { writeWhole(1, `${text}\n`); }

function die(msg, code) { writeWhole(2, `${msg}\n`); process.exit(code); }

// execFileSync, never a shell string — the sibling gates' reasoning: git args pass literally and
// no cmd.exe-vs-sh quote stripping can mangle a rev or a pathspec.
function git(argv, allowFail) {
  try {
    return execFileSync("git", argv, {
      cwd: REPO, encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", allowFail ? "ignore" : "pipe"],
    });
  } catch (e) { if (allowFail) return null; throw e; }
}

// ── argv ──────────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2);
const has = (f) => argv.includes(f);
const valOf = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : null; };
const REF = valOf("--ref") || "HEAD";
const DELTA_FROM = valOf("--delta");
// Phase CI-FIX-doc-parking — the two PREPARE modes (see "THE TOOL" in the header). `--prepare-pin` with
// no operand is a usage error, never a silent fall-through into --check.
const PREPARE_MODE = has("--prepare-repin") ? "repin" : has("--prepare-pin") ? "pin" : null;
const PREPARE_DOC = PREPARE_MODE ? valOf(PREPARE_MODE === "repin" ? "--prepare-repin" : "--prepare-pin") : null;
const PATHS_ARG = valOf("--paths");
const MODE = PREPARE_MODE ? "prepare" : has("--json") ? "json" : has("--list") ? "list" : "check";

// ── Phase O28 — WHICH REF IS "MAIN", for the survives-the-merge check ─────────
// main is REBASE-MERGE ONLY (measured live at O28 pre-flight: allow_squash_merge:false ·
// allow_rebase_merge:true · required_linear_history:true). Rebase-and-merge REWRITES every branch
// commit to a new sha, so a pin that is reachable from HEAD but not from main names a commit that
// will not exist after the merge. Reachability from HEAD — the only check this file made until
// O28 — is therefore NECESSARY and NOT SUFFICIENT, and the header above has said "MUST be an
// ancestor of origin/main" since DOC-FRESH-1 without anything enforcing it (R83).
//
// 🔻 Phase O28.2 — THE REF IS RESOLVED IN ONE PLACE, `scripts/lib/main-ref.cjs`, AND NOT HERE.
// Until O28.2 this block walked `origin/main` → `main` itself, and the Python second reader
// walked the same two candidates. In Woodpecker's PR clone there is no `origin/main` and the
// local branch named `main` IS the PR head, so the parking expiry judged the branch against
// itself and reddened the REQUIRED check on the first parking ever written (SQ-63). The rule now:
//   --main <ref> / MAIN_REF   explicit; must resolve (never fallen through — O28), and refused
//                                 when it names the checked-out tip in a repo that has an origin
//   origin/main                   the published history a reader on main can actually verify
//   main                          ONLY in a repo with NO remote (a synthetic repo, a bare checkout)
//   ∅ origin present, no origin/main → UNDECIDABLE, with the reason — the ENVIRONMENT's lane
// A checkout where none resolves cannot decide the question — never a pass, never a silent skip
// of just this arm. `MAIN_WHY` carries the resolver's reason into every message below.
const { resolveMainRef } = require("./lib/main-ref.cjs");
const MAIN_FORCED = valOf("--main");
const { ref: MAIN_REF, why: MAIN_WHY } = resolveMainRef({ forced: MAIN_FORCED });

// ── 1. DOC DECLARATION AND PIN RECORD (CI-PIN-CHURN-1.S1) ───────────────────
// R140: only the leading fence declares paths and mode. Prose can demonstrate
// either format without declaring a pin. Legacy inline keys fail even beside a record.
const INLINE_KEY = /^\s*(?:verified-against|repository|sha|verified-at|verified-diff)\s*:/;
const strip = (s) => s.replace(/\s+#.*$/, "").trim().replace(/^["']|["']$/g, "");
function parseFence(body) {
  const lines = (frontmatterBlock(body) || "").split(/\r?\n/);
  const pin = { paths: [], mode: null, inline: lines.some((line) => INLINE_KEY.test(line)) };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let m;
    if ((m = line.match(/^verification-mode:(.*)$/))) { pin.mode = strip(m[1]); continue; }
    if ((m = line.match(/^verified-paths:(.*)$/))) {
      const inline = strip(m[1]);
      if (inline.startsWith("[")) {
        // flow sequence — the shape the Work Order printed
        pin.paths = inline.replace(/^\[|\]$/g, "").split(",").map((s) => strip(s)).filter(Boolean);
      } else {
        // block sequence — the shape the proposal printed. Both are legal YAML and both appear in the
        // governing docs, so accepting only one would reject a correct pin (the R146 shape again).
        for (let j = i + 1; j < lines.length; j++) {
          const li = lines[j].match(/^\s*-\s*(.+)$/);
          if (!li) break;
          pin.paths.push(strip(li[1]));
        }
      }
      continue;
    }
  }
  return pin;
}

// A flat, closed set of scalar fields. Reject duplicates and malformed lines
// instead of picking a value by line order. shaProblem owns missing/invalid shas.
function parseRecord(text) {
  const fields = new Map();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const m = line.match(/^(repository|sha|verified-at|verified-diff):[ \t]*(.*)$/);
    if (!m) return { error: "unknown key or malformed pin record line" };
    if (fields.has(m[1])) return { error: `duplicate record key ${m[1]}` };
    fields.set(m[1], m[2]);
  }
  if (fields.get("repository") !== "Web-App") return { error: "expected repository: Web-App" };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(fields.get("verified-at") || "")) return { error: "expected verified-at: YYYY-MM-DD" };
  return { sha: fields.get("sha"), diff: fields.get("verified-diff") ?? null };
}

// ── 2. FAIL-CLOSED SHA VALIDATION ─────────────────────────────────────────────
const HEX40 = /^[0-9a-f]{40}$/;

// Phase O28.1 — ASK GIT, NEVER THE PATH. This read `fs.existsSync(path.join(REPO, ".git", "shallow"))`
// until O28.1, and in a LINKED WORKTREE `.git` is a FILE pointing at `.git/worktrees/<name>`, so that
// path never exists no matter how shallow the clone is. The probe therefore answered false, the
// shallow gate below fell through to `cat-file`, and the detector reported an AUTHOR fault (exit 3,
// push BLOCKED) for an ENVIRONMENT fault (exit 2, skip). Measured on ONE `--depth 60` clone before
// the fix: the main checkout exited 2 with three `[environment]` lines; a linked worktree of the SAME
// clone exited 3 with the same three docs relabelled `[author] … is not a commit object in this
// repository`. This repo runs ~30 linked worktrees, so the broken half was the common case.
// 🔑 O28 wrote the correct probe into its TEST (`test_doc_fresh_1_contract.py`, *"use rev-parse, not
// `.git/shallow`: in a worktree `.git` is a FILE"*) and never into the detector that test is about.
// 🚫 UNVERIFIABLE IS NEVER `false`. git answering anything but `true`/`false` — an old binary, a
// broken repo, a spawn failure — means we could not decide this clone's depth, and a checkout that
// cannot decide its own depth cannot decide reachability either. That is the ENVIRONMENT's, exit 2.
const SHALLOW = (() => {
  const out = git(["rev-parse", "--is-shallow-repository"], true);
  if (out === null) return null;
  const v = out.trim();
  return v === "true" ? true : v === "false" ? false : null;
})();

// Phase WF-21 — a setup error carries its OWNER, not just its text. `author` is a defect a human
// wrote into a pin and only a human can repair; `environment` is a property of the checkout doing
// the looking. They exit differently (3 vs 2) because `pre-push` has to answer them differently,
// and one exit code cannot carry two verdicts. Returns null, or {why, kind}.
const AUTHOR = "author";
const ENVIRONMENT = "environment";

// `docRel` is the governed doc the pin belongs to, or undefined when no doc is in hand (the `--delta`
// checkpoint). It only feeds the NOT ON MAIN message, so the recipe it prints can name THIS doc's command.
function shaProblem(sha, docRel) {
  const author = (why) => ({ why, kind: AUTHOR });
  if (!sha) return author("no `sha:` in the pin record");
  if (!HEX40.test(sha)) return author(`sha ${JSON.stringify(sha)} is not a full 40-hex commit — an abbreviated sha is ambiguous and a tag or branch MOVES, which would make the pin re-point itself`);
  // ⚠️ THE ORDER IS LOAD-BEARING, AND IT IS NOT THE OBVIOUS ONE. The two checks ABOVE are decidable
  // in a shallow clone — they read the pin's TEXT, not the object graph — so they stay above the
  // shallow gate and keep their AUTHOR verdict there: a malformed sha is the author's defect at any
  // clone depth. Everything BELOW needs the object graph, which a shallow clone does not have. So
  // the shallow gate sits exactly here: after what can still be judged, before what cannot.
  if (SHALLOW !== false) {
    return { kind: ENVIRONMENT, why: SHALLOW === true
      ? `this is a SHALLOW clone (git rev-parse --is-shallow-repository = true), so reachability cannot be decided here — and that is true in a linked WORKTREE of one too, where .git is a FILE and the old .git/shallow probe saw nothing`
      : `this checkout could not report its own clone depth (git rev-parse --is-shallow-repository answered neither true nor false), so reachability cannot be decided here — UNVERIFIABLE is never read as "full clone"` };
  }
  const type = objectType(sha);
  if (!type || type.trim() !== "commit") return author(`sha ${sha.slice(0, 12)} is not a commit object in this repository — either the sha is wrong, or your local ${MAIN_REF || "origin/main"} is stale: \`git fetch origin\` and retry before re-pinning`);
  const reachable = isAncestor(sha, REF);
  if (reachable === null) return author(`sha ${sha.slice(0, 12)} is NOT reachable from ${REF} — it names a commit this history does not contain (a force-push, a foreign fork, or a typo)`);

  // Phase O28 — THE ARM THAT WAS MISSING. Reachable from HEAD is where four PRs got their green,
  // and it is the wrong question: the sha must already be PUBLISHED history, or the merge rewrites
  // it out from under the pin. Its own verdict text, deliberately distinct from BROKEN_REF and from
  // the not-reachable-from-HEAD case above, because until O28 this condition was indistinguishable
  // from an ordinary bad pin — which is why it was chased by hand instead of named.
  if (MAIN_REF === null) return { kind: ENVIRONMENT, why: `no ref can stand for main here — ${MAIN_WHY} — so whether this pin will SURVIVE THE MERGE cannot be decided` };
  const onMain = isAncestor(sha, MAIN_REF);
  if (onMain === null) {
    // 🔻 Phase CI-FIX-doc-parking, fix round 1 — THIS IS THE SENTENCE A LANE IS SHOWN AT THE MOMENT IT NEEDS THE
    // RECIPE, so it is where the retraction has to land. It used to tell a doc whose code ships in the SAME PR to
    // sit out the PR on the advisory backlog and be pinned in a later one; lanes copied that word for word into
    // allowlist reasons as «doc-freshness.cjs's own prescribed path», parked under their OWN phase, and the parking
    // was born expired. The message now names the tool that makes the same-PR pin satisfiable, and says what NOT to
    // do. It is doc-specific, so it is printed only when a doc is in hand (never for a `--delta` checkpoint).
    // 🚫 Do not quote the retired wording back into this file: backend/tests/test_ci_fix_doc_parking_verified_diff.py
    // fails on any fragment of it anywhere in this source, and a retraction that repeats the sentence re-teaches it.
    const samePr = docRel
      ? ` If this PR ALSO changes the code the doc describes, that merge-base pin reads REVIEW_REQUIRED (it sees the PR's own change): ` +
        `run \`node scripts/doc-freshness.cjs --prepare-pin ${docRel}\` — it pins the merge-base, prints the diff you must READ and ` +
        `records its hash as \`verified-diff:\` (which survives the rebase-merge) — then commit its output ALONE, after the doc's text edits. ` +
        `Do NOT park the doc in the allowlist under this PR's own phase: the PR's own \`Phase:\` trailer satisfies the parking's expiry ` +
        `the moment it lands, so main goes red on the very push that lands it.`
      : "";
    return { kind: AUTHOR, tag: "NOT ON MAIN", why:
      `sha ${sha.slice(0, 12)} is reachable from ${REF} but is NOT an ancestor of ${MAIN_REF}. ` +
      `main is rebase-merge only: this commit will be REWRITTEN to a new sha when the PR merges, and the pin will be dead on main ` +
      `the moment it lands. Pin PUBLISHED history instead — \`git merge-base HEAD ${MAIN_REF}\`.${samePr} ` +
      `(If this commit IS on the real main, your ${MAIN_REF} is stale: \`git fetch origin\` and re-run.)` };
  }
  return null;
}

/** 3 if any setup error is the AUTHOR's (block), else 2 if every one is the ENVIRONMENT's (skip).
 *  An unlabelled setup error counts as the AUTHOR's: fail-closed toward blocking, so a cause added
 *  later without a `kind` cannot silently inherit the skippable verdict. */
function setupExitCode(errors) {
  return errors.some((r) => r.setupKind !== ENVIRONMENT) ? 3 : 2;
}

// ── 3. BATCHED BLOB READS ─────────────────────────────────────────────────────
// 🔻 ONE FORK FOR THE WHOLE CORPUS, NOT ONE PER DOC — measured, not assumed.
// The first working version called `git show` per document. On Windows that is 347 process
// spawns and the run did not finish inside 120 s, which for a pre-push gate is the same as not
// existing: a gate slow enough to be skipped is a gate nobody runs. `git cat-file --batch`
// streams every blob over one stdin/stdout pair.
//
// RUNG 2, and the precedent is in this repo: `dead-path-gate.cjs` batches `git check-ignore
// --stdin` for exactly this reason and says so in its own comment — "--stdin batches every path
// into ONE fork rather than one per citation". Same problem, same answer, no new idea.
//
// The `--batch` wire format is `<sha> <type> <size>\n<size bytes>\n`, or `<spec> missing\n` for
// an object that is not there — so a missing blob is DATA in the same stream, never an exception,
// which is what makes one call able to answer 347 questions.
// CI-PIN-CHURN-1 S-F1: the request is ONE LINE per spec, and the answers are matched to the specs by
// position. A spec holding a CR or LF becomes two requests, and every later answer lands on the wrong
// doc (a stale doc read another file's `historical` fence and --check exited 0). Never send one.
const LINE_BREAK = /[\r\n]/;
function batchBlobs(specs) {
  const out = new Map();
  if (!specs.length) return out;
  const bad = specs.find((s) => LINE_BREAK.test(s));
  if (bad !== undefined) die(`[X] refusing to read ${JSON.stringify(bad)}: a CR or LF in a git cat-file --batch request shifts every later answer onto the wrong doc`, 1);
  const raw = execFileSync("git", ["cat-file", "--batch"], {
    cwd: REPO, input: specs.join("\n") + "\n", maxBuffer: 512 * 1024 * 1024,
    encoding: null, stdio: ["pipe", "pipe", "ignore"],
  });
  let off = 0, i = 0;
  while (off < raw.length && i < specs.length) {
    const nl = raw.indexOf(0x0a, off);
    if (nl === -1) break;
    const header = raw.slice(off, nl).toString("utf8");
    off = nl + 1;
    if (/ missing$/.test(header)) { out.set(specs[i++], null); continue; }
    const size = parseInt(header.split(" ")[2], 10);
    out.set(specs[i++], raw.slice(off, off + size).toString("utf8"));
    off += size + 1;                       // trailing newline git appends after the payload
  }
  return out;
}

// ── 3-ter. THE PIN IN FORCE (CI-PIN-CHURN-1.S1) ─────────────────────────────
const STORE = "docs/.pins";
const pinDir = (rel) => `${STORE}/${path.posix.basename(rel, ".md")}`;
const isRecord = (file, dir) => path.posix.dirname(file) === dir && file.endsWith(".pin");

// Batch the tree lookup and history walk across the corpus (DOCFRESH-FAST-1).
// Restrict the walk to records still present at ref *before* choosing the newest
// AM. A prune, an identical sha, file name order and timestamps decide nothing.
// The same log gives rule 3's intro..ref doc commits, newest first.
function readStore(docs, ref) {
  const states = new Map();
  const byDir = new Map();
  for (const rel of docs) {
    const state = { rel, files: [], after: [] };
    states.set(rel, state);
    byDir.set(pinDir(rel), state);
  }
  if (!states.size) return states;
  const fail = (why) => die(`[X] UNVERIFIABLE — cannot read the pin store at ${ref}: ${why}`, 2);
  const tree = git(["ls-tree", "-rz", ref, "--", STORE], true);
  if (tree === null) fail("git ls-tree failed");
  const live = new Map();
  for (const entry of tree.split("\0")) {
    if (!entry) continue;
    const tab = entry.indexOf("\t");
    if (tab < 0) fail("malformed ls-tree entry");
    const file = entry.slice(tab + 1);
    const state = byDir.get(path.posix.dirname(file));
    if (!state || !file.endsWith(".pin")) continue;
    state.files.push(file);
    if (!entry.startsWith("100") || /[\r\n]/.test(file)) state.storeError = "invalid pin filename or file type";
    live.set(file, state);
  }
  if (!live.size) return states;

  const scope = docs.length === 1 ? [pinDir(docs[0]), docs[0]]
    : [STORE, ...new Set([...live.values()].map((s) => path.posix.dirname(s.rel)))];
  const log = git(["--literal-pathspecs", "log", "--first-parent", "--diff-merges=first-parent", "--root",
    "--no-show-signature", "--no-color", "--no-renames", "--name-status", "-z", "--format=%H", ref, "--", ...scope], true);
  if (log === null) fail("git log --first-parent failed");
  // NUL-separated commit id followed by status/path pairs. Git prefixes the
  // first status of each commit with LF. A path itself can contain whitespace.
  const tokens = log.split("\0");
  let commit;
  for (let i = 0; i < tokens.length - 1; i++) {
    const status = tokens[i].replace(/^\n/, "");
    if (HEX40.test(status)) { commit = status; continue; }
    if (!commit || !/^[ADMT]$/.test(status) || !tokens[i + 1]) fail("malformed git log entry");
    const file = tokens[++i];
    const doc = states.get(file);
    if (doc && doc.files.length && !doc.intro) doc.after.push(commit);
    const state = live.get(file);
    if (!state || (status !== "A" && status !== "M")) continue;
    if (state.intro === commit) state.storeError = `ambiguous pin records in ${commit}: ${state.file}, ${file}`;
    if (state.intro) continue;
    state.file = file;
    state.intro = commit;
    // The doc and the record may be in the very same commit, in either order.
    if (state.after[0] === commit) state.after.shift();
  }

  const pinned = [...states.values()].filter((s) => s.files.length && !s.storeError);
  for (const s of pinned) if (!s.file) fail(`no introduction found for ${s.rel}`);
  // cat-file --batch reads exactly the committed ref:path blobs git show would.
  const blobs = batchObjects(pinned.map((s) => `${ref}:${s.file}`));
  if (!blobs) fail("git cat-file failed");
  for (const s of pinned) {
    const blob = blobs.get(`${ref}:${s.file}`);
    if (!blob || blob.type !== "blob") fail(`missing or unreadable record ${s.file}`);
    s.text = blob.buf.toString("utf8");
    Object.assign(s, parseRecord(s.text));
  }
  return states;
}

// ── 3-quater. THE VERIFIED DELTA (Phase CI-FIX-doc-parking — see "`verified-diff:`" in the header) ──
// `git diff --raw -z` so a path with a space, a quote or a non-ASCII byte is one record and never a
// quoted string; `--no-renames` so rename detection (a similarity heuristic) cannot change the records;
// `--no-abbrev` because a plain --raw abbreviates blob ids to a length that depends on the repository's
// size; `--no-ext-diff` so a configured external differ cannot touch the output. Records are sorted by
// path on code units — never `localeCompare`, which is locale-dependent and would make the hash a
// function of the machine.
const VERIFIED_DIFF_NONE = "none";
const VERIFIED_DIFF_RE = /^[0-9a-f]{64}$/;

function rawDelta(from, to, paths) {
  // DOCFRESH-FAST-1-1211: the same records, read from the trees in one batch (section 3-sexies).
  const primed = _deltaCache.get(deltaKey(from, to, paths));
  if (primed) return primed.map((r) => ({ path: r.path, line: r.line })).sort(byPathThenLine);
  // --literal-pathspecs (S-F4): a declared path is a NAME. As a pathspec, `:(exclude)x` or a glob would
  // change what is diffed, and a hand-written record could then hide a code change behind it.
  const out = git(["--literal-pathspecs", "diff", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff", "-z", `${from}..${to}`, "--", ...paths], true);
  if (out === null) return null;
  const parts = out.split("\0").filter((s) => s.length);          // [":meta", "path", ":meta", "path", ...]
  const recs = [];
  for (let i = 0; i + 1 < parts.length; i += 2) recs.push({ path: parts[i + 1], line: `${parts[i]}\t${parts[i + 1]}` });
  recs.sort(byPathThenLine);
  return recs;
}
function byPathThenLine(a, b) { return a.path < b.path ? -1 : a.path > b.path ? 1 : a.line < b.line ? -1 : a.line > b.line ? 1 : 0; }

/** `none` for an empty delta, else the sha256 hex of the sorted record lines; null = git could not answer. */
function verifiedDiffOf(from, to, paths) {
  const recs = rawDelta(from, to, paths);
  if (recs === null) return null;
  if (recs.length === 0) return VERIFIED_DIFF_NONE;
  return crypto.createHash("sha256").update(recs.map((r) => r.line).join("\n") + "\n").digest("hex");
}

// ── 3-bis. THE PER-DOC VERDICT ────────────────────────────────────────────────
const _blobCache = new Map();
const _existCache = new Map();
function blobAt(rev, rel) {
  const k = `${rev}:${rel}`;
  if (_blobCache.has(k)) return _blobCache.get(k);
  const v = git(["show", k], true);
  _blobCache.set(k, v);
  return v;
}
function pathExistsAt(rev, rel) {
  const k = `${rev}:${rel}`;
  if (_existCache.has(k)) return _existCache.get(k);
  const v = git(["cat-file", "-e", k], true) !== null;
  _existCache.set(k, v);
  return v;
}

// ── 3-quinquies. THE VERDICT FOR A PIN THAT CARRIES `verified-diff` (Phase CI-FIX-doc-parking) ──────
// Called from evaluate() AFTER the common checks (a legal mode, a 40-hex sha that is an
// ancestor of REF and of main, at least one declared path, every declared path resolving at REF).
function evaluateVerifiedDiff(rel, pin) {
  const fix = `node scripts/doc-freshness.cjs --prepare-pin ${rel}`;
  if (pin.diff !== VERIFIED_DIFF_NONE && !VERIFIED_DIFF_RE.test(pin.diff)) {
    return { rel, status: "BROKEN_REF", hard: true, paths: pin.paths,
      why: `ILLEGAL verified-diff ${JSON.stringify(pin.diff)} — it must be 64 lowercase hex (the sha256 of the delta the pin's committer read) or the sentinel \`none\`. Regenerate it: ${fix}` };
  }
  const { intro, after } = pin;
  // The doc is judged against the code AS THE COMMITTER SAW IT — the base plus the delta — so a path the
  // delta ADDED legitimately does not exist at `sha`; it must exist at `intro`.
  const absentAtIntro = pin.paths.filter((p) => !pathExistsAt(intro, p));
  if (absentAtIntro.length) {
    return { rel, status: "SETUP", setup: true, setupKind: AUTHOR,
      why: `declared path(s) did not exist at ${intro.slice(0, 12)} — the commit that introduced the pin, where its delta was read: ${absentAtIntro.join(", ")} — the pin cannot have been verified` };
  }
  const got = verifiedDiffOf(pin.sha, intro, pin.paths);
  if (got === null) {
    return { rel, status: "SETUP", setup: true, setupKind: ENVIRONMENT,
      why: `UNVERIFIABLE — \`git diff --raw ${pin.sha.slice(0, 12)}..${intro.slice(0, 12)}\` failed, so the delta the committer read cannot be recomputed` };
  }
  if (got !== pin.diff) {
    const said = pin.diff === VERIFIED_DIFF_NONE ? "an EMPTY delta" : pin.diff.slice(0, 12);
    const now = got === VERIFIED_DIFF_NONE ? "EMPTY" : got.slice(0, 12);
    return { rel, status: "REVIEW_REQUIRED", hard: true, paths: pin.paths,
      why: `verified-diff MISMATCH — the delta ${pin.sha.slice(0, 12)}..${intro.slice(0, 12)} over the declared paths is ${now}, but the pin says its committer read ${said}: code the committer did not read moved between the pin's base and the commit that introduced it (another lane touched these paths first, or a hunk was re-indented in a conflict resolution). Re-read it and re-pin: ${fix}` };
  }
  // The delta is the one that was read. From here it is arm (a) again, starting where the human looked.
  const moved = nameStatus(intro, REF, pin.paths);
  if (moved === null) {
    return { rel, status: "SETUP", setup: true, setupKind: ENVIRONMENT,
      why: `UNVERIFIABLE — \`git diff ${intro.slice(0, 12)}..${REF} -- <verified-paths>\` failed, so whether the code moved after the pin cannot be decided (this arm fails CLOSED: no answer is not "no change")` };
  }
  const changed = moved.split("\n").map((s) => s.trim()).filter(Boolean);
  if (changed.length) {
    return { rel, status: "REVIEW_REQUIRED", hard: true, why: `dependency changed since ${intro.slice(0, 12)} — the commit that introduced the pin: ${changed.join(" · ")}`, paths: pin.paths };
  }
  if (after.length) {
    const oldest = after[after.length - 1];
    const more = after.length > 1 ? ` (and ${after.length - 1} more)` : "";
    return { rel, status: "REVIEW_REQUIRED", hard: true, paths: pin.paths,
      why: `the doc was edited in ${oldest.slice(0, 12)}${more} after ${intro.slice(0, 12)} — the commit that introduced pin ${pin.sha.slice(0, 12)} + verified-diff, where a human last looked — without the pin moving: a text edit cannot restamp its own verification. Re-read the doc and re-pin it (${fix}) in a commit AFTER the edits` };
  }
  return { rel, status: "CLEAN", paths: pin.paths,
    why: `${pin.paths.length} path(s) unchanged since ${intro.slice(0, 12)}; verified-diff ${pin.diff === VERIFIED_DIFF_NONE ? "none" : pin.diff.slice(0, 12)} matches ${pin.sha.slice(0, 12)}..${intro.slice(0, 12)}` };
}

// ── 3-sexies. ONE PASS PER QUESTION, NOT ONE SPAWN PER DOC (Phase DOCFRESH-FAST-1-1211) ─────────────
// WHY. A full --check spawned ~16 git processes per pinned doc (measured at 58a67c119: 1,538 spawns
// for 94 pinned docs, 37 s on a Linux node, 986-1,693 s on the Windows laptop, where one process start
// costs 100-400 ms). Every push paid it.
// readStore() batches the first-parent walk and blob reads. The remaining
// checks use caches filled by a fixed number of git processes:
//   objectType(sha)      <- one `cat-file --batch-check` for types and path existence
//   isAncestor(sha, ref) <- one `rev-list --parents <ref> <main>`, walked into two ancestor Sets
//   rawDelta()/diff      <- the declared paths' TREE ENTRIES at both revs, read by `cat-file --batch`,
//                           one round per directory level below a declared directory
// 🔒 THE EXACTNESS RULE. A cache holds an answer only when it is the answer git would give; anything it
// cannot reproduce exactly is LEFT OUT, and the question then goes to the same git command as before:
//   · "moved" is still a TREE comparison of the pin and the ref, never a list of commits that touched a
//     path: a path that changed and changed back has the same entry (mode + object id) at both ends and
//     is unchanged, exactly as `git diff` says. A log of touches would red it; this does not.
//   · `git diff --name-status` prints rename pairs (diff.renames), so its TEXT is only ever taken from
//     git: the cache answers the empty case (no leaf differs => git prints nothing) and a doc whose
//     paths DID move spawns the old command for its exact lines. That is one spawn per doc that is
//     already a finding, and none on a green tree.
//   · a declared path that is not a plain repo path (glob characters, `:` magic, `./`, `..`, a
//     backslash, whitespace at the ends), a gitlink, or a doc path that turns into a directory is
//     answered by the old command.
// Every primer is wrapped: a git failure, an unexpected byte in a reply, or a thrown error leaves its
// cache empty, and the old per-doc command runs. A fast path can be absent; it can never be different.
const _typeCache = new Map();     // sha -> type string, or null (missing)
const _ancestors = new Map();     // ref name -> Set of every commit reachable from it (inclusive)
const _deltaCache = new Map();    // deltaKey -> leaf records, exact (see leafDelta)
const _phaseOnMain = new Map();   // parking phase id -> boolean

function objectType(sha) {
  if (_typeCache.has(sha)) return _typeCache.get(sha);
  return git(["cat-file", "-t", sha], true);
}
/** `""` when `sha` is an ancestor of (or is) `ref`, null otherwise — what `merge-base --is-ancestor` returned. */
function isAncestor(sha, ref) {
  const set = _ancestors.get(ref);
  if (set) return set.has(sha) ? "" : null;
  return git(["merge-base", "--is-ancestor", sha, ref], true);
}
function deltaKey(from, to, paths) { return `${from}\0${to}\0${paths.join("\0")}`; }
/** What `git diff --name-status <from>..<to> -- <paths>` printed (null when it failed). */
function nameStatus(from, to, paths) {
  const primed = _deltaCache.get(deltaKey(from, to, paths));
  if (primed && primed.length === 0) return "";
  return git(["--literal-pathspecs", "diff", "--name-status", `${from}..${to}`, "--", ...paths], true);   // S-F4, as rawDelta
}

/** `git cat-file --batch` over `specs`: Map spec -> {id, type, buf} | null (missing/ambiguous). null if git failed. */
function batchObjects(specs) {
  const uniq = [...new Set(specs)];
  const out = new Map();
  if (!uniq.length) return out;
  if (uniq.some((s) => LINE_BREAK.test(s))) return null;   // S-F1: positional answers; the caller fails or falls back
  let raw;
  try {
    raw = execFileSync("git", ["cat-file", "--batch"], {
      cwd: REPO, input: uniq.join("\n") + "\n", maxBuffer: 1024 * 1024 * 1024,
      encoding: null, stdio: ["pipe", "pipe", "ignore"],
    });
  } catch (e) { return null; }
  let off = 0;
  for (const spec of uniq) {
    const nl = raw.indexOf(0x0a, off);
    if (nl === -1) return null;
    const header = raw.slice(off, nl).toString("utf8");
    off = nl + 1;
    const m = header.match(/^([0-9a-f]{40}) ([a-z]+) (\d+)$/);
    if (!m) {
      // `missing` is an answer; anything else (ambiguous, a 64-hex object format, a line we do not
      // know) is not, and reading it as "absent" could turn a changed path into an unchanged one.
      if (header === `${spec} missing`) { out.set(spec, null); continue; }
      return null;
    }
    const size = parseInt(m[3], 10);
    if (off + size > raw.length) return null;
    out.set(spec, { id: m[1], type: m[2], buf: raw.subarray(off, off + size) });
    off += size + 1;
  }
  return out;
}

/** `git cat-file --batch-check` over `specs`: Map spec -> header line ("" when git printed none). null if git failed. */
function batchCheck(specs) {
  const uniq = [...new Set(specs)];
  const out = new Map();
  if (!uniq.length) return out;
  if (uniq.some((s) => LINE_BREAK.test(s))) return null;   // S-F1: positional answers; per-object queries instead
  let text;
  try {
    text = execFileSync("git", ["cat-file", "--batch-check"], {
      cwd: REPO, input: uniq.join("\n") + "\n", maxBuffer: 64 * 1024 * 1024,
      encoding: "utf8", stdio: ["pipe", "pipe", "ignore"],
    });
  } catch { return null; }  // fall back to per-object queries
  const lines = text.split("\n").filter(Boolean);
  uniq.forEach((sp, i) => out.set(sp, lines[i] || ""));
  return out;
}

// Git's own canon_mode(): a tree entry's mode as diff and log print it.
function canonMode(octal) {
  const m = parseInt(octal, 8);
  const fmt = m & 0o170000;
  const c = fmt === 0o100000 ? (0o100000 | ((m & 0o100) ? 0o755 : 0o644))
    : fmt === 0o120000 ? 0o120000 : fmt === 0o040000 ? 0o040000 : 0o160000;
  return c.toString(8).padStart(6, "0");
}
const MODE_TREE = "040000", MODE_LINK = "120000", MODE_GITLINK = "160000", MODE_NONE = "000000";
const ZERO_ID = "0".repeat(40);
/** Parse a binary tree object into Map name -> {mode, id}. */
function parseTree(buf) {
  const entries = new Map();
  let off = 0;
  while (off < buf.length) {
    const sp = buf.indexOf(0x20, off);
    const nul = buf.indexOf(0x00, sp + 1);
    if (sp === -1 || nul === -1 || nul + 21 > buf.length) throw new Error("unparseable tree object");
    const mode = canonMode(buf.slice(off, sp).toString("ascii"));
    const name = buf.slice(sp + 1, nul).toString("utf8");
    entries.set(name, { mode, id: buf.slice(nul + 1, nul + 21).toString("hex") });
    off = nul + 21;
  }
  return entries;
}
const fmtOf = (mode) => mode.slice(0, 2);   // "10" regular · "12" symlink · "16" gitlink · "04" tree

/** A declared path the tree reader may answer for: plain segments, at most one trailing "/". */
function plainPath(p) {
  if (typeof p !== "string" || !p.length || p !== p.trim()) return null;
  if (/[*?[\]\\:\n\r\t"]/.test(p) || p.startsWith("/")) return null;
  const dirOnly = p.endsWith("/");
  const segs = (dirOnly ? p.slice(0, -1) : p).split("/");
  if (segs.some((s) => !s.length || s === "." || s === "..")) return null;
  return { segs, dirOnly };
}

const _treeSpec = new Map();   // "<rev>:<dir>" -> Map entries | null (absent / not a tree)
const _treeId = new Map();     // tree id -> Map entries
const INEXACT = Symbol("inexact");

/** The leaf records `git diff --raw --no-renames --no-abbrev <from>..<to> -- <paths>` prints, or INEXACT,
 *  or undefined with the missing tree specs added to `need`. Same record shape as rawDelta(). */
function leafDelta(from, to, paths, need) {
  const recs = new Map();
  let incomplete = false;
  const treeAt = (rev, dirSegs) => {
    const spec = dirSegs.length ? `${rev}:${dirSegs.join("/")}` : `${rev}^{tree}`;
    if (!_treeSpec.has(spec)) { need.add(spec); incomplete = true; return undefined; }
    return _treeSpec.get(spec);
  };
  const entriesOf = (id) => {
    if (!_treeId.has(id)) { need.add(id); incomplete = true; return undefined; }
    return _treeId.get(id);
  };
  const leaf = (p, a, b) => {
    // a/b: {mode,id} of a NON-tree entry, or null
    if (a && b && a.mode === b.mode && a.id === b.id) return true;
    if ((a && a.mode === MODE_GITLINK) || (b && b.mode === MODE_GITLINK)) return false;   // submodule ignore rules: git's call
    const status = !a ? "A" : !b ? "D" : fmtOf(a.mode) !== fmtOf(b.mode) ? "T" : "M";
    const meta = `:${a ? a.mode : MODE_NONE} ${b ? b.mode : MODE_NONE} ${a ? a.id : ZERO_ID} ${b ? b.id : ZERO_ID} ${status}`;
    recs.set(p, { path: p, line: `${meta}\t${p}` });
    return true;
  };
  // Compare two entries at path p (either may be null; trees are walked to their leaves).
  const walk = (p, a, b) => {
    if (a && b && a.mode === b.mode && a.id === b.id) return true;
    const aTree = a && a.mode === MODE_TREE, bTree = b && b.mode === MODE_TREE;
    if (!aTree && !bTree) return leaf(p, a, b);
    if (!aTree && a && !leaf(p, a, null)) return false;
    if (!bTree && b && !leaf(p, null, b)) return false;
    const ea = aTree ? entriesOf(a.id) : new Map();
    const eb = bTree ? entriesOf(b.id) : new Map();
    if (ea === undefined || eb === undefined) return true;
    for (const name of new Set([...ea.keys(), ...eb.keys()])) {
      if (!walk(`${p}/${name}`, ea.get(name) || null, eb.get(name) || null)) return false;
    }
    return true;
  };
  for (const raw of paths) {
    const pp = plainPath(raw);
    if (!pp) return INEXACT;
    const dir = pp.segs.slice(0, -1), name = pp.segs[pp.segs.length - 1];
    const ta = treeAt(from, dir), tb = treeAt(to, dir);
    if (ta === undefined || tb === undefined) continue;
    const a = ta ? ta.get(name) || null : null, b = tb ? tb.get(name) || null : null;
    if (pp.dirOnly && ((a && a.mode !== MODE_TREE) || (b && b.mode !== MODE_TREE))) return INEXACT;
    if (!walk(pp.segs.join("/"), a, b)) return INEXACT;
  }
  return incomplete ? undefined : [...recs.values()];
}

/** Fill _deltaCache for every job [from, to, paths]: rounds of one `cat-file --batch` each. */
function primeDeltas(jobs) {
  let pending = jobs.filter(([f, t, ps]) => !_deltaCache.has(deltaKey(f, t, ps)));
  for (let round = 0; pending.length && round < 64; round++) {
    const need = new Set();
    const next = [];
    for (const job of pending) {
      const r = leafDelta(job[0], job[1], job[2], need);
      if (r === INEXACT) continue;
      if (r === undefined) { next.push(job); continue; }
      _deltaCache.set(deltaKey(job[0], job[1], job[2]), r);
    }
    pending = next;
    if (!need.size) break;
    const got = batchObjects([...need]);
    if (got === null) return;
    for (const spec of need) {
      const o = got.get(spec);
      const entries = o && o.type === "tree" ? parseTree(o.buf) : null;
      if (HEX40.test(spec)) { if (entries) _treeId.set(spec, entries); else return; }   // a tree id we were handed must read
      else {
        _treeSpec.set(spec, entries);
        if (entries) _treeId.set(o.id, entries);
      }
    }
  }
}

/** The ancestor Sets: one `rev-list --parents` of REF and MAIN_REF, walked breadth-first per tip. */
function primeAncestry(tips) {
  const shas = tips.map((t) => t.sha);
  let out;
  try {
    out = execFileSync("git", ["rev-list", "--parents", ...new Set(shas)], {
      cwd: REPO, encoding: "utf8", maxBuffer: 1024 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"],
    });
  } catch (e) { return; }
  const parents = new Map();
  for (const line of out.split("\n")) {
    if (!line) continue;
    const ids = line.split(" ");
    if (!ids.every((s) => HEX40.test(s))) return;
    parents.set(ids[0], ids.slice(1));
  }
  for (const { name, sha } of tips) {
    const seen = new Set([sha]);
    const queue = [sha];
    while (queue.length) {
      const c = queue.pop();
      const ps = parents.get(c);
      if (!ps) return;                       // rev-list did not list a commit it must have: trust nothing
      for (const p of ps) if (!seen.has(p)) { seen.add(p); queue.push(p); }
    }
    _ancestors.set(name, seen);
  }
}

/** Prime the path, ancestry and delta caches for code-mode records. */
function primeFastPaths(declarations) {
  const pins = [...declarations.values()].filter((p) => p.mode === "code" && p.intro && HEX40.test(p.sha));
  if (!pins.length) return;
  const existSpecs = [];
  for (const pin of pins) {
    for (const p of pin.paths) existSpecs.push(`${REF}:${p}`, `${pin.intro}:${p}`);
  }
  const tipSpecs = [`${REF}^{commit}`].concat(MAIN_REF !== null ? [`${MAIN_REF}^{commit}`] : []);
  const shaSpecs = pins.map((pin) => pin.sha);
  const checked = batchCheck(existSpecs.concat(shaSpecs, tipSpecs));
  if (checked === null) return;
  for (const sp of existSpecs) if (!_existCache.has(sp)) _existCache.set(sp, !!checked.get(sp) && !/ missing$/.test(checked.get(sp)));
  // A cache miss leaves the question to the per-doc git call.
  try { primePinned(pins, checked, tipSpecs, shaSpecs); } catch (e) { /* fall back, never differ */ }
}

function primePinned(pins, checked, tipSpecs, shaSpecs) {
  for (const sha of shaSpecs) {
    const m = (checked.get(sha) || "").match(/^([0-9a-f]{40}) ([a-z]+) \d+$/);
    // `cat-file -t` printed the type and a newline; a missing object made it fail (null)
    if (m && m[1] === sha) _typeCache.set(sha, `${m[2]}\n`);
    else if (/ missing$/.test(checked.get(sha) || "")) _typeCache.set(sha, null);
  }
  // 2. ancestry, only where shaProblem() would ask it (a full clone)
  if (SHALLOW === false) {
    const tipOf = (spec) => { const m = (checked.get(spec) || "").match(/^([0-9a-f]{40}) commit \d+$/); return m ? m[1] : null; };
    const tips = [{ name: REF, sha: tipOf(tipSpecs[0]) }];
    if (MAIN_REF !== null) tips.push({ name: MAIN_REF, sha: tipOf(tipSpecs[1]) });
    if (tips.every((t) => t.sha)) primeAncestry(tips);
  }
  const jobs = [];
  for (const { sha, intro, paths } of pins) {
    if (paths.length) jobs.push([sha, intro, paths], [intro, REF, paths]);
  }
  primeDeltas(jobs);
}

function evaluate(rel) {
  const pin = declarations.get(rel);
  if (!pin) return { rel, status: "UNPINNED", why: `not present at ${REF} (uncommitted — this gate reads committed blobs only)` };
  if (pin.inline) return { rel, status: "BROKEN_REF", hard: true,
    why: `the pin lives in ${pinDir(rel)}/; a fence pin is no longer read. Run node scripts/doc-freshness.cjs --prepare-pin ${rel}` };
  if (pin.storeError || pin.error) return { rel, status: "BROKEN_REF", hard: true,
    why: `${pin.file || pinDir(rel)}: ${pin.storeError || pin.error}` };
  if (!pin.file && !pin.mode) return { rel, status: "UNPINNED", why: `no record in ${pinDir(rel)}/` };
  // S-F2: a doc that DECLARES `code` and has no record is HARD, even on the permanent backlog; otherwise
  // `git rm` of a stale doc's record turns a REVIEW_REQUIRED into an advisory UNPINNED. A parking is the one
  // sanctioned exemption, and its own expiry is enforced in section 4-bis.
  if (!pin.file && pin.mode === "code") {
    return parked.has(rel) ? { rel, status: "UNPINNED", why: `no record in ${pinDir(rel)}/ (parked)` }
      : { rel, status: "UNPINNED", hard: true, why: `declares \`verification-mode: code\` but has no record in ${pinDir(rel)}/ — deleting a record never clears a code doc, and only a parking exempts one. Re-read the doc and run node scripts/doc-freshness.cjs --prepare-pin ${rel}` };
  }

  // mode is MANDATORY once a pin block exists, and illegal values are HARD — a typo here silently
  // changes what the doc claims about itself, which is the defect class this phase also fixes in
  // doc-integrity-gate's `audience:`.
  if (!pin.mode) return { rel, status: "BROKEN_REF", hard: true, why: `declares a pin but no \`verification-mode:\` — it is MANDATORY and never inferred. Legal values: ${VERIFICATION_MODES.join(" | ")}` };
  if (!VERIFICATION_MODES.includes(pin.mode)) {
    return { rel, status: "BROKEN_REF", hard: true, why: `ILLEGAL verification-mode ${JSON.stringify(pin.mode)} — legal values are ${VERIFICATION_MODES.join(" | ")}` };
  }

  // `historical` short-circuits BEFORE any path resolution. This is the whole point of the mode:
  // API-Surveys.md cites `backend/routers/surveys.py`, deleted in Phase 75.3, and that citation
  // is the RECORD WORKING. Checking its paths would make this a rival dead-path gate that reds on
  // a correct document.
  if (pin.mode === "historical") return { rel, status: "HISTORICAL", why: "retired on purpose — dead citations here are the record, not rot" };
  if (pin.mode === "prose-only") return { rel, status: "UNVERIFIABLE", why: "explicitly declared to have no code dependency" };

  // mode === "code" from here: the sha must hold up.
  const problem = shaProblem(pin.sha, rel);
  if (problem) return { rel, status: "SETUP", setup: true, setupKind: problem.kind, setupTag: problem.tag || null, why: problem.why };
  if (!pin.paths.length) return { rel, status: "BROKEN_REF", hard: true, why: "`verification-mode: code` with an EMPTY `verified-paths:` — a pin that declares no dependency can never go stale, which is a green that cannot fail (R192)" };

  // BROKEN_REF: a declared path that no longer resolves at HEAD.
  const gone = pin.paths.filter((p) => !pathExistsAt(REF, p));
  if (gone.length) return { rel, status: "BROKEN_REF", hard: true, why: `declared path(s) do not resolve at ${REF}: ${gone.join(", ")}`, paths: pin.paths };

  return evaluateVerifiedDiff(rel, pin);
}

// ── 4. THE ADVISORY BACKLOG ALLOWLIST ─────────────────────────────────────────
// Per-file with an owner and a reason — the proposal's shape, and the only one that does not collide with
// three live lanes. Deliberately NOT an aggregate count: `.doc-integrity-baseline.json`'s own
// prose admits that a per-rule count lets a fix-one/break-one net zero delta, so the next
// regression rides in free. A per-file list cannot do that.
// Under --ref the allowlist is read from REF too (DOC-FRESH-REF-1): the verdict on a rev must not depend on the
// checkout's copy. A rev that has no allowlist FAILS (exit 2), same as a missing file.
let allowText = null;
if (valOf("--ref")) {
  allowText = git(["show", `${REF}:scripts/.doc-freshness-allowlist.json`], true);
  if (allowText === null) die(`[X] allowlist not found at ${REF}:scripts/.doc-freshness-allowlist.json — a missing allowlist FAILS rather than reading as "nothing is exempt".`, 2);
} else if (!fs.existsSync(ALLOWLIST)) {
  die(`[X] allowlist not found: ${ALLOWLIST} — a missing allowlist FAILS rather than reading as "nothing is exempt".`, 2);
}
let allow;
try { allow = JSON.parse(allowText !== null ? allowText : fs.readFileSync(ALLOWLIST, "utf8")); }
catch (e) { die(`[X] allowlist is not valid JSON: ${e.message}`, 2); }
const backlog = new Set();
for (const [rel, entry] of Object.entries(allow)) {
  if (rel.startsWith("_")) continue;
  if (!entry || typeof entry.owner !== "string" || typeof entry.reason !== "string" || entry.reason.trim().length < 20) {
    die(`[X] allowlist entry ${rel} needs an owner and a REASON of at least 20 chars. An exemption with no stated reason is indistinguishable from an oversight.`, 2);
  }
  backlog.add(rel);
}

// ── 4-bis. THE PARKING CONTRACT, AND THE PERMANENT SET (Phase O28.1) ──────────
// 🔴 THE FINDING. §3d-bis rule 4 sanctions ONE kind of allowlist addition: a doc whose code ships in
// the SAME PR, parked with `TEMPORARY` + a `Removal condition:` sentence. Nothing evaluated that
// sentence. The word was the whole contract, so a lane could write `Removal condition: never` and
// park forever, green. Measured at O28.1: ALL SEVEN parkings had their condition MET on origin/main
// — PRs #114/#121/#127 merged, four phases all on main — and not one
// had been removed; the oldest was 15 days overdue. **The absence of a red was the red.**
//
// ⚖️ AND THE FIELD IS `removal_after_phase`, NOT `removal_after_pr` — measured, not preferred.
// A PR number is not decidable from this repo: `main` is REBASE-MERGE only, so nothing of the PR
// survives onto it. Checked before choosing: `git log origin/main --grep='#114'` returns 4 commits,
// and all four are PROSE MENTIONS of PR #114 inside OTHER phases' commit bodies — PR #114's own head
// `5051fc88` is not on main at all. A grep for `#N` would therefore be R140 exactly: a source-text
// scan counting somebody's prose as the event. `Phase: <id>` IS decidable, because the trailer is
// mandatory on every commit and is rewritten onto main with it. `removal_after_pr` is accepted
// ALONGSIDE as a human cross-reference and is never the sole expiry.
const PHASE_ID = /^[A-Za-z0-9._-]{1,40}$/;   // fed to `git log --grep`; refuse anything else

// 🔴 THE DOT IS A METACHARACTER, AND DOTTED PHASE IDS ARE THE NORM HERE — caught by the O28.1
// release panel AFTER this phase's own "near-miss control" had passed. That control compared
// `MIG-17` against `MIG-17.1` and proved the `$` ANCHOR works; it never asked whether the `.`
// between them was literal. It is not: under `--extended-regexp`, `^Phase: MIG-17.1$` MATCHES a
// trailer reading `Phase: MIG-17X1`. Measured — `printf 'Phase: MIG-17X1\n' | grep -cE
// '^Phase: MIG-17.1$'` → 1, and → 0 once the dot is escaped. **175 of the last 400 commits on main
// carry a dotted `Phase:` id**, so this is the ordinary shape of the input, not an edge case.
// The consequence lands on a HARD path: a false "this phase LANDED" reads as PARKING EXPIRED and
// BLOCKS a push for a phase that never shipped. Fail-closed, so never a false green — but a wrong
// verdict on a blocking path is still wrong. `PHASE_ID` admits only `[A-Za-z0-9._-]`, and `.` is
// the single ERE metacharacter in that set, so escaping exactly it is right: backslashing `_` or
// `-` is undefined behaviour in POSIX ERE, which makes a blanket `[^A-Za-z0-9]` escape worse.
const ereLiteral = (id) => id.replace(/\./g, "\\.");

const _phaseCache = new Map();
function phaseIsOnMain(id) {
  if (MAIN_REF === null) return null;                       // undecidable HERE — the environment's
  if (_phaseCache.has(id)) return _phaseCache.get(id);
  if (_phaseOnMain.has(id)) return _phaseOnMain.get(id);
  const out = git(["log", MAIN_REF, "--extended-regexp", "--grep", `^Phase: ${ereLiteral(id)}$`, "--format=%H", "-1"], true);
  const v = out !== null && out.trim().length > 0;
  _phaseCache.set(id, v);
  return v;
}

// DOCFRESH-FAST-1-1211 — every parking's phase in ONE `git log`: the same patterns, OR'ed (one
// `--grep` each), and the matched messages' lines decide which ids landed. git greps a message line
// by line, so «a line of a matched message equals `Phase: <id>`» is exactly «`^Phase: <id>$` matched».
// The format carries no %N, so notes stay out of the grep's scope, as they were with `--format=%H`.
// A failed log leaves the map empty and phaseIsOnMain() asks git per id, as before.
function primePhases(ids) {
  const uniq = [...new Set(ids)].filter((id) => typeof id === "string" && PHASE_ID.test(id));
  if (MAIN_REF === null || uniq.length < 2) return;   // one id: the old single call is already one spawn
  const greps = [];
  for (const id of uniq) greps.push("--grep", `^Phase: ${ereLiteral(id)}$`);
  const out = git(["log", MAIN_REF, "--extended-regexp", ...greps, "--format=%x00%B"], true);
  if (out === null) return;
  const lines = new Set(out.split(/[\n\0]/));
  for (const id of uniq) _phaseOnMain.set(id, lines.has(`Phase: ${id}`));
}
try { primePhases(Object.entries(allow).filter(([rel]) => !rel.startsWith("_")).map(([, e]) => e && e.removal_after_phase)); } catch (e) { /* phaseIsOnMain() asks per id */ }

const allowlistHard = [];      // author's defect -> exit 1 with the others
const allowlistSetup = [];     // could not decide -> joins the exit-2/3 setup lane
const permanentDeclared = new Set(
  (allow._permanent && Array.isArray(allow._permanent.paths)) ? allow._permanent.paths : []);
const parked = new Set();

for (const [rel, entry] of Object.entries(allow)) {
  if (rel.startsWith("_")) continue;
  const saysTemporary = /\bTEMPORARY\b/.test(entry.reason);
  const phase = entry.removal_after_phase;
  const pr = entry.removal_after_pr;

  if (phase === undefined && pr === undefined && !saysTemporary) continue;   // an ordinary permanent entry

  // (i) prose-only TEMPORARY is MALFORMED — refused, with the fix printed.
  if (phase === undefined) {
    // Name what ACTUALLY triggered this, never a boilerplate "it says TEMPORARY" — an author sent
    // looking for a word that is not in their own file learns to distrust the whole message.
    const why = saysTemporary
      ? (pr !== undefined ? "it says TEMPORARY and names a PR" : "it says TEMPORARY")
      : "it names a PR to be removed after";
    allowlistHard.push(
      `${rel}\n        this entry is a PARKING in prose only — ${why} but carries no \`removal_after_phase\`, so nothing can ever tell that it EXPIRED.\n` +
      `        Add the machine-checkable field beside the reason:  "removal_after_phase": "<the phase id whose landing on main retires this>"\n` +
      `        (\`removal_after_pr\` is a human cross-reference only: main is rebase-merge, so a PR number leaves no trace on main to check.)`);
    parked.add(rel);
    continue;
  }
  if (typeof phase !== "string" || !PHASE_ID.test(phase)) {
    allowlistHard.push(`${rel}\n        \`removal_after_phase\` must be a phase id matching ${PHASE_ID} — got ${JSON.stringify(phase)}`);
    parked.add(rel);
    continue;
  }
  parked.add(rel);

  // (ii) the condition is EVALUATED, not read.
  const landed = phaseIsOnMain(phase);
  if (landed === null) {
    allowlistSetup.push({ rel, setupKind: ENVIRONMENT,
      why: `no ref can stand for main here — ${MAIN_WHY} — so whether parking phase ${phase} has LANDED cannot be decided` });
  } else if (landed) {
    allowlistHard.push(
      `${rel}\n        PARKING EXPIRED — \`removal_after_phase: ${phase}\` and ${phase} is ON ${MAIN_REF}. The deadlock this entry was opened for is over.\n` +
      `        READ the doc, pin it to published history (\`git merge-base HEAD ${MAIN_REF}\`), and DELETE this entry — the allowlist only ever gets shorter.`);
  }
}

// (iii) THE PERMANENT SET, BY NAME — replacing M5's aggregate `<= 339`.
// A count is the exact shape `doc-freshness.cjs`'s own §4 header rejects, and it failed the way that
// header predicts: measured at O28.1, converting ONE permanent entry to TEMPORARY freed a slot, so a
// brand-new permanent path could be added and the ceiling still read green (339 -> 338). The SET
// cannot do that — a name that is not in it reds whatever the count says. §7-1 put it INSIDE the
// allowlist rather than in a second baseline file: one contract, one file, one reader.
const permanentNow = [...backlog].filter((r) => !parked.has(r));
const undeclared = permanentNow.filter((r) => !permanentDeclared.has(r)).sort();
// An allowlist with NO permanent entries needs no declaration — there is nothing to declare, and
// firing here would red every synthetic fixture and any future empty allowlist for no finding.
// The R95 refusal is for the dangerous shape: permanent entries EXIST and nothing declares them,
// where a missing list would otherwise read as "checked, all fine".
if (permanentNow.length && permanentDeclared.size === 0) {
  allowlistHard.push(`scripts/.doc-freshness-allowlist.json\n        ${permanentNow.length} PERMANENT entr(y/ies) exist but \`_permanent.paths\` is missing or empty, so the permanent SET asserts nothing (R95). Declare them by name.`);
} else if (undeclared.length) {
  allowlistHard.push(
    `scripts/.doc-freshness-allowlist.json\n        ${undeclared.length} PERMANENT allowlist entr(y/ies) are not in \`_permanent.paths\`: ${undeclared.join(", ")}\n` +
    `        A new governed doc must NOT be parked permanently to clear the gate (§3d-bis). Pin it (a doc whose code ships in THIS PR: \`node scripts/doc-freshness.cjs --prepare-pin <doc>\`), leave it UNPINNED, or park it with \`removal_after_phase\` naming a LATER phase — never this PR's own phase: its \`Phase:\` trailer satisfies the expiry the moment the PR lands, so the parking is born expired.\n` +
    `        If this really is a sanctioned addition, add the path to \`_permanent.paths\` in the same commit so the widening is reviewable by NAME rather than by a count.`);
}
// Advisory only: the set is allowed to run ahead of the entries while docs get pinned, and saying so
// is cheaper than making every pin a two-line edit. It is printed so the list's shrink is visible.
const staleDeclared = [...permanentDeclared].filter((r) => !permanentNow.includes(r)).length;

// ── 4-ter. --prepare-pin / --prepare-repin (Phase CI-FIX-doc-parking) ─────────────────────────────
// What these modes are NOT: a restamp. They compute the base, PRINT the diff the committer must read,
// and prepare this PR's record — then stop. They never run `git add` or `git commit`,
// and a refusal (exit 4) happens BEFORE any file is written, so a refusal never leaves a half-applied pin.
function refusePrepare(msg) { writeWhole(2, `❌ ${msg}\n`); process.exit(4); }

/** The newest commit of `rel` (first-parent, newest first, capped) whose blob carried a code-mode pin with
 *  paths — how a doc that was un-pinned and parked for the life of a PR gets its `verified-paths` back. */
function recoverPinFromHistory(rel) {
  const commits = (git(["log", "--first-parent", "--format=%H", "-n", "200", "HEAD", "--", rel], true) || "")
    .split("\n").map((s) => s.trim()).filter(Boolean);
  for (const c of commits) {
    const body = git(["show", `${c}:${rel}`], true);
    const p = body === null ? null : parseFence(body);
    if (p && p.mode === "code" && p.paths.length) {
      return { paths: p.paths, sha: readStore([rel], c).get(rel).sha, commit: c };
    }
  }
  return null;
}

// A re-pin never reformats a correct declaration, including a block list or comments.
// Only add/change paths and mode when necessary, or remove old inline keys.
function rewriteFence(body, pin, paths) {
  if (frontmatterBlock(body) === null) refusePrepare("the doc needs a closed frontmatter fence");
  const samePaths = paths.length === pin.paths.length && paths.every((p, i) => p === pin.paths[i]);
  if (samePaths && pin.mode === "code" && !pin.inline) return body;
  const end = body.indexOf("\n---", 3);
  const fm = body.slice(3, end);
  const tail = body.slice(end);
  const eol = fm.includes("\r\n") ? "\r\n" : "\n";
  const lines = fm.split(/\r?\n/);
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (INLINE_KEY.test(line)) continue;
    if (!samePaths && /^verified-paths:/.test(line)) {
      if (!/\[/.test(line)) while (i + 1 < lines.length && /^\s*-\s/.test(lines[i + 1])) i++;
      continue;
    }
    if (!pin.mode && /^verification-mode:/.test(line)) continue;
    out.push(line);
  }
  if (!samePaths) out.push(`verified-paths: [ ${paths.join(", ")} ]`);
  if (!pin.mode) out.push("verification-mode: code");
  return "---" + out.join(eol) + tail;
}

function atomicWrite(file, text) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { encoding: "utf8", flag: "wx" });
  fs.renameSync(tmp, file);
}

// A phase labels the first pin. Only the add above the merge-base establishes
// ownership, including after a rebase and when two PRs have the same Phase.
function prepareTarget(rel, base) {
  const dir = pinDir(rel);
  const added = git(["--literal-pathspecs", "diff", "--name-only", "--no-renames", "--diff-filter=A",
    "-z", base, "HEAD", "--", dir], true);
  if (added === null) die(`[X] cannot identify this PR's records for ${rel}`, 2);
  const own = added.split("\0").filter((f) => isRecord(f, dir));
  if (own.length > 1) die(`[X] multiple records added by this PR for ${rel}: ${own.join(", ")}`, 2);
  for (const folder of ["docs", STORE, dir]) {
    const info = fs.lstatSync(path.join(REPO, folder), { throwIfNoEntry: false });
    if (info && !info.isDirectory()) refusePrepare(`${folder} must be a directory, never a link`);
  }
  const dirty = git(["--literal-pathspecs", "status", "--porcelain", "--untracked-files=all", "--", dir], true);
  if (dirty === null || dirty.length) refusePrepare(`${dir} has uncommitted changes — commit or discard them first`);
  if (own.length && !has("--phase")) return { target: own[0], create: false };
  const phase = has("--phase") ? valOf("--phase") :
    (git(["log", "-1", "--format=%(trailers:key=Phase,valueonly)", "HEAD"], true) || "").trim();
  if (!phase || !PHASE_ID.test(phase) || phase.startsWith("--")) {
    refusePrepare("need a valid Phase: trailer on HEAD or --phase <id> (1–40 letters, digits, dot, underscore or hyphen)");
  }
  if (own.length) return { target: own[0], create: false };
  return { target: `${dir}/${phase}--${crypto.randomBytes(6).toString("hex")}.pin`, create: true };
}

function runPrepare() {
  const repin = PREPARE_MODE === "repin";
  const flag = repin ? "--prepare-repin" : "--prepare-pin";
  if (!PREPARE_DOC || PREPARE_DOC.startsWith("--")) {
    refusePrepare(`${flag} needs the doc path:  node scripts/doc-freshness.cjs ${flag} docs/02-Domains/Feature-X.md [--paths backend/a.py,backend/b/] [--phase id]`);
  }
  if (has("--ref")) refusePrepare(`${flag} prepares a pin for HEAD only; omit --ref`);
  const rel = PREPARE_DOC.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!governedDocs().includes(rel)) {
    refusePrepare(`${rel} is not a governed doc (Model-*/Feature-*/API-* under docs/03-Database-Models, docs/02-Domains, docs/04-API-Contracts) — a pin is only read for those`);
  }
  if (MAIN_REF === null) die(`[X] ${flag}: no ref can stand for main here — ${MAIN_WHY} — so the published base cannot be named`, 2);
  const base = (git(["merge-base", "HEAD", MAIN_REF], true) || "").trim();
  if (!HEX40.test(base)) refusePrepare(`HEAD and ${MAIN_REF} share no merge-base — there is no published history to pin to`);

  // 1. the doc must be COMMITTED and clean — this gate reads committed blobs only (R185), and a pin
  //    prepared over an unsaved edit would be a pin over text nobody committed.
  const committed = git(["show", `HEAD:${rel}`], true);
  if (committed === null) refusePrepare(`${rel} is not committed at HEAD — commit the doc's text first, then prepare the pin in a LATER commit (rule 3)`);
  const dirtyDoc = git(["status", "--porcelain", "--", rel], true);
  if (dirtyDoc === null || dirtyDoc.trim()) refusePrepare(`${rel} has uncommitted edits — commit the text first, then prepare the pin in a LATER commit (rule 3: a text edit may not restamp its own pin)`);
  const pin0 = parseFence(committed);
  if (pin0.mode && pin0.mode !== "code") {
    refusePrepare(`${rel} declares verification-mode: ${pin0.mode} — a code pin would change what the doc claims about itself. Edit the mode by hand if that is the intent`);
  }

  // 2. the paths the pin covers: --paths, else the doc's own, else the last pin it carried before it was parked
  let paths = PATHS_ARG ? PATHS_ARG.split(",").map((s) => s.trim()).filter(Boolean) : null;
  let pathsFrom = "--paths";
  const { target, create } = prepareTarget(rel, base);
  const current = readStore([rel], "HEAD").get(rel);
  if (current.storeError) refusePrepare(current.storeError);
  if (create && current.files.includes(target)) refusePrepare(`${target} already exists on main — retry to mint another name`);
  const prune = current.files.filter((f) => f !== current.file && f !== target);
  let oldSha = current.sha;
  if (!paths) {
    if (pin0.paths.length) { paths = pin0.paths; pathsFrom = "the doc's current verified-paths"; }
    else {
      const rec = recoverPinFromHistory(rel);
      if (rec) { paths = rec.paths; oldSha = oldSha || rec.sha; pathsFrom = `recovered from ${rec.commit.slice(0, 12)} — the last pin this doc carried; pass --paths to override`; }
    }
  }
  if (!paths || !paths.length) refusePrepare(`no verified-paths to hash for ${rel}: it carries none and none could be recovered from its history — pass --paths backend/a.py,backend/b/`);
  const badPath = paths.find((p) => p.startsWith("/") || p.startsWith(":") || p.split("/").includes(".."));
  if (badPath) refusePrepare(`verified path ${JSON.stringify(badPath)} must be repo-relative — no leading "/", no ":" pathspec magic, no ".."`);
  const missing = paths.filter((p) => git(["cat-file", "-e", `HEAD:${p}`], true) === null);
  if (missing.length) refusePrepare(`declared path(s) do not resolve at HEAD: ${missing.join(", ")} — a pin over a path that is not there verifies nothing`);
  const dirtyPaths = git(["status", "--porcelain", "--", ...paths], true);
  if (dirtyPaths === null || dirtyPaths.trim()) {
    refusePrepare(`uncommitted changes under the verified paths — commit them FIRST so the hash covers exactly what the pin's commit will contain:\n${(dirtyPaths || "").trim()}`);
  }

  // 3. the allowlist side of --prepare-repin: resolved and VALIDATED before anything is written
  let nextAllowText = null;
  const entry = allow[rel];
  if (repin) {
    if (!entry || rel.startsWith("_")) refusePrepare(`${rel} has no parking entry in scripts/.doc-freshness-allowlist.json — there is nothing to retire; use --prepare-pin to pin a doc`);
    if (entry.removal_after_phase === undefined) refusePrepare(`${rel}'s allowlist entry is a PERMANENT backlog entry, not a parking — use --prepare-pin, then delete the entry by hand`);
    const landed = phaseIsOnMain(entry.removal_after_phase);
    if (landed === null) die(`[X] ${flag}: ${MAIN_WHY} — so whether parking phase ${entry.removal_after_phase} has LANDED cannot be decided here`, 2);
    if (!landed) refusePrepare(`the parking for ${rel} has not expired: phase ${entry.removal_after_phase} is not on ${MAIN_REF} yet. A same-PR doc should be pinned with --prepare-pin (verified-diff) instead of parked; a parking is retired only after its phase lands`);
    const rawAllow = fs.readFileSync(ALLOWLIST, "utf8");
    if (JSON.stringify(JSON.parse(rawAllow), null, 2) + "\n" !== rawAllow) {
      refusePrepare(`scripts/.doc-freshness-allowlist.json is not in its canonical 2-space form, so deleting one entry would reformat the others — normalise it in its own commit first`);
    }
    const dirtyAllow = git(["status", "--porcelain", "--", "scripts/.doc-freshness-allowlist.json"], true);
    if (dirtyAllow === null || dirtyAllow.trim()) refusePrepare(`scripts/.doc-freshness-allowlist.json has uncommitted edits — commit or discard them first`);
    const nextAllow = JSON.parse(rawAllow);
    delete nextAllow[rel];
    nextAllowText = JSON.stringify(nextAllow, null, 2) + "\n";
  }

  const nextDoc = rewriteFence(committed, pin0, paths);

  // 4. the delta the committer must READ, and its hash
  const recs = rawDelta(base, "HEAD", paths);
  const hash = verifiedDiffOf(base, "HEAD", paths);
  const shown = git(["--literal-pathspecs", "diff", "--no-ext-diff", `${base}..HEAD`, "--", ...paths], true);   // what is shown is what is hashed
  if (recs === null || hash === null || shown === null) die(`[X] ${flag}: git could not diff ${base.slice(0, 12)}..HEAD over the declared paths`, 2);

  printLine(`## doc-freshness ${flag} — ${rel}`);
  printLine(`  base     ${base}   (git merge-base HEAD ${MAIN_REF} — published history, rule 4)`);
  printLine(`  paths    ${paths.join(", ")}   [${pathsFrom}]`);
  printLine(`  delta    ${recs.length} file(s) differ between the base and HEAD under those paths`);
  printLine(`  verified-diff: ${hash}`);
  if (oldSha && oldSha !== base && HEX40.test(oldSha) && git(["merge-base", "--is-ancestor", oldSha, base], true) !== null) {
    const under = git(["--literal-pathspecs", "diff", "--no-ext-diff", `${oldSha}..${base}`, "--", ...paths], true);
    printLine(`\n── WHAT MOVED ON MAIN SINCE THE LAST PIN (${oldSha.slice(0, 12)}..${base.slice(0, 12)}) — other lanes' code, which this pin will also vouch for ──`);
    printLine(under === null ? "(git diff failed)" : (under.trim() ? under : "(nothing under the declared paths)"));
  }
  printLine(`\n── READ THIS: git diff ${base.slice(0, 12)}..HEAD -- ${paths.join(" ")} ──`);
  printLine(shown.trim() ? shown : "(empty — nothing under the declared paths differs from published history)");

  // 5. Keep the governing record until this PR lands, prune only superseded
  // committed records and never stage anything. Concurrent delete/delete is clean.
  const date = `verified-at: ${new Date().toISOString().slice(0, 10)}`;
  const diff = `verified-diff: ${hash}`;
  const prefix = `repository: Web-App\nsha: ${base}\n`;
  let record = `${prefix}${date}\n${diff}\n`;
  // A deliberate re-read after another doc edit on the same day can have
  // identical values. Git needs a real modification to record the new intro.
  // Preserve all four values and the PR's name by writing the date last.
  if (current.file === target && current.text === record && (current.after.length || nextDoc !== committed)) {
    record = `${prefix}${diff}\n${date}\n`;
  }
  const dest = path.join(REPO, target);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  if (create) fs.writeFileSync(dest, record, { encoding: "utf8", flag: "wx" });
  else atomicWrite(dest, record);
  printLine(`\n── WROTE ${target}`);
  for (const file of prune) {
    fs.unlinkSync(path.join(REPO, file));
    printLine(`── REMOVED superseded record ${file}`);
  }
  if (nextDoc !== committed) {
    atomicWrite(path.join(REPO, rel), nextDoc);
    printLine(`── WROTE ${rel}: verified-paths and verification-mode`);
  }
  if (nextAllowText !== null) {
    atomicWrite(ALLOWLIST, nextAllowText);
    printLine(`── WROTE scripts/.doc-freshness-allowlist.json: deleted the expired parking entry for ${rel} (phase ${entry.removal_after_phase})`);
  }
  if (!repin && entry) {
    printLine(`── NOTE: ${rel} still has an allowlist entry (${entry.removal_after_phase !== undefined ? `a parking for phase ${entry.removal_after_phase}` : "permanent backlog"}). A pinned doc needs none — delete it${entry.removal_after_phase !== undefined ? " (or use --prepare-repin once that phase has landed)" : ""}; the allowlist only ever gets shorter.`);
  }
  printLine(`\nNEXT — this tool NEVER commits, and the pin is worth exactly the reading:`);
  printLine(`  1. read the diff above against ${rel}; fix whatever drifted in a commit of its OWN, BEFORE the pin (rule 3: a text edit after the pin reds)`);
  printLine(`  2. commit the changes under ${pinDir(rel)}/${nextDoc !== committed ? ` + ${rel}` : ""}${repin ? " + the allowlist" : ""} ALONE — the pin's commit must not touch the verified paths, or the hash no longer matches`);
  printLine(`  3. node scripts/doc-freshness.cjs --check   # expect exit 0 and ${rel} CLEAN`);
  printLine(`  4. after a rebase onto a newer main, check again and re-read any change before running --prepare-pin`);
  process.exit(0);
}
if (MODE === "prepare") runPrepare();

// ── 5. RUN ────────────────────────────────────────────────────────────────────
// Phase DOC-FRESH-REF-1 - WHICH docs are evaluated is a property of REF, not of this checkout.
// `governedDocs()` walks the WORKING TREE; with `--ref <rev>` a doc present at <rev> but absent here was
// never evaluated and the run printed PASS (measured: `19 CLEAN`, rc 0, for a known-stale commit). With
// `--ref`, the corpus comes from `git ls-tree -r --name-only <rev>` under the same family rules; without
// it the working-tree walk is unchanged. `-z` is load-bearing: without it git C-quotes a non-ASCII
// path (core.quotepath) and the family prefix test silently drops the doc. A failed ls-tree is fatal (exit 2): no answer is not "no docs".
let docs;
if (valOf("--ref")) {
  const tree = git(["ls-tree", "-r", "-z", "--name-only", REF], true);
  if (tree === null) die(`[X] --ref ${REF}: \`git ls-tree\` failed, so the governed corpus at that rev cannot be enumerated (fails CLOSED: no answer is not "no docs")`, 2);
  docs = governedDocsFromPaths(tree.split("\0").filter(Boolean));
} else {
  docs = governedDocs();
}
// S-F1: a governed doc whose name holds a CR or LF is refused outright, before any read (see batchBlobs).
const brokenNames = docs.filter((d) => LINE_BREAK.test(d));
if (brokenNames.length) die(`[X] ${brokenNames.length} governed doc name(s) contain a CR or LF, which would desync the batched blob reads: ${brokenNames.map((d) => JSON.stringify(d)).join(", ")}. Rename them.`, 1);

// --delta: evaluate only what could have changed. Never a full re-scan on a timer — see the
// weekly runner's header for why that manufactures stale findings on a schedule.
let deltaNote = "";
if (DELTA_FROM) {
  const problem = shaProblem(DELTA_FROM);
  if (problem) die(`[X] --delta checkpoint unusable: ${problem.why}`, problem.kind === ENVIRONMENT ? 2 : 3);
  // DOCFRESH-FAST-1-1211: the filter below reads every doc's pin, so read the corpus in one fork first.
  for (const [spec, body] of batchBlobs(docs.map((d) => `${REF}:${d}`))) _blobCache.set(spec, body);
  const delta = git(["diff", "--no-renames", "--name-only", "-z", `${DELTA_FROM}..${REF}`], true);
  if (delta === null) die("[X] --delta: git could not enumerate changes", 2);
  const touched = new Set(delta.split("\0").filter(Boolean));
  const changedStores = new Set([...touched].filter((t) => t.endsWith(".pin")).map((t) => path.posix.dirname(t)));
  const impacted = docs.filter((rel) => {
    if (touched.has(rel) || changedStores.has(pinDir(rel))) return true;
    const pin = parseFence(blobAt(REF, rel) || "");
    return pin.paths.some((p) => [...touched].some((t) => t === p || t.startsWith(p.replace(/\/$/, "") + "/")));
  });
  deltaNote = `  delta: ${impacted.length} of ${docs.length} governed doc(s) impacted by ${touched.size} changed path(s) since ${DELTA_FROM.slice(0, 12)}\n`;
  docs = impacted;
}

// Prime the blob cache for the WHOLE corpus in one fork, then every other cache (section 3-sexies):
// existence, object types, ancestry, pin introductions and deltas, in a number of forks that does not
// grow with the corpus. After this, `evaluate` spawns only for a doc whose answer git alone can print.
for (const [spec, body] of batchBlobs(docs.map((d) => `${REF}:${d}`).filter((k) => !_blobCache.has(k)))) _blobCache.set(spec, body);
const declarations = new Map();
for (const rel of docs) {
  const body = blobAt(REF, rel);
  if (body !== null) declarations.set(rel, parseFence(body));
}
const relevant = docs.filter((rel) => {
  const pin = declarations.get(rel);
  return pin && !pin.inline && pin.mode !== "historical" && pin.mode !== "prose-only";
});
for (const [rel, state] of readStore(relevant, REF)) Object.assign(declarations.get(rel), state);
primeFastPaths(declarations);

const results = docs.map(evaluate);
const by = (s) => results.filter((r) => r.status === s);
// Phase O28.1 — the allowlist's OWN setup errors join the same lane. An undecidable parking expiry
// is exactly the "I could not check" this block already refuses to report as "I checked".
const setupErrors = results.filter((r) => r.setup).concat(allowlistSetup);
const counts = Object.fromEntries(FRESHNESS_STATUSES.map((s) => [s, by(s).length]));

if (MODE === "json") {
  printLine(JSON.stringify({ ref: git(["rev-parse", REF]).trim(), counts, setupErrors: setupErrors.length, results }, null, 2));
  process.exit(setupErrors.length ? setupExitCode(setupErrors) : 0);
}
if (MODE === "list") {
  writeWhole(1, results.map((r) => `${r.status.padEnd(16)} ${r.rel}${r.why ? "  — " + r.why : ""}
`).join(""));
  process.exit(setupErrors.length ? setupExitCode(setupErrors) : 0);
}

// ── --check ───────────────────────────────────────────────────────────────────
printLine("## Doc-freshness gate (Phase DOC-FRESH-1) — commit-pinned currentness");
printLine(`  corpus: ${docs.length} governed doc(s) at ${REF}  (families from scripts/lib/doc-corpus.cjs — the SSOT)`);
if (deltaNote) writeWhole(1, deltaNote);
for (const s of FRESHNESS_STATUSES) printLine(`    ${s.padEnd(16)} ${counts[s]}`);
printLine(`  advisory backlog: ${backlog.size} doc(s) allowlisted UNPINNED with an owner + reason`);
printLine(`    of which PARKED (TEMPORARY, with a machine-checkable removal_after_phase): ${parked.size}`);
printLine(`    PERMANENT entries: ${permanentNow.length}  ·  declared by name in _permanent.paths: ${permanentDeclared.size}${staleDeclared ? ` (${staleDeclared} declared path(s) no longer have an entry — the list shrinking, advisory)` : ""}`);

// SETUP first, and it is never a pass. A pin we could not check is not a pin that checked out.
if (setupErrors.length) {
  const code = setupExitCode(setupErrors);
  printLine("");
  setupErrors.forEach((r) => printLine(`  ⛔ SETUP  ${r.rel} — [${r.setupKind === ENVIRONMENT ? "environment" : "author"}${r.setupTag ? " · " + r.setupTag : ""}] ${r.why}`));
  die(
    `\n❌ ${setupErrors.length} pin(s) could not be EVALUATED. "I could not check" is not "I checked and it is fine", and this gate will not report the second when it means the first.\n` +
    (code === 3
      ? `   exit 3 — at least one is the AUTHOR'S DEFECT: a sha a human wrote that this history does not contain, or a path that was not there at the pin. No clone depth and no CI runner repairs that, so pre-push BLOCKS. Re-pin to a commit that is already an ancestor of origin/main:\n       git merge-base --is-ancestor <sha> origin/main   # exit 0 = safe to pin`
      : `   exit 2 — every one of them is the ENVIRONMENT'S: this checkout cannot decide reachability at all. pre-push skips and names the plane that can (CI checks out with fetch-depth: 0). Nothing here is the pusher's to fix.`),
    code
  );
}

// HARD: anything flagged hard, plus an UNPINNED doc that is NOT on the advisory backlog.
const hard = results.filter((r) => r.hard);
const newUnpinned = by("UNPINNED").filter((r) => !r.hard && !backlog.has(r.rel));
if (hard.length || newUnpinned.length || allowlistHard.length) {
  printLine("");
  hard.forEach((r) => printLine(`  🚨 ${r.status}  ${r.rel}\n        ${r.why}`));
  newUnpinned.forEach((r) => printLine(`  🚨 UNPINNED  ${r.rel}\n        a governed doc with no freshness pin and no allowlist entry. Declare verified-paths and verification-mode in the fence and run node scripts/doc-freshness.cjs --prepare-pin ${r.rel}.`));
  allowlistHard.forEach((m) => printLine(`  🚨 ALLOWLIST  ${m}`));
  die(
    `\n❌ Doc-freshness gate FAILED — ${hard.length} pinned doc(s) need a human re-read, ${newUnpinned.length} unpinned doc(s) are not on the advisory backlog, and ${allowlistHard.length} allowlist entr(y/ies) broke the parking contract.\n` +
    `   A REVIEW_REQUIRED is not a bug report: it says the code this page was verified against has MOVED, so read the page, fix what drifted, and re-pin it to the new sha.\n` +
    `   🚫 Do NOT bump a pin without reading the doc. The pin's only value is that a human looked; a blind restamp converts this gate into a green that cannot fail.`,
    1
  );
}

// Deliberately does NOT say "the corpus is fresh" — most of it is UNPINNED on an advisory
// allowlist, and saying otherwise would be exactly the overstatement this gate exists to catch.
printLine(`\n✅ Doc-freshness PASS — no pinned doc is stale, no new doc is unpinned. ${counts.CLEAN} CLEAN · ${counts.HISTORICAL} HISTORICAL · ${counts.UNVERIFIABLE} UNVERIFIABLE · ${counts.UNPINNED} on the advisory backlog.`);
process.exit(0);
