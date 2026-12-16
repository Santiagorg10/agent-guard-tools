#!/usr/bin/env node
/**
 * Phase O28.2 — WHICH REF IS "MAIN" HERE. One resolver, every reader.
 *
 * 🔴 THE FINDING THIS ANSWERS (SQ-63, pipeline 638 / PR #212 — the FIRST parking written under
 * O28.1's contract, hours after it shipped). `doc-freshness.cjs` resolved main as
 * `origin/main` → `main`, and the Python second reader did the same two-candidate walk. In
 * Woodpecker's PR clone there is no `origin/main`, and the local branch named `main` IS the PR
 * head. So a `TEMPORARY` parking that named its own phase EXPIRED the moment it was evaluated, on
 * the REQUIRED check, while the same tree was green locally. Both readers shared the blind spot:
 * the independence O28.1 bought (different language, different predicate) did not cover the
 * environment they resolve `main` in.
 *
 * THE RULE: a check that decides «is X on main» needs a `main` that is NOT the thing under test.
 *
 *   1. explicit  `--main <ref>` / `MAIN_REF`   must resolve (O28: never fallen through), and is
 *                                                  REFUSED when it names the checked-out tip in a
 *                                                  repo that has a remote, unless that tip is already
 *                                                  an ancestor of origin/main (published) or the ref
 *                                                  is remote-tracking — otherwise it is the PR head
 *                                                  wearing main's name; it cannot judge itself.
 *   2. origin/main                                  the published history a reader on main can verify.
 *   2b. HEAD     ONLY in Woodpecker's PUSH of main     CI=woodpecker · CI_PIPELINE_EVENT=push ·
 *                (FIX-MAIN-REF-PUSH-1)              CI_COMMIT_BRANCH=main · CI_COMMIT_SHA == HEAD.
 *                                                  The commit under test IS main's tip: it was
 *                                                  pushed there, which is what fired the pipeline.
 *                                                  Answered as that full sha, never as `main`.
 *   3. main      ONLY when this repo has NO REMOTE     a synthetic repo, a bare checkout: there is no
 *                                                  other history, so the local trunk is the trunk.
 *   ∅  a remote exists, origin/main does not        UNDECIDABLE, with the reason. The trunk lives at
 *                                                  the remote and was not fetched here; a local
 *                                                  `main` cannot stand in for it — in a CI PR clone
 *                                                  it is the branch under test.
 *
 * 🔻 Phase FIX-MAIN-REF-PUSH-1 — WHY 2b EXISTS. CI-Stack O45 (Web-App #453) gave Woodpecker's clone full
 * history. Its PUSH clone is `git init -b main` + `remote add origin` + a fetch of the one pushed
 * sha + `reset --hard` — so a remote exists, origin/main does not (only the PR clone runs
 * `fetch_target_branch`), and the local `main` is HEAD: from git alone it is byte-for-byte the
 * SQ-63 PR-clone shape, and ∅ answered it. Push pipeline #1317 (`f9d48799f`) then took the setup
 * lane in doc-freshness and its weekly runner, and reddened `backend-pytest` on main. Git cannot
 * tell the two clones apart; Woodpecker's own step env can, so 2b asks it — and asks for all four
 * facts, because each one alone is wrong somewhere:
 *   · CI_PIPELINE_EVENT — CI_COMMIT_BRANCH alone is NOT enough: for a pull_request event Woodpecker
 *     sets it to the TARGET branch (`main`), so a PR clone would pass a branch-only test.
 *   · CI_COMMIT_SHA == HEAD — the env is inherited by every child process, including the test
 *     suite's planted fixture repos; without this a PR-clone FIXTURE run inside the push pipeline
 *     would be resolved as main and the SQ-63 arms would stop guarding anything.
 *   · CI=woodpecker — these names mean what they say only in Woodpecker (GitHub Actions sets CI=true).
 * A pull_request pipeline is never 2b: it is answered by 2 (fetch_target_branch) or refused by ∅,
 * exactly as before. Pinned by backend/tests/test_fix_main_ref_push_1.py.
 *
 * ⚖️ WHY THE DISCRIMINATOR IS THE REMOTE AND NOT `main == HEAD` (the Work Order's first wording):
 * every planted fixture in `test_doc_fresh_1_contract.py` is a remoteless repo whose HEAD *is*
 * `main`, and those arms must stay green (C2, M2). `main == HEAD` is a SYMPTOM of the PR-clone
 * shape; the cause is a trunk that lives elsewhere and was never fetched. Ask about the cause.
 *
 * 🚫 Do not re-implement this rule in another language "for independence". The ref is an
 * ENVIRONMENT fact, not a property under test — two readers with two copies of it agreed on the
 * wrong answer while looking like corroboration. Callers are pinned by name in
 * `test_the_resolver_has_exactly_three_callers`; the Python reader calls this file as a subprocess:
 *
 *     node scripts/lib/main-ref.cjs --print [--main <ref>]     → {"ref": "...", "why": "..."} on stdout
 *                                                                exit 0 resolved · exit 2 undecidable
 *
 * cwd-independent: the repo is the one this file lives in (a fixture that copies it judges itself).
 * Node stdlib + git, no dependency.
 */
"use strict";
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const REPO = path.resolve(__dirname, "..", "..");

function git(argv, cwd) {
  try {
    return execFileSync("git", argv, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch (e) { return null; }
}

const FETCH_HINT = "fetch it (git fetch origin +refs/heads/main:refs/remotes/origin/main) or pass --main <a commit that is an ancestor of the real origin/main>";

/**
 * Rule 2b (FIX-MAIN-REF-PUSH-1): the full sha of HEAD when Woodpecker's own step env attests that
 * this pipeline is a PUSH of `main` and that HEAD is the pushed commit; otherwise null. All four
 * facts are required — see the header for what each one alone gets wrong.
 * @param {string|null} head  the full sha HEAD resolves to here
 * @returns {string|null}
 */
function woodpeckerPushOfMain(head) {
  const e = process.env;
  if (e.CI !== "woodpecker" || e.CI_PIPELINE_EVENT !== "push" || e.CI_COMMIT_BRANCH !== "main") return null;
  const sha = (e.CI_COMMIT_SHA || "").trim().toLowerCase();
  return /^[0-9a-f]{40}$/.test(sha) && head !== null && sha === head ? sha : null;
}

/** For the ∅ reason: what Woodpecker said, when it said something that is not rule 2b. */
function woodpeckerNote(head) {
  const e = process.env;
  if (e.CI !== "woodpecker") return "";
  const sha = (e.CI_COMMIT_SHA || "").trim();
  const same = head !== null && sha.toLowerCase() === head;
  return ` (Woodpecker: event=${e.CI_PIPELINE_EVENT || "<unset>"}, branch=${e.CI_COMMIT_BRANCH || "<unset>"}, ` +
    `commit ${sha ? sha.slice(0, 12) : "<unset>"} ${same ? "is" : "is NOT"} this HEAD — not a push of main whose commit is HEAD, so HEAD is not attested as main)`;
}

/**
 * @param {{forced?: string|null, cwd?: string}} [opts]
 * @returns {{ref: string|null, why: string}}
 */
function resolveMainRef(opts) {
  const o = opts || {};
  const cwd = o.cwd || REPO;
  const fromEnv = (o.forced === undefined || o.forced === null) && !!process.env.MAIN_REF;
  const forced = o.forced !== undefined && o.forced !== null ? o.forced : (process.env.MAIN_REF || null);
  const label = fromEnv ? `MAIN_REF=${forced}` : `--main ${forced}`;
  const rev = (r) => git(["rev-parse", "--verify", "--quiet", r + "^{commit}"], cwd);
  const head = rev("HEAD");
  const originMain = rev("origin/main");
  // ANY remote, not only one named `origin` (release panel P2): a repo whose sole remote is
  // `upstream` still has a trunk that lives elsewhere, and its local `main` still cannot stand in.
  const remotes = (git(["remote"], cwd) || "").split("\n").map((s) => s.trim()).filter(Boolean);
  const hasRemote = remotes.length > 0;
  const isAncestorOfOriginMain = (sha) => originMain !== null && git(["merge-base", "--is-ancestor", sha, "origin/main"], cwd) !== null;

  if (forced) {
    const sha = rev(forced);
    if (sha === null) {
      return { ref: null, why: `${label} does not resolve to a commit here (an explicit main is never fallen through to origin/main — fix the ref or drop it)` };
    }
    const full = git(["rev-parse", "--symbolic-full-name", forced], cwd) || "";
    const isRemoteTracking = full.startsWith("refs/remotes/");
    // Refused: the checked-out tip, in a repo with a remote, that is NOT published history. A tip
    // that IS an ancestor of the real origin/main (a clean checkout sitting on main, or the
    // merge-base the NOT-ON-MAIN hint tells the author to pass) is published, whatever else it equals.
    if (hasRemote && head !== null && sha === head && !isRemoteTracking && !isAncestorOfOriginMain(sha)) {
      return { ref: null, why: `${label} resolves to the checked-out tip ${head.slice(0, 12)} and this clone has a remote (${remotes.join(", ")}) — «main» here is the branch under test: it cannot judge itself. Pass the PR base instead, or ${FETCH_HINT}` };
    }
    return { ref: forced, why: `explicit ${label}` };
  }

  if (originMain !== null) {
    return { ref: "origin/main", why: "origin/main resolves — the published history a reader on main can verify" };
  }

  const pushed = woodpeckerPushOfMain(head);
  if (pushed !== null) {
    return { ref: pushed, why: `Woodpecker push pipeline of main (CI_PIPELINE_EVENT=push, CI_COMMIT_BRANCH=main) and CI_COMMIT_SHA is this HEAD ${pushed.slice(0, 12)} — the commit under test IS main's tip, published by the push that fired this pipeline` };
  }

  if (hasRemote) {
    const localMain = rev("main");
    const tail = localMain === null
      ? ""
      : localMain === head
        ? " — and the local `main` IS the checked-out branch (the shape of a CI PR clone): it cannot judge itself"
        : " — and a local `main` that no origin/main backs is not it";
    return { ref: null, why: `this clone has a remote (${remotes.join(", ")}) but no origin/main, so the published trunk was not fetched here${tail}${woodpeckerNote(head)}. Undecidable: ${FETCH_HINT}` };
  }

  if (rev("main") !== null) {
    return { ref: "main", why: "no remote here, so the local main is the only trunk there is (a synthetic repo or a bare checkout)" };
  }
  return { ref: null, why: "neither origin/main nor main resolves here, and there is no remote to fetch from" };
}

module.exports = { resolveMainRef, REPO };

if (require.main === module) {
  const argv = process.argv.slice(2);
  const i = argv.indexOf("--main");
  const forced = i >= 0 ? argv[i + 1] : null;
  const r = resolveMainRef({ forced });
  process.stdout.write(JSON.stringify(r) + "\n");   // the JSON verdict is the only output; --print is the documented spelling
  process.exit(r.ref ? 0 : 2);
}
