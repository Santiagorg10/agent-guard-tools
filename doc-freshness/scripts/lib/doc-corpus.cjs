/* Phase DOC-FRESH-1 — THE ONE HOME for "which docs are governed" and "which values are legal".
 *
 * ⚠️ READ THIS BEFORE ADDING ANYTHING TO THIS FILE.
 * This module holds DATA and PURE FUNCTIONS ONLY — no `git`, no `process.exit`, no side effects,
 * no I/O beyond `fs.readdirSync` for the corpus walk. That boundary is deliberate and it is the
 * reason extracting it is safe where WF-18 refused to extract a shared core: WF-18's donor was
 * 407 lines of MECHANISM, and patching a shared MECHANISM is what silenced two unrelated locks
 * into green skips during WF-15. A constant is not a mechanism. Each consumer keeps its own
 * walker, its own verdict and its own exit-code policy; they share only the definition of the
 * population and the legal vocabulary — which is exactly what the owner's SSOT rule names.
 *
 * WHY IT EXISTS AT ALL. `FAMILIES` and `AUDIENCE_VALUES` lived in `doc-integrity-gate.cjs`, which
 * has no `require.main === module` guard: requiring it RUNS the gate and calls `process.exit`.
 * So a second script could not import them, and the only alternative was a second copy — the
 * double-source bug this rule exists to prevent. The gate now requires this file; nothing was
 * re-declared anywhere.
 *
 * CONSUMERS (keep this list honest — it is how you know what a change here breaks):
 *   scripts/doc-integrity-gate.cjs   — §3d/§3g/§3j structural lint, fail-on-delta
 *   scripts/doc-freshness.cjs        — DOC-FRESH-1 commit-pin freshness detector (uses governedDocsFromPaths under --ref)
 */
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const REPO = path.resolve(__dirname, "..", "..");

// ── The three RAG doc families ───────────────────────────────────────────────
// Moved VERBATIM from doc-integrity-gate.cjs (Phase O19). The globs are precise on purpose:
// README/INDEX/ETL-* do not match Model-*/Feature-*/API-*.
const FAMILIES = [
  { dir: "docs/03-Database-Models", prefix: "Model-", graph: true },
  { dir: "docs/02-Domains", prefix: "Feature-", graph: true },
  { dir: "docs/04-API-Contracts", prefix: "API-", graph: false }, // §3g: graph blocks are Model-only
];

function listDocs(fam) {
  const abs = path.join(REPO, fam.dir);
  if (!fs.existsSync(abs)) return [];
  return fs
    .readdirSync(abs)
    .filter((f) => f.startsWith(fam.prefix) && f.endsWith(".md"))
    .map((f) => `${fam.dir}/${f}`);
}

/**
 * Phase DOC-FRESH-REF-1 — the SAME include rule applied to a list of repo-relative paths a caller
 * got from `git ls-tree -r --name-only <rev>`. PURE: no git here (see the header); the caller owns
 * the spawn. A family doc is DIRECTLY under its dir (no subdirectory), starts with the prefix and
 * ends .md — exactly what `listDocs` selects with `readdirSync`.
 */
function governedDocsFromPaths(paths) {
  const out = [];
  for (const fam of FAMILIES) {
    for (const p of paths) {
      if (!p.startsWith(fam.dir + "/")) continue;
      const f = p.slice(fam.dir.length + 1);
      if (f.includes("/")) continue;
      if (f.startsWith(fam.prefix) && f.endsWith(".md")) out.push(p);
    }
  }
  return out.sort();
}

/** Every governed doc, repo-relative, sorted. THE denominator — measured, never written down. */
function governedDocs() {
  const out = [];
  for (const fam of FAMILIES) out.push(...listDocs(fam));
  return out.sort();
}

// ── The legal vocabularies ───────────────────────────────────────────────────
// §3j `audience:` — the THREE legal values, nothing else (Phase O21.1).
const AUDIENCE_VALUES = ["staff", "admin-only", "excluded"];

// DOC-FRESH-1 `verification-mode:` — the THREE legal values.
//   code       the doc describes live code; its `verified-paths` are checked against the pin
//   prose-only the doc has no code dependency. EXPLICIT — never inferred from a missing field
//   historical the doc deliberately records retired material. Its citations MAY be dead, and
//              that is the record working, not rot (API-Surveys.md / Feature-Surveys.md)
const VERIFICATION_MODES = ["code", "prose-only", "historical"];

// The six statuses the freshness detector may emit. Exhaustive and closed: a seventh would be a
// contract change, and pinning the list here is what lets a test assert the contract.
const FRESHNESS_STATUSES = ["CLEAN", "REVIEW_REQUIRED", "BROKEN_REF", "UNPINNED", "HISTORICAL", "UNVERIFIABLE"];

// ── Frontmatter ──────────────────────────────────────────────────────────────
/**
 * Return the raw text INSIDE the leading `---` … `---` fence, or null when there is no fence.
 *
 * 🔑 FENCE-SCOPING IS A SECURITY PROPERTY, NOT TIDINESS — it is the anti-#21 defence.
 * CI-Stack's O23 consumer-drift detector was adjudicated CONFIRMED for crediting adoption from
 * text ANYWHERE in a file, so a prose mention satisfied it. Every reader here is fence-scoped, so
 * a doc that merely DISCUSSES `verification-mode` in its body — including this repo's own protocol
 * doc, which must print the example — is never credited for declaring one. A detector that can be
 * satisfied by prose is not a detector.
 */
function frontmatterBlock(body) {
  if (!body.startsWith("---")) return null;
  const end = body.indexOf("\n---", 3);
  if (end === -1) return null;
  return body.slice(3, end);
}

/**
 * Read ONE scalar key out of the frontmatter fence, YAML-correctly enough for this corpus.
 *
 * 🔻 THIS REPLACES A LINE-REGEX THAT REJECTED LEGAL YAML, AND THAT DEFECT IS WHY THE FUNCTION
 * EXISTS. `doc-integrity-gate.cjs` matched `/^audience:[ \t]*(\S+)[ \t]*$/m` — a pattern that
 * requires the line to END at the value. `Feature-Edge-Networking.md` declares
 * `audience: admin-only  # <why>`, which is valid YAML with the correct value, and the gate
 * counted it as ABSENT. The author believes the field is set; the gate believes it is not; both
 * are green (R146 — a field that gains a second meaning breaks its readers silently).
 *
 * Handles, because the corpus contains them or trivially could: a trailing `#` comment, single or
 * double quotes, and surrounding whitespace. Returns null when the key is absent.
 *
 * ⚠️ STATED LIMIT: `#` inside a QUOTED value would be truncated. Measured over all 69 governed
 * docs that carry an `audience:` key — zero do, and the legal values contain no `#`. Recorded
 * rather than handled, because a full YAML parser is a dependency this repo does not have
 * (`js-yaml` is in no package.json — checked) and the ladder says do not add one for 20 lines.
 */
function frontmatterScalar(body, key) {
  const fm = frontmatterBlock(body);
  if (fm === null) return null;
  const m = fm.match(new RegExp(String.raw`^${key}:(.*)$`, "m"));
  if (!m) return null;
  let v = m[1].replace(/\s+#.*$/, "").trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
  return v;
}

/** True when the doc declares a `type:` inside its fence (§3d). */
function hasFrontmatterType(body) {
  const v = frontmatterScalar(body, "type");
  return v !== null && v.length > 0;
}

/**
 * §3j audience, as a CLASSIFICATION rather than a boolean — the caller needs to tell
 * "never declared" from "declared something illegal", because only the second is a typo a
 * human should be told about by name.
 *   { state: "valid"|"illegal"|"absent", value: <raw|null> }
 */
function classifyAudience(body) {
  const v = frontmatterScalar(body, "audience");
  if (v === null || v === "") return { state: "absent", value: null };
  return { state: AUDIENCE_VALUES.includes(v) ? "valid" : "illegal", value: v };
}

module.exports = {
  REPO,
  FAMILIES,
  listDocs,
  governedDocs,
  governedDocsFromPaths,
  AUDIENCE_VALUES,
  VERIFICATION_MODES,
  FRESHNESS_STATUSES,
  frontmatterBlock,
  frontmatterScalar,
  hasFrontmatterType,
  classifyAudience,
};
