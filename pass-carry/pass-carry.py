#!/usr/bin/env python3
"""pass-carry.py — may a review PASS carry from an old head to a new head? One byte-exact answer (O389).

THE PROBLEM. A verdict names a head. When a pull request is updated with a merge of `main` (ship-pr UPDATE,
safety.md §4), the verdict may carry to the new head only if the change the reviewer judged is unchanged. The
hub's Fable audit R2 (2026-12-05T05:28Z, verified) found seven repositories making that call with six different
tools. Four piped `git diff` into `git patch-id --stable`, which ignores whitespace: measured on git 2.53, an
indent-only Python change keeps its `--stable` id while `--verbatim` moves. One dropped binary diffs and stripped
whole .md frontmatter. And on Git for Windows the `astextplain` textconv driver truncated a .pdf diff, so two
different heads read SAME. A text diff is the wrong instrument for an identity
question: this tool never compares text diffs.

WHAT IT COMPARES. Object ids and modes. For each of the two pairs (merge-base, old head) and (new base, new
head) it reads the full tree of both commits with `git ls-tree -r -z --full-tree` and derives the paths whose
entry (mode, type, object id) differs: an addition, a deletion, a mode change (a +x bit, a symlink, a
submodule), a binary change, a rename (a deletion plus an addition: renames are never detected) — all alike.
Then, for every path in either delta:
  * the old head's and the new head's entries must be identical (both absent, or same mode and same id);
  * the merge-base's and the new base's entries must be identical. With no --new-base the two bases are the
    same commit and this holds trivially, which leaves exactly the rule "for every path changed between the
    merge-base and either head, the old and new heads' blob ids and modes are identical". With --new-base (a
    merge of `main` moves the base) it refuses a head whose result is unchanged but whose base moved under it:
    the PR's change X->Y read against a main that now says Z is a different change (Z->Y), the reviewed diff is
    not the diff that merges.
The ONE exception is an .md file (mode 100644 in both) whose two blobs differ only inside YAML frontmatter
entries named in --allow-frontmatter-keys: then, and only then, both blobs are read (`git cat-file blob`, never
a textconv) and compared — the body after the closing `---` byte for byte, every frontmatter entry whose key is
not allowed byte for byte and in order, and each allowed entry must be ONE line `key: value` in both blobs (a
continuation line under an allowed key could hide a key another YAML reader sees, so it is a difference). The
default allow set is EMPTY: the frontmatter keys this repository's tracked .md files use (measured at O389:
audience, type, domain, name, description, tools, model, title, labels, about, shell, argument-hint, repo,
pws-version, license, isolation, effort, disable-model-invocation) hold no doc pin: they route a corpus,
configure an agent or name a thing, and a change to any of them is a change to review. Keys that configure an
agent, a skill or a corpus are refused outright on the flag (exit 2), whatever the repository.

THE CROSS-CHECK (hub addendum 06:31Z). Every `git diff` this tool runs carries --no-textconv --no-ext-diff
--binary --full-index (plus --raw -z --no-abbrev --no-renames --ignore-submodules=none --no-relative). For each
pair it runs that diff and requires: exit status 0; non-empty output; its raw records equal to the ls-tree delta
(path, both modes, both ids) exactly; one `diff --git ` patch header per record; no `Binary files ` line (with
--binary git writes the binary patch; the line means binary content was dropped). Any miss is ERROR, never
SAME. A pair whose delta is empty is ERROR too: a head that changes nothing has no verdict to carry.

Usage:
  python3 -I scripts/pass-carry.py <repo dir> <merge-base> <old head> <new head>
                                   [--new-base <rev>] [--allow-frontmatter-keys k1,k2]
  python3 -I scripts/pass-carry.py --self-test [--min-cases N]

  <merge-base>   the old head's merge-base with the default branch: `git merge-base origin/main <old head>`
                 (still the same commit after the update, since the old head is not on main).
  --new-base     the new head's merge-base with the default branch: `git merge-base origin/main <new head>`.
                 Default: <merge-base> (a new head that did not take a merge of main).
Exit: 0 SAME · 1 DIFFERENT (the first differing path, in byte order, is named) · 2 ERROR (bad arguments, an
unknown revision, a base that is not an ancestor of its head, a git failure, a diff that disagrees with the
trees, an empty delta). The output is one verdict line opening with SAME, DIFFERENT or ERROR.

Git runs with every GIT_* variable dropped from its environment, GIT_NO_REPLACE_OBJECTS=1 (a replace ref could
make both readers agree on a lie), LC_ALL=C, and `-c` overrides for the config that changes a diff's shape.
The self-test is hermetic: throwaway repositories built from one `git fast-import` stream, no working-tree
checkout, no network; then one code mutant per comparison, each a copy of this file with one
`# MUT:<name>` line changed, which must turn its named case red. Three guards are layered on purpose (an empty
delta also gives an empty diff; an empty diff also fails the tree agreement), so those mutants switch the layer
under them off too, to prove each guard stands on its own.
"""

import os
import re
import subprocess
import sys
import tempfile

PROG = "pass-carry"
# The default allow set: the doc-pin keys this repository's .md frontmatter uses. Measured at O389: none.
DEFAULT_ALLOW = ()
# Keys that configure an agent, a skill, a command or a corpus are never a doc pin (compared case-insensitively).
DENY_KEYS = frozenset(k.lower() for k in (
    "name", "description", "tools", "allowed-tools", "allowed_tools", "disallowed-tools", "disallowedTools",
    "model", "effort", "isolation", "shell", "argument-hint", "disable-model-invocation", "user-invocable",
    "permissionMode", "permission-mode", "hooks", "mcpServers", "mcp-servers", "skills", "memory", "context",
    "agent", "color", "paths", "type", "domain", "audience", "license", "version", "when_to_use"))
KEY_RE = re.compile(rb"^([A-Za-z0-9_][A-Za-z0-9_.-]*)[ \t]*:(?:[ \t]|$)")
FLAG_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
DIFF_FLAGS = ("--no-textconv", "--no-ext-diff", "--binary", "--full-index", "--raw", "-z", "--no-abbrev",
              "--no-renames", "--ignore-submodules=none", "--no-relative", "--no-color")
GIT_C = ("-c", "core.quotePath=true", "-c", "color.ui=never", "-c", "diff.noprefix=false",
         "-c", "diff.mnemonicPrefix=false", "-c", "diff.relative=false", "-c", "diff.ignoreSubmodules=none",
         "-c", "core.fsmonitor=false", "-c", "core.pager=cat")


class Err(Exception):
    pass


def shown(p):
    """A path (bytes) for one output line: printable ASCII as is, everything else escaped."""
    return p.decode("utf-8", "backslashreplace").encode("ascii", "backslashreplace").decode("ascii") \
        .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C", GIT_TERMINAL_PROMPT="0")
    return env


class Repo:
    def __init__(self, path, git=("git",)):
        self.path, self.git = path, list(git)

    def run(self, *args, ok=(0,)):
        try:
            p = subprocess.run(self.git + ["-C", self.path] + list(GIT_C) + list(args), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env())
        except OSError as e:
            raise Err("cannot run git: %s" % e)
        if p.returncode not in ok:
            raise Err("git %s exited %d: %s" % (args[0], p.returncode,
                                               p.stderr.decode("utf-8", "replace").strip()[:300]))
        return p.returncode, p.stdout

    def commit(self, rev, what):
        if not rev or rev.startswith("-"):
            raise Err("%s %r is not a revision" % (what, rev))
        _, out = self.run("rev-parse", "--verify", "--quiet", rev + "^{commit}")
        oid = out.decode("ascii", "replace").strip()
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            raise Err("%s %r does not name a commit" % (what, rev))
        return oid

    def tree(self, oid):
        _, out = self.run("ls-tree", "-r", "-z", "--full-tree", oid)
        entries = {}
        for rec in out.split(b"\0"):
            if not rec:
                continue
            meta, sep, path = rec.partition(b"\t")
            parts = meta.split(b" ")
            if not sep or len(parts) != 3 or not path:
                raise Err("unparseable ls-tree record in %s: %r" % (oid[:12], rec[:80]))
            entries[path] = (parts[0].decode("ascii"), parts[1].decode("ascii"), parts[2].decode("ascii"))
        if not entries:
            raise Err("ls-tree read no entry in %s" % oid[:12])
        return entries

    def blob(self, oid):
        return self.run("cat-file", "blob", oid)[1]


def delta(a, b):
    """Paths whose entry differs between two trees, with both entries (None = absent)."""
    return {p: (a.get(p), b.get(p)) for p in set(a) | set(b) if a.get(p) != b.get(p)}


def raw_records(out):
    """The raw records at the head of `git diff --raw -z` output, and the patch text after them."""
    toks, i, recs = out.split(b"\0"), 0, {}
    while i < len(toks) and toks[i].startswith(b":"):
        meta = toks[i][1:].split(b" ")
        if len(meta) != 5 or i + 1 >= len(toks) or not toks[i + 1]:
            raise Err("unparseable raw diff record %r" % toks[i][:80])
        sm, dm, so, do = (x.decode("ascii") for x in meta[:4])
        recs[toks[i + 1]] = (sm, dm, so, do)
        i += 2
    patch = b"\0".join(toks[i:]).lstrip(b"\0")
    return recs, patch


def cross_check(repo, base, head, d, label):
    rc, out = repo.run("diff", *DIFF_FLAGS, base, head, "--", ok=(0, 1, 2, 128, 129))
    if rc != 0:  # MUT:diff-rc
        raise Err("git diff %s exited %d (a failed diff is never SAME)" % (label, rc))
    if not out.strip(b"\0\n"):  # MUT:diff-empty
        raise Err("git diff %s printed nothing (an empty diff is never SAME)" % label)
    recs, patch = raw_records(out)
    z = "0" * len(base)
    want = {p: (o[0] if o else "000000", n[0] if n else "000000", o[2] if o else z, n[2] if n else z)
            for p, (o, n) in d.items()}
    if recs != want:  # MUT:diff-agree
        bad = sorted(set(recs) ^ set(want)) or sorted(p for p in want if recs.get(p) != want[p])
        raise Err("git diff %s disagrees with the trees at %s (%d raw record(s), %d tree change(s))"
                  % (label, shown(bad[0]), len(recs), len(want)))
    lines = patch.split(b"\n")
    heads = sum(1 for ln in lines if ln.startswith(b"diff --git "))
    if heads != len(recs) or any(ln.startswith(b"Binary files ") for ln in lines):  # MUT:diff-patch
        raise Err("git diff %s patch is incomplete (%d header(s) for %d record(s), or a binary diff was dropped)"
                  % (label, heads, len(recs)))


def frontmatter(blob):
    """(entries, body) of a blob that opens with a `---` line and has a closing `---` line, else None.
    An entry is a column-0 `key:` line plus the lines under it; lines before the first key are entry None."""
    if not blob.startswith(b"---\n"):
        return None
    end = blob.find(b"\n---\n", 3)
    if end == -1:
        return None
    entries = []
    for line in blob[4:end + 1].split(b"\n")[:-1]:
        m = KEY_RE.match(line)
        if m or not entries:
            entries.append([m.group(1).decode("ascii") if m else None, line])
        else:
            entries[-1].append(line)
    return entries, blob[end + 5:]


def fm_equivalent(repo, a, b, allow):
    """True if blobs a and b differ only inside one-line frontmatter entries whose key is allowed."""
    fa, fb = frontmatter(repo.blob(a)), frontmatter(repo.blob(b))
    if fa is None or fb is None:  # MUT:fm-none
        return False
    if fa[1] != fb[1]:  # MUT:fm-body
        return False
    for ents in (fa[0], fb[0]):
        if any(e[0] in allow and len(e) != 2 for e in ents):  # MUT:fm-oneline
            return False
    kept = lambda ents: [e for e in ents if e[0] not in allow]  # MUT:fm-allow
    return kept(fa[0]) == kept(fb[0])  # MUT:fm-rest


def same_entry(repo, path, x, y, allow):
    """None if entries x and y are the same for the carry rule, else the reason they differ. An entry is
    (mode, type, id); the type follows from the mode (100644/100755/120000 blob, 160000 commit)."""
    if x is None and y is None:
        return None
    if x is None or y is None:  # MUT:presence
        return "present in the %s only" % ("second" if x is None else "first")
    if x[0] != y[0]:  # MUT:mode
        return "mode %s vs %s" % (x[0], y[0])
    if x[2] != y[2]:  # MUT:oid
        md = path.endswith(b".md") and x[0] == "100644" and x[1] == "blob" == y[1]  # MUT:fm-md
        if allow and md and fm_equivalent(repo, x[2], y[2], allow):
            return None
        return "%s %s vs %s" % (x[1], x[2][:12], y[2][:12])
    return None


def parse_allow(text):
    keys = tuple(k.strip() for k in text.split(",") if k.strip()) if text is not None else DEFAULT_ALLOW
    for k in keys:
        if not FLAG_KEY_RE.match(k):
            raise Err("--allow-frontmatter-keys: %r is not a plain YAML key" % k)
        if k.lower() in DENY_KEYS:  # MUT:deny
            raise Err("--allow-frontmatter-keys: %r configures an agent, a skill or a corpus and is never a doc pin"
                      % k)
    return frozenset(keys)


def carry(repo_dir, mb, old, new, new_base=None, allow_text=None, git=("git",)):
    """-> (exit code, verdict line)."""
    try:
        allow = parse_allow(allow_text)
        if not os.path.isdir(repo_dir):
            raise Err("%s is not a directory" % repo_dir)
        repo = Repo(repo_dir, git)
        c = {k: repo.commit(v, k) for k, v in (("merge-base", mb), ("old head", old), ("new head", new),
                                                ("new base", new_base if new_base is not None else mb))}
        for base, head in (("merge-base", "old head"), ("new base", "new head")):
            rc, _ = repo.run("merge-base", "--is-ancestor", c[base], c[head], ok=(0, 1))
            if rc != 0:  # MUT:ancestor
                raise Err("the %s %s is not an ancestor of the %s %s" % (base, c[base][:12], head, c[head][:12]))
        trees = {k: repo.tree(v) for k, v in c.items()}
        d_old = delta(trees["merge-base"], trees["old head"])
        d_new = delta(trees["new base"], trees["new head"])
        for d, base, head in ((d_old, "merge-base", "old head"), (d_new, "new base", "new head")):
            if not d:  # MUT:empty-delta
                raise Err("the %s %s changes nothing against the %s (no verdict to carry)"
                          % (head, c[head][:12], base))
            cross_check(repo, c[base], c[head], d, "%s..%s" % (base, head))
        paths = sorted(set(d_old) | set(d_new))
        diffs, fm = [], []
        for p in paths:
            why = same_entry(repo, p, trees["old head"].get(p), trees["new head"].get(p), allow)
            if why:
                diffs.append((p, "old head vs new head: " + why))
                continue
            why = same_entry(repo, p, trees["merge-base"].get(p), trees["new base"].get(p), allow)
            if why:  # MUT:base
                diffs.append((p, "merge-base vs new base (the base moved under the change): " + why))
                continue
            if trees["old head"].get(p) != trees["new head"].get(p) or \
                    trees["merge-base"].get(p) != trees["new base"].get(p):
                fm.append(p)
    except Err as e:
        return 2, "ERROR: %s" % e
    if diffs:
        p, why = diffs[0]
        return 1, "DIFFERENT: %s: %s (%d of %d path(s) differ)" % (shown(p), why, len(diffs), len(paths))
    tail = ("; frontmatter-only in allowed key(s) %s: %s" % (",".join(sorted(allow)), ", ".join(shown(p) for p in fm))
            if fm else "")
    return 0, "SAME: %d path(s) compared, old head %s and new head %s carry the same change%s" % (
        len(paths), c["old head"][:12], c["new head"][:12], tail)


# ------------------------------------------------------------------------------------------------- self-test
class Fx:
    """A throwaway repository whose commits come from ONE `git fast-import` stream: no checkout, exact modes on
    every OS, one process instead of hundreds. commit() and merge() return a mark; finish() runs the import and
    resolve() turns marks into commit ids."""

    def __init__(self, root):
        self.dir = os.path.join(root, "repo")
        os.makedirs(self.dir)
        self.g("init", "-q", ".")
        # attributes come from the work tree or info/, never from the commit being diffed: arm the .pdf driver here
        with open(os.path.join(self.dir, ".git", "info", "attributes"), "w") as f:
            f.write("*.pdf diff=pdf\n")
        self.stream, self.n, self.marks = [], 0, {}

    def g(self, *args, data=None):
        p = subprocess.run(["git", "-C", self.dir, "-c", "core.hooksPath=" + os.devnull] + list(args),
                           input=data if data is not None else b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=git_env())
        if p.returncode != 0:
            raise RuntimeError("fixture git %s: %s" % (args[0], p.stderr.decode("utf-8", "replace")))
        return p.stdout.decode("utf-8", "replace").strip()

    def commit(self, parent, changes, msg="c", merge=None):
        """changes: path -> bytes (100644) | ("x", bytes) | ("l", target) | None (delete). The tree is the
        parent's tree (the first parent's, for a merge) plus the changes."""
        self.n += 1
        mark = ":%d" % self.n
        m = msg.encode()
        out = [b"commit refs/heads/fx\nmark %s\ncommitter pc <pc@selftest.invalid> %d +0000\ndata %d\n%s\n"
               % (mark.encode(), 1700000000 + self.n, len(m), m)]
        out.append(b"from %s\n" % parent.encode() if parent else b"deleteall\n")
        if merge:
            out.append(b"merge %s\n" % merge.encode())
        for path, v in sorted(changes.items()):
            if v is None:
                out.append(b"D %s\n" % path.encode())
                continue
            mode, data = ("100644", v) if isinstance(v, bytes) else ({"x": "100755", "l": "120000"}[v[0]], v[1])
            out.append(b"M %s inline %s\ndata %d\n%s\n" % (mode.encode(), path.encode(), len(data), data))
        self.stream.append(b"".join(out) + b"\n")
        return mark

    def merge(self, a, b, changes=None):
        """A two-parent commit on a's tree plus changes (what a merge of main produces)."""
        return self.commit(a, changes or {}, "merge", merge=b)

    def finish(self):
        marks = os.path.join(os.path.dirname(self.dir), "marks")
        self.g("fast-import", "--quiet", "--export-marks=" + marks, data=b"".join(self.stream) + b"done\n")
        with open(marks) as f:
            self.marks = dict(line.split() for line in f if line.strip())

    def resolve(self, v):
        return self.marks.get(v, v) if isinstance(v, str) else v


PY = b"def f():\n    return 1\n\n\ndef g():\n    return 2\n"
PY_R = b"def g():\n    return 2\n\n\ndef f():\n    return 1\n"
PY_R_INDENT = b"def g():\n        return 2\n\n\ndef f():\n    return 1\n"
YML = b"jobs:\n  a:\n    run: echo a\n"
YML_WS = b"jobs:\n  a:\n    run: echo a \n"
YML_WS2 = b"jobs:\n  a:\n    run:  echo a\n"
HUNKS = b"A\nB\nC\nD\nE\nF\n"
HUNKS_1 = b"A\nX\nB\nC\nD\nE\nY\nF\n"
HUNKS_2 = b"A\nY\nB\nC\nD\nE\nX\nF\n"
DOC = b"---\ntype: runbook\nlast-verified: 2026-12-01\naudience: staff\n---\n# Doc\n\nBody.\n"
DOC_PIN = b"---\ntype: runbook\nlast-verified: 2026-12-05\naudience: staff\n---\n# Doc\n\nBody.\n"
DOC_PIN_BODY = b"---\ntype: runbook\nlast-verified: 2026-12-05\naudience: staff\n---\n# Doc\n\nBody!\n"
DOC_PIN_ML = b"---\ntype: runbook\nlast-verified: 2026-12-05\n  tools: Bash\naudience: staff\n---\n# Doc\n\nBody.\n"
AGENT = b"---\nname: v\nlast-verified: 2026-12-01\ntools: Read, Grep\nmodel: sonnet\n---\nYou verify.\n"
AGENT_PIN = b"---\nname: v\nlast-verified: 2026-12-05\ntools: Read, Grep\nmodel: sonnet\n---\nYou verify.\n"
AGENT_TOOLS = b"---\nname: v\nlast-verified: 2026-12-05\ntools: Read, Grep, Bash\nmodel: opus\n---\nYou verify.\n"
PDF_A = b"%PDF-1.4\n" + bytes(range(256)) + b"\n%%EOF\n"
PDF_B = b"%PDF-1.4\n" + bytes(reversed(range(256))) + b"\n%%EOF\n"


STUB = r"""import subprocess, sys
MODE = %r
args = sys.argv[1:]
if "diff" not in args:
    sys.exit(subprocess.run(["git"] + args).returncode)
if MODE == "empty":
    sys.exit(0)
p = subprocess.run(["git"] + args, stdout=subprocess.PIPE)
out = p.stdout
if MODE == "droprec":  # drop the last raw record AND its patch section: only the tree agreement can see it
    t = out.split(b"\0")
    i = 0
    while i < len(t) and t[i].startswith(b":"):
        i += 2
    head, patch = b"\0".join(t[:i - 2]) + b"\0", b"\0".join(t[i:])
    out = head + patch[:patch.rfind(b"\ndiff --git ") + 1]
if MODE == "nohdr":  # hide the last patch header: only the header count can see it
    k = out.rfind(b"\ndiff --git ")
    out = out[:k + 1] + b"xdiff" + out[k + 5:]
sys.stdout.buffer.write(out)
sys.exit(1 if MODE == "rc1" else p.returncode)
"""


def stub_git(root, mode):
    """A git wrapper that runs the real git, except `diff`: rc1 -> the real output, exit 1 (a pipefail miss);
    empty -> no output, exit 0; droprec -> one record and its patch dropped; nohdr -> one patch header hidden."""
    path = os.path.join(root, "stub-%s.py" % mode)
    with open(path, "w") as f:
        f.write(STUB % mode)
    return [sys.executable, "-I", path]


def build_cases(root):
    fx = Fx(root)
    base = fx.commit(None, {"a.py": PY, "c.yml": YML, "d.bin": b"\x00\x01\x02", "run.sh": b"echo\n",
                            "old.txt": b"keep me\n", "docs/r.md": DOC, ".claude/agents/v.md": AGENT, "h.txt": HUNKS,
                            "notes.txt": DOC, "docs/plain.md": b"# Plain\nlast-verified: 2026-12-01\n",
                            "p/doc.pdf": PDF_A, "other.txt": b"o\n"})
    n = [0]

    def chg(ch, parent=None):
        n[0] += 1
        return fx.commit(parent or base, ch, "c%d" % n[0])  # a distinct message: a distinct commit
    work = {"a.py": PY_R}  # a change the PR makes, so every head has a delta
    w = lambda **kw: dict(work, **{k.replace("__", "/").replace("_DOT_", "."): v for k, v in kw.items()})
    old = chg(work)
    cases = []  # (name, args, kwargs, expected rc)
    add = lambda name, o, n_, exp, **kw: cases.append((name, (fx.dir, base, o, n_), kw, exp))
    add("1. same head (control)", old, old, 0)
    add("2. identical trees in two commits", old, chg(work), 0)
    add("3. indent-only .py", old, chg({"a.py": PY_R_INDENT}), 1)
    add("4. whitespace-only YAML", chg(w(c_DOT_yml=YML_WS)), chg(w(c_DOT_yml=YML_WS2)), 1)
    add("5. binary change", chg(w(d_DOT_bin=b"\x00\x01\x03")), chg(w(d_DOT_bin=b"\x00\x01\x04")), 1)
    add("6. mode-only change", old, chg(w(run_DOT_sh=("x", b"echo\n"))), 1)
    add("7. rename to two names", chg(w(old_DOT_txt=None, new_DOT_txt=b"keep me\n")),
        chg(w(old_DOT_txt=None, renamed_DOT_txt=b"keep me\n")), 1)
    add("8. rename against no rename", old, chg(w(old_DOT_txt=None, new_DOT_txt=b"keep me\n")), 1)
    pin = chg(w(docs__r_DOT_md=DOC_PIN))
    add("9. doc-pin frontmatter only, key allowed", old, pin, 0, allow_text="last-verified")
    add("10. doc-pin frontmatter only, default allow set (empty)", old, pin, 1)
    agent = lambda b: chg(dict(work, **{".claude/agents/v.md": b}))
    add("11. tools:/model: in .claude/agents/*.md, pin allowed", agent(AGENT_PIN), agent(AGENT_TOOLS), 1,
        allow_text="last-verified")
    add("12. agent pin-only change, pin allowed (control for 11)", old, agent(AGENT_PIN), 0,
        allow_text="last-verified")
    add("13. allowed .md with a body change too", old, chg(w(docs__r_DOT_md=DOC_PIN_BODY)), 1,
        allow_text="last-verified")
    add("14. allowed key with a continuation line", old, chg(w(docs__r_DOT_md=DOC_PIN_ML)), 1,
        allow_text="last-verified")
    add("15. reorder of a hunk", chg(w(h_DOT_txt=HUNKS_1)), chg(w(h_DOT_txt=HUNKS_2)), 1)
    add("16. added empty file", old, chg(w(empty_DOT_txt=b"")), 1)
    add("17. symlink with the same bytes as the file", chg(w(ln=b"other.txt")), chg(w(ln=("l", b"other.txt"))), 1)
    add("18. .pdf change under a failing textconv driver", chg(w(p__doc_DOT_pdf=PDF_B)),
        chg(w(p__doc_DOT_pdf=PDF_B + b"%x\n")), 1)
    add("19. .pdf change under a truncating textconv driver", chg(w(p__doc_DOT_pdf=PDF_B)),
        chg(w(p__doc_DOT_pdf=PDF_B + b"%y\n")), 1, git_tc="truncate")
    add("20. deleted in the new head only", old, chg(w(other_DOT_txt=None)), 1)
    main2 = chg({"main.txt": b"main moved\n"})
    upd = fx.merge(old, main2, {"main.txt": b"main moved\n"})
    add("21. merge of main touching other paths, --new-base", old, upd, 0, new_base=main2)
    add("22. the same merge without --new-base", old, upd, 1)
    main3 = chg({"a.py": b"def z():\n    return 0\n"})
    upd3 = fx.merge(old, main3, {"a.py": PY_R})
    add("23. main changed the PR's file, result kept (a silent revert of main)", old, upd3, 1, new_base=main3)
    add("24. --allow-frontmatter-keys tools is refused", old, pin, 2, allow_text="tools,last-verified")
    add("25. --allow-frontmatter-keys with a non-key", old, pin, 2, allow_text="a b")
    add("26. unknown revision", old, "no-such-ref-pc", 2)
    add("27. a base that is not an ancestor of the new head", old, upd, 2, new_base=chg({"x": b"x\n"}))
    add("28. empty delta (merge-base = old head)", base, base, 2)
    add("33. a frontmatter-pin change in a file that is not .md, key allowed", old,
        chg(w(notes_DOT_txt=DOC_PIN)), 1, allow_text="last-verified")
    add("34. an allowed .md without frontmatter", old,
        chg(w(docs__plain_DOT_md=b"# Plain\nlast-verified: 2026-12-05\n")), 1, allow_text="last-verified")
    two = chg(w(d_DOT_bin=b"\x09"))  # two changed paths, so a dropped record leaves a non-empty diff
    for mode, num in (("rc1", 29), ("empty", 30), ("droprec", 31), ("nohdr", 32)):  # numbered before 33, 34
        add("%d. git diff stub %s on a SAME pair is ERROR" % (num, mode), two, chg(w(d_DOT_bin=b"\x09")), 2, stub=mode)
    fx.finish()
    res = [(name, tuple(fx.resolve(x) for x in args), {k: fx.resolve(v) for k, v in kw.items()}, exp)
           for name, args, kw, exp in cases]
    return fx, res


def run_cases(only=None):
    passed, failed = 0, []
    with tempfile.TemporaryDirectory(prefix="pass-carry-st.") as root:
        fx, cases = build_cases(root)
        tc_dir = os.path.join(root, "tc")
        os.makedirs(tc_dir)
        drivers = {}
        for name, body in (("fail", "import sys\nsys.stdout.write('partial')\nsys.exit(3)\n"),
                           ("truncate", "import sys\nsys.stdout.write('%PDF (text layer empty)\\n')\n")):
            p = os.path.join(tc_dir, name + ".py")
            with open(p, "w") as f:
                f.write(body)
            drivers[name] = '"%s" -I "%s"' % (sys.executable.replace("\\", "/"), p.replace("\\", "/"))
        current_tc = None
        for name, args, kw, exp in cases:
            if only and not name.startswith(only):
                continue
            kw = dict(kw)
            stub = kw.pop("stub", None)
            git = stub_git(root, stub) if stub else ("git",)
            tc = drivers[kw.pop("git_tc", "fail")]
            if tc != current_tc:
                fx.g("config", "diff.pdf.textconv", tc)
                current_tc = tc
            if name.startswith(("18.", "19.")):
                # positive control: the driver is live in this repository, and a plain `git diff` fails (18) or
                # shows two different .pdf heads as one text (19); the tool must still read DIFFERENT
                r = subprocess.run(["git", "-C", fx.dir, "diff", "--textconv", args[2], args[3], "--", "p/doc.pdf"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env())
                armed = (r.returncode != 0 if name.startswith("18.") else
                         (r.returncode == 0 and b"@@" not in r.stdout and b"Binary files" not in r.stdout))
                if not armed:
                    failed.append(name)
                    print("FAIL %s: the textconv trap is not armed (rc %d)" % (name, r.returncode))
                    continue
            try:
                rc, line = carry(*args, git=git, **kw)
            except Exception as e:  # a crash is a red case, never a pass
                rc, line = -1, "CRASH %s: %s" % (type(e).__name__, e)
            if rc == exp:
                passed += 1
                print("ok %s -> rc %d %s" % (name, rc, line[:140]))
            else:
                failed.append(name)
                print("FAIL %s: expected rc %d, got rc %d: %s" % (name, exp, rc, line))
    return passed, failed


# One mutant per comparison: (name, [(the `# MUT:` tag, the text on that line, its replacement)], the case that
# must turn red). Layered guards (see the docstring) are proven with a second edit that removes the layer under them.
MUTANTS = (
    ("oid", [("oid", "x[2] != y[2]", "False")], "3."),
    ("mode", [("mode", "x[0] != y[0]", "False")], "6."),
    ("presence", [("presence", "x is None or y is None", "False")], "8."),
    ("base", [("base", "if why:", "if False:")], "23."),
    ("fm-body", [("fm-body", "fa[1] != fb[1]", "False")], "13."),
    ("fm-oneline", [("fm-oneline", "len(e) != 2", "False")], "14."),
    ("fm-allow", [("fm-allow", "e[0] not in allow]", "True]")], "9."),
    ("fm-rest", [("fm-rest", "kept(fa[0]) == kept(fb[0])", "True")], "11."),
    ("deny", [("deny", "k.lower() in DENY_KEYS", "False")], "24."),
    ("ancestor", [("ancestor", "rc != 0", "False")], "27."),
    ("diff-rc", [("diff-rc", "rc != 0", "False")], "29."),
    ("diff-empty", [("diff-empty", "not out.strip(b\"\\0\\n\")", "False"), ("diff-agree", "recs != want", "False")],
     "30."),
    ("diff-agree", [("diff-agree", "recs != want", "False")], "31."),
    ("diff-patch", [("diff-patch", "heads != len(recs)", "False")], "32."),
    ("fm-md", [("fm-md", "path.endswith(b\".md\")", "True")], "33."),
    ("fm-none", [("fm-none", "fa is None or fb is None", "False")], "34."),
    ("empty-delta", [("empty-delta", "not d", "False"), ("diff-empty", "not out.strip(b\"\\0\\n\")", "False")],
     "28."),
)


def run_mutants():
    src = open(os.path.abspath(__file__), encoding="utf-8").read()
    lines = src.split("\n")
    passed, failed = 0, []
    with tempfile.TemporaryDirectory(prefix="pass-carry-mut.") as root:
        for name, edits, case in MUTANTS:
            label = "mutant %s turns case %s red" % (name, case.rstrip("."))
            mut, stale = list(lines), None
            for tag, old, new in edits:
                at = [i for i, ln in enumerate(lines) if ln.rstrip().endswith("# MUT:" + tag)]
                if len(at) != 1 or lines[at[0]].count(old) != 1:
                    stale = "%s: %d tagged line(s)" % (tag, len(at))
                    break
                mut[at[0]] = mut[at[0]].replace(old, new)
            if stale:
                failed.append(label)
                print("FAIL %s: the anchor is stale (%s)" % (label, stale))
                continue
            path = os.path.join(root, "mut-%s.py" % name)
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(mut))
            p = subprocess.run([sys.executable, "-I", path, "--self-test", "--no-mutants", "--only", case],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out = p.stdout.decode("utf-8", "replace")
            if p.returncode == 1 and ("\nFAIL " + case) in "\n" + out:
                passed += 1
                print("ok %s" % label)
            else:
                failed.append(label)
                print("FAIL %s: the mutant survived (rc %d): %s" % (label, p.returncode, out.strip()[-300:]))
    return passed, failed


def self_test(min_cases, mutants=True, only=None):
    print("== pass-carry.py --self-test ==")
    passed, failed = run_cases(only)
    if mutants:
        mp, mf = run_mutants()
        passed, failed = passed + mp, failed + mf
    print("pass-carry --self-test: %d passed, %d failed (floor %d)" % (passed, len(failed), min_cases))
    if failed:
        print("pass-carry --self-test: FAIL: %s" % "; ".join(failed))
        return 1
    if passed < min_cases:
        print("pass-carry --self-test: FAIL: %d case(s) passed, below the floor %d" % (passed, min_cases))
        return 1
    return 0


USAGE = ("usage: pass-carry.py <repo dir> <merge-base> <old head> <new head> [--new-base REV] "
         "[--allow-frontmatter-keys k1,k2]\n       pass-carry.py --self-test [--min-cases N]")


def main(argv):
    pos, opt, i = [], {}, 0
    flags = {"--new-base": 1, "--allow-frontmatter-keys": 1, "--min-cases": 1, "--only": 1,
             "--self-test": 0, "--no-mutants": 0}
    while i < len(argv):
        a = argv[i]
        key, eq, val = a.partition("=")
        if key in flags and a.startswith("--"):
            if flags[key]:
                if not eq:
                    i += 1
                    if i >= len(argv):
                        print("ERROR: %s needs a value\n%s" % (key, USAGE))
                        return 2
                    val = argv[i]
                opt[key] = val
            elif eq:
                print("ERROR: %s takes no value\n%s" % (key, USAGE))
                return 2
            else:
                opt[key] = True
        elif a.startswith("--") or a in ("-h",):
            print(("ERROR: unknown option %s\n" % a if a not in ("--help", "-h") else "") + USAGE)
            return 0 if a in ("--help", "-h") else 2
        else:
            pos.append(a)
        i += 1
    if "--self-test" in opt:
        if pos:
            print("ERROR: --self-test takes no positional argument\n" + USAGE)
            return 2
        try:
            floor = int(opt.get("--min-cases", "0"))
        except ValueError:
            print("ERROR: --min-cases needs an integer")
            return 2
        return self_test(floor, "--no-mutants" not in opt, opt.get("--only"))
    if len(pos) != 4 or set(opt) - {"--new-base", "--allow-frontmatter-keys"}:
        print("ERROR: four positional arguments are required\n" + USAGE)
        return 2
    try:
        rc, line = carry(pos[0], pos[1], pos[2], pos[3], opt.get("--new-base"), opt.get("--allow-frontmatter-keys"))
    except Exception as e:  # an unexpected failure is ERROR (exit 2), never a verdict
        rc, line = 2, "ERROR: %s: %s" % (type(e).__name__, e)
    print(line)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
