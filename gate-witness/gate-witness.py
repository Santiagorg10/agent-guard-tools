#!/usr/bin/env python3
"""gate-witness.py - does an open pull request change the CI gates that judge it? (CI-Stack O218)

THE GAP IT CLOSES. Every repository Woodpecker builds is judged by its own `.woodpecker/*.yml` and by the scripts
those files run, and the pull request under review can edit all of them. A PR can drop a step, add `set +e`, edit
a gate script to pass, or (Lab-Repo PR #131's verifier, task.md S14) remove the command from `pipeline.yml` and
regenerate a consistent `build.yml`, which `ci-compose --check` and F6 both pass. The PR's own pipeline cannot
report this: whatever judges the change is part of the change (R97). This poller runs on the ci-host, outside every
PR's reach, and writes one result named `ci-stack/gate-witness` on each open PR head into `main`.

THE GATE SURFACE of a ref R (task.md section 1c-2, derived per ref, R92/R94), the union of:
  * every tracked `.woodpecker/*.yml` and `.woodpecker/*.yaml`, and `pipeline.yml` when tracked;
  * every word in the `commands:` of a step, service or clone entry of those files that is a tracked blob path at R
    and sits in EXECUTED POSITION: the first word of a command (after `VAR=value` assignments, the shell's
    reserved words and the prefixes exec|command|nohup); the word after bash|sh|python|python3|node|source|.|perl|
    ruby|pwsh with its flags skipped; any `./`-prefixed word; a `bash -c '<string>'` / `sh -c` argument is
    re-tokenised ONE level. Commands are split by a POSIX-quoting lexer (`;`, `&&`, `|`, `(`, a backquote and a
    newline end a command; a redirect's target is data; `#` starts a comment only at a word's start);
  * every word after `--config`, `-c` or `--config-file`, and the value of `--config=`;
  * `.gitleaks.toml` and `.gitleaksignore` when a command names `gitleaks`;
  * depth 2 (O369): each tracked depth-1 path with a `.sh` name, a shell shebang, or a bash/sh invocation is read at
    that same ref, up to MAX_SHELL_BYTES (256 KiB), and each tracked path it runs is added: the rules above
    without the config words, env also a prefix, a quoted ./ word a child only after timeout|run_step|xargs|
    retry|sudo|nice|stdbuf, and run_step's bare path argument a child. A blob several paths name is read once.
  Each pipeline command is read twice and the words united. main's own reading (_main_paths) is the rule list above
  over the whole string, unchanged: no word main finds is lost, and a string main cannot lex is refused as on main.
  The second (command_paths) runs _Scan first, a bash reader: each outermost $(...), backquote, <(...), >(...), ${...}
  and arithmetic span is masked as the one word `$_` (so `"$(command -v python3)" x.py` still runs x.py, as main reads
  `$PY x.py`), heredoc bodies, case patterns and the words of an array assignment name=(...) leave the words, and
  every substitution body, an unquoted heredoc body's and an arithmetic one's included, is read by the same rules,
  recursively. A depth-2 script is read by the second reading only. A span the scanner cannot close is a named
  residual for its line (RESIDUALS); the rest of the text is still read.
  Data arguments (a README handed to a linter) are not surface. A ref with no pipeline file is CANNOT-MEASURE.
  A depth-2 script's own children are not read (no depth 3). Python/JS imports, implicit configs and tests are not
  surface.

THE COMPARE (section 1c-3). The compared surface is Surface(merge-base) + Surface(head) + Surface(main). Each path's
(mode, object id) is compared merge-base -> head and merge-base -> main, on the final trees (Woodpecker runs only
the head); an added, removed or mode-changed path counts (Agent-Commit-Push-Model clause 5(a)'s semantics). It never
re-renders: a render with CI-Stack's composer reads drift on a consumer behind on an image digest (S14), and byte
equality with the PR's own base is both stronger and skew-free. The baseline is the PR's base in the consumer,
which the PR cannot edit; nothing this script trusts (its code, its parse rules, its surface list) comes from a PR.

VERDICTS (section 1c-4, precedence top-down; the summary lists every class found):
  CANNOT-MEASURE  a fetch, parse, size, path, API or time failure, or an empty pipeline set  -> failure, never success
  STALE           a surface path differs merge-base -> main: the PR must merge main         -> failure
  PIPELINE-CHANGED a `.woodpecker/*` or `pipeline.yml` path differs merge-base -> head           -> BLOCKING decides
  SCRIPT-CHANGED  any other surface path differs merge-base -> head                         -> failure
  OK              none of the above                                                          -> success
  STALE holds a PR whose own delta touches no surface path too (O334, the accepted cost): Woodpecker runs a PR's
  head, not a merge with main, and this script reads trees, never a pipeline result, so it has no evidence that
  main's moved gates ever passed on the PR's content. Case 48 and the stale-without-evidence canary pin it.
  SCRIPT-CHANGED blocks resolved non-pipeline paths, including directly invoked scripts and explicit configs.
  surface() resolves command words against repository-root paths; it does not follow `cd` or a step workdir
  (case 26), variable-built paths, scripts reached only at depth 3 or other implicit configs. BLOCKING below
  is the ONE constant the owner's answers to task.md section 7 items 2 and 3 set, as updated by policy 487 (O233).

THE ALLOW LINE (section 1c-5). /etc/gate-witness/allow, root-owned, mode 0644, read on every poll and never cached.
One `<owner>/<repo> <40-hex head>` per line, `#` comment lines and blank lines allowed; any other line refuses the
WHOLE file (no allows) and sends one `high` ntfy note. A blocking PIPELINE-CHANGED or SCRIPT-CHANGED head with its
exact line reads success, title `allowed after review: <sha7>` (O247: the line is written after a reviewer pass and a
security pass on that commit, no longer by the owner's typed yes), and each allowed head sends one `default` note
(R101). STALE and CANNOT-MEASURE are never cleared by a line.

THE ALLOW WRITER (O247, taskc.md L11). `--allow <owner>/<repo> <pr> <40-hex head>` is the one way a line is written
without a hand: root on the ci-host, through sudo. In this order, and any failure exits non-zero having written nothing:
  1. the arguments match REPO_RE, a decimal PR number and HEX40, the reader's own patterns;
  2. the repository is in the App installation's list, under the exact name the poll looks up;
  3. GitHub lists that PR open into main with exactly that head (open_prs(), the poll's own read);
  4. the file as it stands passes read_allow(): a malformed file, a wrong owner or mode, or a symlink is refused and
     left alone, never repaired (a missing file is created, root and 0644);
  5. a pair already in the file prints ALREADY and exits 0 without writing;
  6. the old bytes plus one line (a newline first when the old bytes lack one) are judged by parse_allow() BEFORE
     they reach the path, written to a temp file in the same directory, given root and 0644, fsynced, and renamed
     over the file;
  7. read_allow() reads the pair back, and the one line `ALLOWED <repo> #<n> <sha7>` is printed.
  Steps 4 to 7 hold one exclusive flock on the directory, which must be root's and not group- or world-writable. A
  poll takes no lock and needs none: the rename is atomic, so a poll opens the whole old file or the whole new one,
  and the new one has its owner and mode before it is visible. Steps 2 and 3 run in a child that has DROPPED from
  root to the user who ran sudo (SUDO_UID), with HOME and PATH as its whole environment: root never reads the App key
  and never parses a network reply. It never removes a line. What it cannot check: who wrote the two review verdicts,
  so the two parties are procedure; and a hand `tee -a` takes no lock, so a hand append made during the
  milliseconds of a write is lost with the old file.

PLACEMENT AND READS (section 1c-1). It runs on the CI host from its own checkout of this tool's repository main. Consumer objects are fetched into its own bare caches under CacheDirectory
(`--filter=blob:none`, refs/heads/main and refs/pull/<n>/head only) with the ci-host's ambient git credential, and read
with `git ls-tree -r`, `git cat-file`, `git merge-base` and `git rev-parse` only. Paths are matched against one
listing per ref by exact bytes, never passed to git as pathspecs, and a name is validated only once it is surface,
so an odd name elsewhere in a tree is never a refusal. It NEVER checks out, executes or sources PR content; YAML is
parsed with yaml.safe_load under a size and node cap. A pipeline file's commands are bounded BEFORE any is tokenised
(security lens M-1): an aliased `commands:` list is read once, a repeated string is kept once, and more than
MAX_COMMANDS items or MAX_COMMAND_BYTES of distinct command text in one file reads CANNOT-MEASURE command-volume.

POSTING (task.md section 7 item 1, default (a)). A GitHub App check run, so an ordinary account token cannot write it and branch protection pins it by app id: an RS256 JWT signed by `openssl dgst -sha256 -sign <key
file>` (the key path on argv, never its content), one installation token per run held in memory and scoped to
checks:write, pull_requests:read and metadata:read, then POST /repos/<repo>/check-runs. post_check() is the only
function that knows the write API. The covered repositories are the App installation's own list, held to
--min-repos (7). One write is made per head whose (merge-base, main, result) changed since the last write, recorded
in StateDirectory immediately after each successful POST. A changed write with 16 s or less left is deferred and
counted per repo and head there. A failed changed POST counts as a not-landed run too. The count clears only after
a write lands, the key is unchanged (nothing owed), or the PR closes. Repos with owed writes run first on the next poll.
Open PRs are read with If-None-Match, and a 304 costs nothing.

CADENCE AND PAGING (section 1c-13). gate-witness.timer starts the oneshot every 2 min; the run is bounded at
RUN_SECONDS, under the unit's TimeoutStartSec, so runs never overlap. A repo that cannot be fetched or that the
deadline reaches during measurement reads CANNOT-MEASURE for its heads. The deadline reaches inside the surface
derivation too (lens M-2): git calls are cut to the time left; a head whose derivation passes it reads
CANNOT-MEASURE run-deadline for depth-1 work, or a named residual for depth-2 work. A changed write deferred at
the 16 s margin, or a failed POST, retains the prior posted result and prioritizes that repo next poll. A landed
write, unchanged key or closed PR clears the per-head count. Each head's verdict is logged as it finishes
(`MEASURED <repo> #<n> <sha7> <verdict>: <title>`). A run that measured >= 1 repo GETs its OWN dead-man push URL
(GATEWITNESS_PUSH_URL, never another dead-man's); a blind run (0 measured) or a head whose changed write did
not land on 3 consecutive runs withholds it and exits 1, so the dead-man monitor pages (R100). Break-glass order: remove the
required check first, then stop the timer.

SECRETS (section 1c-10). Config is read BY NAME from the environment, else from ~/.config/gate-witness/env, through an
allowlist: GATEWITNESS_PUSH_URL, GATEWITNESS_APP_ID, GATEWITNESS_APP_KEY_FILE and the NTFY_* names. No line this
script prints carries a token, the JWT, the key, a URL, a header or a response body; an exception prints its type,
a refusal its fixed class. Titles and summaries are printable ASCII built from validated paths and hex ids only,
cut to TITLE_MAX / SUMMARY_MAX. A redirect is refused, never followed: urllib would re-send the bearer to its host.
ntfy routes through the O51 block below,
run by `sh` with only the NTFY_* values this script read; the URL comes back on a pipe and the bearer goes in a
header, never on argv.

RESIDUALS (task.md section 1c-9, what a result cannot prove):
  * whoever can read the App key on its host can write this check (the App raises the bar from one API call with an
    ordinary token to a deliberate key read);
  * a token with admin rights on a repository can edit its branch protection; this check does not detect that;
  * a commit status such as ci/woodpecker/pr/build|check can be set by any token with status write, so it proves
    nothing about where the check ran (a status-relay App would);
  * depth 2 follows executed paths in depth-1 shell scripts only: depth 3, Python/JS imports, implicit tool
    configs and the tests themselves are not surface;
  * a path built from a variable (`$CI_WORKSPACE/scripts/x.sh`) is not resolved; eval "bash child", a trap string,
    a heredoc fed to bash or sh (bash <<'EOF'), other wrapper functions' bare arguments, a bare path after a known
    wrapper (timeout 60 path.sh) and non-shell children are not followed; a case pattern and an array's words are
    data; the scanner reads bash's default quoting, not `set -o posix`'s;
  * a glob-built child path (`bash c/chil*.sh`), a script fed on stdin (`bash < path`), and a command beginning
    with `>` after a newline or `;` are not resolved as depth-2 children;
  * named residuals, listed in the summary under `depth-1 residual:` and `depth-2 residual:`, leave the verdict as
    measured. Per line (`<file> line <n> (<class>)`; in a pipeline command, `<pipeline> command line <n>`): a quote,
    $(, backquote, <(, >(, $((, ${ or $' that the scanner cannot close, or an operator inside name=(...), is
    script-parse, substitution-parse, parameter-substitution or ansi-c-quote, and the scanner drops the rest of that
    line and reads on from the next one. script-parse also names, and reads past, a heredoc with no delimiter word, a
    case with no esac, a [[ with no ]], a ( or ) with no partner, a ;; outside a case arm and a NUL byte (dropped, as
    bash drops it); a heredoc with no terminator line is named too, and the rest of the text is its body, as bash
    reads it, so only the body's substitutions are read. Per script (`<file> (<class>)`): oversized-shell, blob-size,
    a git read failure, run-deadline at depth 2, and path-validity for a tracked child, or a depth-1 word only the
    scanner reads, whose name fails valid_path (that word alone is dropped);
  * CANNOT-MEASURE refuses the head, besides main's own depth-1 refusals: script-volume (more than MAX_DEPTH1_SCRIPTS,
    64, depth-1 paths to read for depth 2), and lex-budget (MAX_LEX_BYTES, 1 MiB of scanner steps and lexed text per
    ref) or substitution-depth (nesting past MAX_NEST, 64) met in a depth-2 script, or lex-budget when a depth-2
    script is to be read after the budget is spent. Met in a pipeline command, those two are a depth-1 residual and
    main's words stand: a command main reads is never refused for the scanner's sake;
  * a merge before a changed write lands can use its prior check; deferred and failed writes prioritize that
    repo and page after three consecutive not-landed runs. The count is per
    head, so a PR returning to an older head or closing and reopening starts a new count; the actor can merge
    within one poll;
  * a merge inside one poll interval (<= 2 min) after main changes its gate surface can merge stale;
  * CI-Stack's real gate definition is ci.yml, read by run-ci-gates.py rather than executed, so it is not in
    CI-Stack's derived surface (O178's base-ci.yml job compare is its control).

Usage:
  python3 -I /opt/gate-witness/gate-witness.py [--dry-run] [--min-repos N]     # the timer's run (no argument)
  python3 -I scripts/gate-witness.py --self-test [--min-cases N] [--case K ...]
  sudo -n python3 -I /opt/gate-witness/gate-witness.py --allow <owner>/<repo> <pr> <40-hex head>   # one allow line
  --dry-run prints each repo's main surface and each head's verdict, and posts, notes, records and pushes nothing.
  --case K (self-test only) runs case K alone; the disarm canaries run their mutants that way.
  --allow prints `ALLOWED <repo> #<n> <sha7>`, `ALREADY <repo> #<n> <sha7>`, or one refusal line with a fixed class.

Exit: 0 measured work succeeded, with fewer than 3 consecutive not-landed runs per head;
1 a blind or starved run, a repo or write that failed, or a failed heartbeat; 2 structural (an argument, missing
config, the repo floor, an unmonitored run). For --allow: 0 ALLOWED or
ALREADY; 1 a check or the write refused it; 2 an argument, no root, or no sudo invoker.
"""
import argparse
import base64
import bisect
import hashlib
import io
import json
import os
import re
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http.client import HTTPException
from pathlib import Path

import yaml  # PyYAML imports under -I in agent-ci and the split plane's image (O218 pre-flight 13)

CONTEXT = "ci-stack/gate-witness"
# Item 2 = (b) blocks directly resolved SCRIPT-CHANGED (policy 487, O233); item 3 = (a) blocks PIPELINE-CHANGED.
BLOCKING = frozenset({"CANNOT-MEASURE", "STALE", "PIPELINE-CHANGED", "SCRIPT-CHANGED"})
ALLOWABLE = frozenset({"PIPELINE-CHANGED", "SCRIPT-CHANGED"})  # an exact-head allow line clears these, when blocking
if not {"CANNOT-MEASURE", "STALE"} <= BLOCKING:
    raise SystemExit("gate-witness: CANNOT-MEASURE and STALE must always block")

API = "https://api.github.com"
USER_AGENT = "ci-stack-gate-witness/1"  # Cloudflare refuses urllib's default UA with error 1010 (O139)
APP_PERMISSIONS = {"checks": "write", "pull_requests": "read", "metadata": "read"}
ALLOW_FILE = Path("/etc/gate-witness/allow")
STATE_DEFAULT = "/var/lib/gate-witness"
CACHE_DEFAULT = "/var/cache/gate-witness"
NTFY_NAMES = ("NTFY_URL", "NTFY_TOPIC", "NTFY_TOPIC_URGENT", "NTFY_TOPIC_INFO", "NTFY_TOKEN")
CONFIG_NAMES = frozenset(("GATEWITNESS_PUSH_URL", "GATEWITNESS_APP_ID", "GATEWITNESS_APP_KEY_FILE") + NTFY_NAMES)
MIN_REPOS = 7
MAX_YAML_BYTES = 1 << 20
MAX_SHELL_BYTES = 256 << 10   # bound per depth-1 blob; matches the distinct-command text cap
MAX_YAML_NODES = 20000
MAX_COMMANDS = 2000             # command items read per pipeline file; the largest covered file held 125 (Web-App, 2026-11-08)
MAX_COMMAND_BYTES = 256 << 10   # distinct command text per pipeline file; the largest held 30137 B (GPS-App, 2026-11-08)
MAX_LEX_BYTES = 1 << 20  # one unit per scanner step or lexed character, shared by one surface derivation
MAX_NEST = 64  # nested quotes, expansions and substitutions one scan follows; deeper is substitution-depth
MAX_DEPTH1_SCRIPTS = 64  # depth-1 paths one ref's depth-2 pass reads; more is CANNOT-MEASURE script-volume. Each
# read costs one or two git calls, and 2,500 paths naming one 200 KiB blob took evaluate() to 100 s before this cap
# (O369.A fix round 5, L3); the largest surface on record held 14 paths in all (GPS-App main 96e5e65, 2026-11-25).
MAX_TREE_ENTRIES = 500000  # one listing per ref; Web-App main, the largest covered tree, held 4860 on 2026-11-08
MAX_PATH = 1024
MAX_BODY = 4 << 20
MAX_ALLOW_BYTES = 64 << 10
RUN_SECONDS = 100       # gate-witness.service TimeoutStartSec=110; the timer fires every 120
FETCH_SECONDS = 60
GIT_SECONDS = 20
HTTP_SECONDS = 15
WRITE_MARGIN_SECONDS = HTTP_SECONDS + 1  # leave one second beyond the HTTP timeout before starting a POST
MIN_REPO_SECONDS = 10   # a repo the deadline leaves less than this is CANNOT-MEASURE run-deadline
TITLE_MAX = 200
SUMMARY_MAX = 60000     # GitHub's output.summary limit is 65535 characters
MAX_RESIDUAL_NOTES = 128
MAX_RESIDUAL_BYTES = 12000
MAX_SCAN_NOTES = 128
HEX40 = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
PIPELINE_RE = re.compile(r"\.woodpecker/[^/]+\.ya?ml")
INTERPRETERS = frozenset(("bash", "sh", "python", "python3", "node", "source", ".", "perl", "ruby", "pwsh"))
WRAPPERS = frozenset(("timeout", "run_step", "xargs", "retry", "sudo", "nice", "stdbuf"))
# words that keep the command position: the shell's reserved words, and the prefixes that run the next word
RESERVED = frozenset(("if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time",
                      "exec", "command", "nohup"))
CONFIG_FLAGS = frozenset(("--config", "-c", "--config-file"))
ARG_FLAGS = frozenset(("-o", "+o", "-O", "+O", "-W", "-X"))  # interpreter flags that consume the next word
PUNCT = "();<>|&`\n"  # unquoted, these end a word; a backquote opens a command, like `$(`

# The O51 ntfy route, run by sh in ntfy_url().
NTFY_ROUTE = r"""
# >>> O51 ntfy-route >>>
# _ntfy_url_for <priority> -> prints the ntfy publish URL of that priority's channel (capture it with $(...), never
# echo it), or nothing when no channel is configured. INFO = default|3|low|2|min|1; every other priority, an empty
# or unknown one included, is URGENT (R101: an unrecognised priority fails toward the paging channel). INFO reads
# NTFY_TOPIC_INFO and URGENT reads NTFY_TOPIC_URGENT, each falling back to NTFY_TOPIC and never to the other
# channel. With a topic the URL is ${NTFY_URL:-https://ntfy.sh} (one trailing / stripped) + / + topic; with none it
# is NTFY_URL as given (the legacy full-URL shape). _ntfy_class <priority> sets _nr_c to INFO or URGENT for a caller
# that names its channel. POSIX sh, builtins only, no `local`; every variable set here starts with _nr_.
_ntfy_class() {
  case "${1:-}" in
    default|3|low|2|min|1) _nr_c=INFO ;;
    *) _nr_c=URGENT ;;
  esac
}
_ntfy_url_for() {
  _ntfy_class "${1:-}"
  if [ "$_nr_c" = INFO ]; then _nr_t="${NTFY_TOPIC_INFO:-${NTFY_TOPIC:-}}"; else _nr_t="${NTFY_TOPIC_URGENT:-${NTFY_TOPIC:-}}"; fi
  if [ -n "$_nr_t" ]; then
    _nr_b="${NTFY_URL:-https://ntfy.sh}"
    printf '%s/%s' "${_nr_b%/}" "$_nr_t"
  else
    printf '%s' "${NTFY_URL:-}"
  fi
}
# <<< O51 ntfy-route <<<
"""


class CannotMeasure(Exception):
    """A named class of unmeasurable input. str() is a fixed token this file writes, never a value."""


def say(msg):
    print("".join(c if 32 <= ord(c) <= 126 else "?" for c in str(msg)), flush=True)


def ascii_text(value, limit):
    return "".join(c if 32 <= ord(c) <= 126 or c == "\n" else "?" for c in value[:limit])


def valid_path(path):
    bad = (not 0 < len(path) <= MAX_PATH or path.startswith("/") or "\\" in path
           or any(not 32 <= ord(c) <= 126 for c in path)
           or any(seg in ("", ".", "..") for seg in path.split("/")))
    if bad:
        raise CannotMeasure("path-validity")
    return path


def is_pipeline(path):
    return bool(PIPELINE_RE.fullmatch(path)) or path == "pipeline.yml"


# ---------------------------------------------------------------------------------------------------------------- git

def _git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # no inherited GIT_DIR, index or alternates
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def git(repo, *args, timeout=GIT_SECONDS, stdin=None):
    cmd = ["git", "--literal-pathspecs", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args]
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, env=_git_env())
    except subprocess.TimeoutExpired:
        raise CannotMeasure("git-timeout") from None
    except OSError:
        raise CannotMeasure("git-exec") from None
    if p.returncode != 0:
        raise CannotMeasure("git-" + args[0])
    return p.stdout


def tree(repo, ref, timeout=FETCH_SECONDS):
    """{path: (mode, kind, oid)} for every entry of ref, from ONE recursive listing. Paths are matched against it by
    exact bytes, so no pathspec rule applies (Git for Windows refused Web-App main's command word '::flaky-tests:: ' as a
    pathspec "outside repository", and one odd word must not blind a repo); a name is validated only once it is
    surface, so an odd name elsewhere in the tree is never a refusal."""
    if not HEX40.fullmatch(ref):
        raise CannotMeasure("ref-validity")
    out = {}
    for rec in git(repo, "ls-tree", "-r", "-z", "--full-tree", ref, timeout=timeout).split(b"\0"):
        if not rec:
            continue
        meta, sep, name = rec.partition(b"\t")
        parts = meta.split(b" ")
        if not sep or len(parts) != 3 or not all(x.isascii() for x in parts):
            raise CannotMeasure("tree-format")
        out[name.decode("utf-8", "surrogateescape")] = tuple(x.decode("ascii") for x in parts)
        if len(out) > MAX_TREE_ENTRIES:
            raise CannotMeasure("tree-size")
    return out


def blob(repo, oid, timeout=FETCH_SECONDS):
    if not HEX40.fullmatch(oid):
        raise CannotMeasure("tree-format")
    try:
        size = int(git(repo, "cat-file", "-s", oid, timeout=timeout))
    except ValueError:
        raise CannotMeasure("blob-size") from None
    if size > MAX_YAML_BYTES:
        raise CannotMeasure("oversized-yaml")
    return git(repo, "cat-file", "blob", oid, timeout=timeout)


# ----------------------------------------------------------------------------------------------------- the surface

def command_strings(data):
    """The distinct strings under a `commands:` key of the steps, services and clone entries, bounded before any is
    tokenised (security lens M-1). A `commands:` list that a YAML alias shares is read once (M dict nodes all naming
    one N-item list would otherwise yield M*N strings: 7.5e9 on a file under both YAML caps), a repeated string is
    kept once (one aliased 50,000-character scalar repeated 142,626 times was about 1,059 s of tokenising), and a file
    with more than MAX_COMMANDS items read or MAX_COMMAND_BYTES of distinct text is CANNOT-MEASURE command-volume."""
    seen, out, distinct, stack = set(), [], set(), [data.get(k) for k in ("steps", "services", "clone")]
    read_lists = set()  # NOT `seen`: a list first walked under another key must still be read as commands here
    items_read = text = 0
    while stack:
        node = stack.pop()
        if isinstance(node, (dict, list)):
            if id(node) in seen:  # a YAML alias is one shared node; walking it once bounds an alias bomb
                continue
            seen.add(id(node))
            if len(seen) > MAX_YAML_NODES:
                raise CannotMeasure("yaml-complexity")
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "commands":
                    if isinstance(value, list):
                        if id(value) in read_lists:  # an aliased command list is read once
                            continue
                        read_lists.add(id(value))
                    items = [value] if isinstance(value, str) else value
                    if not isinstance(items, list):
                        raise CannotMeasure("commands-type")
                    items_read += len(items)
                    if items_read > MAX_COMMANDS:
                        raise CannotMeasure("command-volume")
                    if not all(isinstance(c, str) for c in items):
                        raise CannotMeasure("commands-type")
                    for command in items:
                        if command not in distinct:  # a repeated string is tokenised once
                            distinct.add(command)
                            out.append(command)
                            text += len(command.encode("utf-8", "surrogatepass"))
                    if text > MAX_COMMAND_BYTES:
                        raise CannotMeasure("command-volume")
                elif isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    return out


class _Op(str):
    """An unquoted operator run (`&&`, `|`, `;`, a newline, `(`, a redirect such as `2>&`), never a quoted word."""


class _Quoted(str):
    """A word containing shell quotes; a quoted ./ argument is data, except in executed position."""


def _words(command):
    """Shell words and operator runs of one command string: POSIX quotes and escapes, and a `#` comment only at a
    word's start, ending BEFORE its newline. _Quoted tags words containing quotes; their string values match main.
    """
    out, parts, quoted, i, n = [], None, False, 0, len(command)
    while i < n:
        c = command[i]
        if c == "\\":
            if command[i + 1:i + 2] != "\n":
                if parts is None:
                    parts = []
                parts.append(command[i + 1:i + 2])
            i += 2
        elif c == "'":
            quoted = True
            j = command.find("'", i + 1)
            if j < 0:
                raise CannotMeasure("command-parse")
            if parts is None:
                parts = []
            parts.append(command[i + 1:j])
            i = j + 1
        elif c == '"':
            quoted = True
            part, i = [], i + 1
            while i < n and command[i] != '"':
                if command[i] == "\\" and command[i + 1:i + 2] in ('"', "\\", "$", "`", "\n"):
                    part.append(command[i + 1] if command[i + 1] != "\n" else "")
                    i += 2
                else:
                    part.append(command[i])
                    i += 1
            if i >= n:
                raise CannotMeasure("command-parse")
            if parts is None:
                parts = []
            parts.append("".join(part))
            i += 1
        elif c in " \t\r":
            if parts is not None:
                word = "".join(parts)
                out.append(_Quoted(word) if quoted else word)
                parts, quoted = None, False
            i += 1
        elif c == "#" and parts is None:
            j = command.find("\n", i)
            i = n if j < 0 else j  # the newline stays, as the operator that ends the command
        elif c in PUNCT:
            word = "".join(parts) if parts is not None else None
            prefix = word if word is not None and word.isdigit() and c in "<>" else None
            if word is not None and prefix is None:
                out.append(_Quoted(word) if quoted else word)
            parts, quoted, j = None, False, i
            while j < n and command[j] in PUNCT:
                j += 1
            out.append(_Op((prefix or "") + command[i:j]))
            i = j
        else:
            if parts is None:
                parts = []
            parts.append(c)
            i += 1
    if parts is not None:
        word = "".join(parts)
        out.append(_Quoted(word) if quoted else word)
    return out


def _lex_charge(budget, size, remaining):
    _time_left(remaining)
    budget[0] -= size
    if budget[0] < 0:
        raise CannotMeasure("lex-budget")


def _dash_c(flag):
    """`-[A-Za-z]*c[A-Za-z]*` as a linear test: the regex backtracks quadratically on a 32 KiB flag (case 90)."""
    return flag[:1] == "-" and flag[1:].isascii() and flag[1:].isalpha() and "c" in flag[1:]


def _main_paths(command, nested=False, shell_words=None):
    """main's depth-1 reading of one pipeline command, as main (8e11324e) has it: its word lexer over the whole
    string, its executed-position rules and its one-level `bash -c` re-read. surface() unions these words with
    command_paths(), so depth 1 never loses a word main finds, and a string main cannot lex is refused as on main.
    The only changes: the words after bash|sh are collected for the depth-2 pass, and the -c test is _dash_c()."""
    words, found, gitleaks = _words(command), set(), False
    expect, i = True, 0
    while i < len(words):
        w = words[i]
        if isinstance(w, _Op):
            redirect = any(c in w for c in "<>") and "(" not in w  # `>(` is a process substitution, a new command
            i += 2 if redirect else 1  # a redirect's target is data and leaves the command position as it was
            expect = expect if redirect else True
            continue
        i += 1
        if w == "gitleaks" or w.endswith("/gitleaks"):
            gitleaks = True
        if w.startswith("--config="):
            found.add(w.split("=", 1)[1])
        elif w in CONFIG_FLAGS and i < len(words) and not isinstance(words[i], _Op):
            found.add(words[i])
        if w.startswith("./"):
            found.add(w)
        if expect:
            if w in RESERVED or ("=" in w.split("/", 1)[0] and not w.startswith("=")):
                continue  # a reserved word, a prefix such as `exec`, or VAR=value keeps the command position
            if not w.startswith("$"):
                found.add(w)
            expect = w.startswith("$")  # `$PY scripts/x.py`: the next word is still the command
        if w in INTERPRETERS:
            while i < len(words) and not isinstance(words[i], _Op) and words[i][:1] in ("-", "+") and words[i] != "-":
                flag = words[i]
                i += 1
                if w in ("bash", "sh") and _dash_c(flag):
                    if i < len(words) and not isinstance(words[i], _Op):
                        if not nested:  # one level only: a string inside the string is not re-read (depth 1)
                            inner, inner_gitleaks = _main_paths(words[i], nested=True, shell_words=shell_words)
                            found |= inner
                            gitleaks |= inner_gitleaks
                        i += 1
                    break
                if flag in ARG_FLAGS:
                    i += 1
            else:
                if i < len(words) and not isinstance(words[i], _Op):
                    found.add(words[i])  # the file the interpreter runs
                    if shell_words is not None and w in ("bash", "sh"):
                        shell_words.add(words[i])
    return found, gitleaks


def command_paths(command, nested=False, dot_args=True, config_args=True, shell_words=None, residuals=None,
                  subdepth=0, budget=None, remaining=None, line=1):
    """(candidate words in executed or config position, names gitleaks) for one command string or shell script.
    _Scan reads it first; main's word lexer and rules then read what the scanner leaves (each outermost
    substitution masked as one `$` word), and each substitution body is read the same way. A span the scanner
    cannot read is a (class, line) in residuals and never refuses the rest; only lex-budget, run-deadline and
    substitution-depth raise. dot_args and config_args are False at depth 2."""
    budget = [MAX_LEX_BYTES] if budget is None else budget
    _lex_charge(budget, len(command), remaining)  # each read of a text is charged, a re-read body included
    scan = _Scan(command, remaining, budget)
    visible = scan.run()
    notes = [(cls, line + scan.line(pos) - 1) for cls, pos in scan.notes]
    try:
        words = _words(visible)
    except CannotMeasure:  # the scanner closed every quote it kept, so this is not expected: read line by line
        notes.append(("script-parse", line))
        words = []
        for text in visible.split("\n"):
            try:
                words += _words(text)
            except CannotMeasure:
                pass
            words.append(_Op("\n"))
    if residuals is not None:
        residuals.extend(notes)
    found, gitleaks = set(), False
    if scan.children and subdepth >= MAX_NEST:
        raise CannotMeasure("substitution-depth")
    for body, pos in scan.children:
        paths, gl = command_paths(body, nested=False, dot_args=dot_args, config_args=config_args,
                                  shell_words=shell_words, residuals=residuals, subdepth=subdepth + 1,
                                  budget=budget, remaining=remaining, line=line + scan.line(pos) - 1)
        found |= paths
        gitleaks |= gl
    expect, i, launcher = True, 0, ""
    while i < len(words):
        w = words[i]
        if isinstance(w, _Op):
            redirect = any(c in w for c in "<>") and "(" not in w  # `>(` is a process substitution, a new command
            i += 2 if redirect else 1  # a redirect's target is data here too: the position stays as it was
            expect = expect if redirect else True
            if not redirect:
                launcher = ""
            continue
        i += 1
        if w == "gitleaks" or w.endswith("/gitleaks"):
            gitleaks = True
        if config_args and w.startswith("--config="):
            found.add(w.split("=", 1)[1])
        elif config_args and w in CONFIG_FLAGS and i < len(words) and not isinstance(words[i], _Op):
            found.add(words[i])
        if w.startswith("./") and (dot_args or not isinstance(w, _Quoted) or launcher in WRAPPERS):
            found.add(w)
        if not dot_args and launcher == "run_step" and "/" in w and not w.startswith("-"):
            found.add(w)
        if expect:
            if w in RESERVED or (not dot_args and w == "env") or ("=" in w.split("/", 1)[0] and not w.startswith("=")):
                continue  # a reserved word, a prefix such as `exec`, or VAR=value keeps the command position
            if not w.startswith("$"):
                found.add(w)
                launcher = w
            expect = w.startswith("$")  # `$PY scripts/x.py`, `"$(command -v python3)" x.py`: still the command
        if w in INTERPRETERS:
            while i < len(words) and not isinstance(words[i], _Op) and words[i][:1] in ("-", "+") and words[i] != "-":
                flag = words[i]
                i += 1
                if w in ("bash", "sh") and _dash_c(flag):
                    if i < len(words) and not isinstance(words[i], _Op):
                        if not nested and subdepth < MAX_NEST:
                            inner, inner_gitleaks = command_paths(words[i], nested=True, dot_args=dot_args,
                                                                  config_args=config_args, shell_words=shell_words,
                                                                  residuals=residuals, subdepth=subdepth + 1,
                                                                  budget=budget, remaining=remaining, line=line)
                            found |= inner
                            gitleaks |= inner_gitleaks
                        i += 1
                    break
                if flag in ARG_FLAGS:
                    i += 1
            else:
                if i < len(words) and not isinstance(words[i], _Op):
                    found.add(words[i])  # the file the interpreter runs
                    if shell_words is not None and w in ("bash", "sh"):
                        shell_words.add(words[i])
    return found, gitleaks


_MASK = "$_"  # a masked span leaves one word that starts with $, so main's `$PY x.py` rule still holds after it
_PLAIN = re.compile(r"[^ \t\r\n\\'\"$`;&|()<>#]+")
_DQ_RUN = re.compile(r'[^\\"$`]+')
_BODY_RUN = re.compile(r"[^\\$`]+")
_BQ_RUN = re.compile(r"[^\\`]+")
_BQ_ESCAPES = re.compile(r"\\([\\`$])")  # a backquote body loses these backslashes before it is read (bash)
_BQ_DQ_ESCAPES = re.compile(r'\\([\\`$"])')  # and, inside double quotes, the one before "
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^]\n]*\])?\+?=")
# words after which bash still reads a reserved word (case, esac, [[, ((): `x=1 case` runs a command named case
_KEEP_POSITION = frozenset(("if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "fi", "done", "}",
                            "esac"))


class _Unread(Exception):
    """Inside _Scan only: the construct opened at pos cannot be closed before the text ends."""

    def __init__(self, cls, pos):
        super().__init__(cls)
        self.cls, self.pos = cls, pos


class _Level:
    """The reader's state in one command list: the whole text, or one $( ), <( ) or >( ) body."""
    __slots__ = ("depth", "parens", "cases", "pending", "word", "plain", "start", "position", "pattern",
                 "pattern_parens", "at", "test", "after_for")

    def __init__(self, depth):
        self.depth, self.parens, self.cases, self.pending = depth, [], [], []
        self.word = self.plain = self.after_for = False
        self.test = None  # where an open [[ began: inside it ( ) < > && || are the test's own, never commands
        self.start = self.at = self.pattern_parens = 0
        self.position = True  # the next word is in command position (case and esac are keywords only there)
        self.pattern = None  # where the current case pattern began; None before its first character


class _Scan:
    """One pass of a bash reader over a command string or a shell script, run before main's word lexer sees it (O369.A
    fix round 5). It follows single, double and ANSI-C quotes, backslashes and joined lines, comments, ${...}
    through its first unquoted } (quotes inside it read even within double quotes, as bash 5.2 reads them), $$,
    $((...)), ((...)) in command position or after for, $[...], $(...), <(...), >(...) and backquote bodies
    (bash's backslashes removed), [[ ... ]] (its parentheses, < > && || are the test's own), extglob groups such
    as @(a|b), heredocs (a delimiter word as bash reads it; an unquoted body is searched for substitutions and its
    joined lines end it as bash joins them; no body is read as commands), case statements (each pattern, through
    its closing parenthesis, leaves the words; the arm's commands stay) and array assignments name=(...) (words,
    never a command or a redirection). NUL bytes are dropped, as bash drops them. run() returns the text main's
    lexer reads: each outermost substitution, ${...}, arithmetic, extglob and array span becomes the one word
    `$_`, a heredoc delimiter the word `_`, and a comment it found is removed. self.children holds each outermost
    $( ), <( ), >( ) and backquote body with its offset; self.notes holds a (class, offset) wherever the reader's
    own state shows it cannot read a span: a quote, substitution, ${ or $' still open at the end of the text, an
    operator inside name=(...), a heredoc with no terminator line or no delimiter word, a case with no esac, a [[
    with no ]], a ( or ) with no partner, a ;; outside a case arm, a NUL byte. After a span it cannot close, the
    reader drops the rest of that line and goes on from the next line, so the rest of the text is still read. Its
    steps are charged to the lex budget; nesting deeper than MAX_NEST raises substitution-depth. Not followed:
    code that bash receives as data (a heredoc fed to bash or sh, a trap or eval string), and the quoting of `set
    -o posix`."""

    def __init__(self, text, remaining=None, budget=None):
        self.nul = []  # where a NUL byte was dropped (bash drops it too): named, and never lost to a recovery
        self.notes_truncated = False
        if "\0" in text:
            for removed, match in enumerate(re.finditer("\0", text)):
                if len(self.nul) < MAX_SCAN_NOTES:
                    self.nul.append(("script-parse", match.start() - removed))
                else:
                    self.notes_truncated = True
            text = text.replace("\0", "")
        self.t, self.end, self.remaining = text, len(text), remaining
        self.budget = [MAX_LEX_BYTES] if budget is None else budget
        self.newlines = [m.start() for m in re.finditer("\n", text)]
        self.edits, self.children, self.notes = [], [], []
        self.not_arith = set()  # (offset, end) of a (( that was not arithmetic: it is never tried twice
        self.nest = self.ticks = 0

    def line(self, pos):
        return bisect.bisect_left(self.newlines, pos) + 1

    def tick(self):
        self.ticks += 1
        if not self.ticks & 4095:
            _lex_charge(self.budget, 4096, self.remaining)

    def enter(self):
        self.nest += 1
        if self.nest > MAX_NEST:
            raise CannotMeasure("substitution-depth")

    def edit(self, start, stop, text):
        while self.edits and self.edits[-1][0] >= start:
            self.edits.pop()  # a span inside this one: the outer replacement covers it
        self.edits.append((start, stop, text))

    def forget(self, start):
        while self.children and self.children[-1][1] >= start:
            self.children.pop()
        while self.edits and self.edits[-1][0] >= start:
            self.edits.pop()

    def note(self, cls, at):
        if len(self.notes) < MAX_SCAN_NOTES:
            self.notes.append((cls, at))
        else:
            self.notes_truncated = True

    def run(self):
        level, i = _Level(0), 0
        while True:
            try:
                self.command(i, None, level)
                break
            except _Unread as exc:  # the construct opened at level.at runs to the end: read on from the next line
                _time_left(self.remaining)
                at = level.at
                while self.edits and self.edits[-1][0] >= at:
                    self.edits.pop()
                while self.notes and self.notes[-1][1] >= at:
                    self.notes.pop()
                self.nest, self.end = 0, len(self.t)
                eol = self.t.find("\n", at)
                eol = self.end if eol < 0 else eol
                self.edits.append((at, eol, " "))
                self.note(exc.cls, at)
                level.word = False
                i = eol
        _lex_charge(self.budget, self.ticks & 4095, self.remaining)
        for cls, at in self.nul:
            self.note(cls, at)
        if self.notes_truncated:
            self.notes.append(("notes-truncated", 0))
        out, at = [], 0
        for start, stop, text in self.edits:
            out.append(self.t[at:start])
            out.append(text)
            at = stop
        out.append(self.t[at:])
        return "".join(out)

    @staticmethod
    def word_begin(lv, i, plain):
        if not lv.word:
            lv.word, lv.start, lv.plain = True, i, plain
        elif not plain:
            lv.plain = False

    def word_end(self, lv, i):
        if not lv.word:
            return
        lv.word = False
        word = self.t[lv.start:i].replace("\\\n", "") if lv.plain else None  # es\<newline>ac is esac
        lv.after_for = word == "for" and lv.position
        if lv.test is not None:
            if word == "]]":
                lv.test, lv.position = None, False
            return
        state = lv.cases[-1][0] if lv.cases else None
        if word == "[[" and lv.position and state not in ("subject", "in", "pattern"):
            lv.test, lv.position = lv.start, False
            return
        if state == "subject":
            lv.cases[-1][0] = "in"
        elif state == "in":
            if word == "in":
                lv.cases[-1][0], lv.pattern, lv.position = "pattern", None, False
        elif state == "pattern":
            if word == "esac" and lv.pattern == lv.start:
                lv.cases.pop()
                lv.pattern, lv.position = None, False
        elif word == "esac" and lv.position and state == "body":
            lv.cases.pop()
            lv.position = False
        elif word == "case" and lv.position:
            lv.cases.append(["subject", lv.start])
            lv.position = False
        else:
            lv.position = lv.position and word in _KEEP_POSITION

    def command(self, i, stop, lv):
        """Read one command list from i: to the end of the text (stop None), or through the ) that closes the
        $(, <( or >( opened at stop, returning the index after that )."""
        t, top = self.t, lv.depth == 0
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\" and t.startswith("\n", i + 1):  # a joined line
                i += 2
                continue
            if c in " \t\r":
                self.word_end(lv, i)
                i += 1
                continue
            if c == "\n":
                self.word_end(lv, i)
                i += 1
                if lv.pending:
                    i = self.bodies(i, lv)
                if not lv.cases or lv.cases[-1][0] != "pattern":
                    lv.position = True
                continue
            if c == "#" and not lv.word and t[i - 1:i] == "\r":  # bash reads \r as a word character: no comment
                if top:
                    self.edit(i, i + 1, "\\#")  # main's lexer ends a word at \r: keep the # in a word for it too
                self.word_begin(lv, i, False)
                i += 1
                continue
            if c == "#" and not lv.word:
                j = t.find("\n", i, self.end)
                j = self.end if j < 0 else j  # the newline stays, as the operator that ends the command
                if top:
                    self.edit(i, j, "")  # main's lexer never reads a comment the scanner found (`<<-#x`)
                i = j
                continue
            if lv.pattern is None and lv.cases and lv.cases[-1][0] == "pattern":
                lv.pattern, lv.pattern_parens = i, len(lv.parens)  # a case pattern begins here
                if c == "(":  # its optional opening parenthesis
                    i += 1
                    continue
            lv.at = i
            if c == "\\":
                self.word_begin(lv, i, False)
                i += 2
            elif c == "'":
                self.word_begin(lv, i, False)
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("script-parse", i)
                i = j + 1
            elif c == '"':
                self.word_begin(lv, i, False)
                i = self.dquote(i + 1, lv.depth)
            elif c == "$":
                self.word_begin(lv, i, False)
                i = self.dollar(i, lv.depth, False)
            elif c == "`":
                self.word_begin(lv, i, False)
                i = self.backquote(i, lv.depth, False)
            elif lv.test is not None and c in ";&|()<>":  # inside [[ ]]: the test's own operators
                self.word_end(lv, i)
                i += 1
            elif c == "&" and t.startswith(">", i + 1):  # &> and &>> redirect; they end no command
                self.word_end(lv, i)
                i += 3 if t.startswith(">>", i + 1) else 2
            elif c in ";&|":
                self.word_end(lv, i)
                j = i + (3 if t.startswith(";;&", i) else 2 if t.startswith((";;", ";&", "&&", "||", "|&"), i)
                         else 1)
                if t[i:j] in (";;", ";&", ";;&"):
                    if lv.cases and lv.cases[-1][0] == "body":
                        lv.cases[-1][0], lv.pattern = "pattern", None
                    elif top:
                        self.note("script-parse", i)  # an arm terminator outside a case arm
                    lv.position = False
                else:
                    lv.position = True
                i = j
            elif c == "(":
                if lv.word and t[i - 1] == "=" and _ASSIGN.fullmatch(t, lv.start, i):  # array words, no command
                    j = self.array(i, lv.depth)
                    if top:
                        self.edit(i, j, _MASK)
                    i = j
                    continue
                if lv.word and t[i - 1] in "@!+*?" and not (t[i - 1] == "!" and lv.position and lv.start == i - 1):
                    # ! at command position negates a subshell; elsewhere !(...) is an extglob word
                    j = self.group(i, lv.depth)
                    if top:
                        self.edit(i, j, _MASK)
                    i = j
                    continue
                self.word_end(lv, i)
                if (lv.position or lv.after_for) and t.startswith("((", i):
                    j = self.arith(i, i + 2, lv.depth) if (i, self.end) not in self.not_arith else None
                    if j is not None:
                        if top:
                            self.edit(i, j, _MASK)
                        self.word_begin(lv, i, False)
                        i = j
                        continue
                    self.forget(i)  # not one arithmetic command: two subshells, as bash re-reads it
                    lv.parens.append(i)
                    i += 1
                lv.parens.append(i)
                lv.position = True
                i += 1
            elif c == ")":
                self.word_end(lv, i)
                if lv.pattern is not None and len(lv.parens) == lv.pattern_parens:
                    if top:
                        self.edit(lv.pattern, i + 1, " ; ")  # the pattern is not a command; its arm starts here
                    lv.cases[-1][0], lv.pattern, lv.position = "body", None, True
                elif lv.parens:
                    lv.parens.pop()
                    lv.position = True
                elif stop is not None:
                    return i + 1
                else:
                    if top:
                        self.note("script-parse", i)  # a ) that closes nothing
                    lv.position = True
                i += 1
            elif c in "<>":
                self.word_end(lv, i)
                if t.startswith("<<<", i):
                    i += 3
                elif t.startswith("<<", i):
                    i = self.marker(i, lv)
                elif t.startswith("(", i + 1):
                    self.word_begin(lv, i, False)
                    i = self.substitution(i, i + 2, lv.depth)
                else:  # <, >, >>, and the & or | of >&, <&, >|: a redirect ends no command
                    i += 2 if t.startswith(">>", i) else 1
                    if t[i:i + 1] in ("&", "|"):
                        i += 1
            else:
                m = _PLAIN.match(t, i, self.end)
                self.word_begin(lv, i, True)
                i = m.end() if m else i + 1
        self.word_end(lv, i)
        if stop is not None:
            raise _Unread("substitution-parse", stop)
        if top:
            if lv.pending:  # a heredoc marker on the last line, with no body at all
                self.note("script-parse", lv.pending[0][3])
            for _state, pos in lv.cases:  # a case with no esac
                self.note("script-parse", pos)
            for pos in lv.parens:  # a ( with no )
                self.note("script-parse", pos)
            if lv.test is not None:
                self.note("script-parse", lv.test)  # a [[ with no ]]
        return i

    def marker(self, i, lv):
        """A heredoc operator at i: its delimiter word, read as bash reads a word (quotes removed, a joined line
        dropped, $(...), backquotes and ${...} kept as text), is queued for the next newline. The word is masked for
        main's lexer, which ends a word at ( or a backquote. Returns the index after it."""
        t, j = self.t, i + 2
        strip = t.startswith("-", j)
        j += strip
        while j < self.end and t[j] in " \t":
            j += 1
        if t.startswith("#", j):  # a comment starts here, as bash and main's lexer read it: no delimiter word
            if lv.depth == 0:
                self.note("script-parse", i)
            return j
        begin, word, quoted = j, [], False
        while j < self.end and t[j] not in " \t\r\n;&|()<>":
            self.tick()
            c = t[j]
            if c == "\\" and t.startswith("\n", j + 1):
                j += 2
            elif c == "\\":
                quoted = True
                word.append(t[j + 1:j + 2])
                j += 2
            elif c == "'" or t.startswith("$'", j):
                k = j + 1 + (c == "$")
                while k < self.end and t[k] != "'":
                    k += 2 if c == "$" and t[k] == "\\" else 1
                if k >= self.end:
                    raise _Unread("script-parse", i)
                quoted = True
                word.append(t[j + 1 + (c == "$"):k])
                j = k + 1
            elif c == '"' or t.startswith('$"', j):
                k, part = j + 1 + (c == "$"), []
                while k < self.end and t[k] != '"':
                    if t[k] == "\\" and t[k + 1:k + 2] in ('"', "\\", "$", "`"):
                        k += 1
                    part.append(t[k:k + 1])
                    k += 1
                if k >= self.end:
                    raise _Unread("script-parse", i)
                quoted = True
                word.append("".join(part))
                j = k + 1
            elif c == "$" and t[j + 1:j + 2] in ("(", "{", "["):
                k = self.dollar(j, lv.depth + 1, False)  # its extent only: a delimiter is never expanded
                word.append(t[j:k])
                j = k
            elif c == "`":
                k = self.backquote(j, lv.depth + 1, False)
                word.append(t[j:k])
                j = k
            else:
                word.append(c)
                j += 1
        delimiter = "".join(word)
        if delimiter or quoted:  # <<'' is a real, empty delimiter
            lv.pending.append((delimiter, strip, quoted, i))
            if lv.depth == 0 and j > begin:
                self.edit(begin, j, "_")
        elif lv.depth == 0:
            self.note("script-parse", i)  # << with no delimiter word
        return j

    def bodies(self, i, lv):
        """The heredoc bodies queued on the line that ended at i - 1; returns the index after the last terminator.
        In an unquoted body a backslash-newline joins two lines before the terminator test, as bash joins them."""
        t, top = self.t, lv.depth == 0
        for delimiter, strip, quoted, at in lv.pending:
            start = i
            while True:
                self.tick()
                if i >= self.end:  # no terminator line: bash reads the body to the end of the input
                    body_end = stop = self.end
                    if top:
                        self.note("script-parse", at)
                    break
                nl = t.find("\n", i, self.end)
                nl = self.end if nl < 0 else nl
                text = t[i:nl]
                while not quoted and nl < self.end and (len(text) - len(text.rstrip("\\"))) % 2:
                    self.tick()
                    more = t.find("\n", nl + 1, self.end)
                    more = self.end if more < 0 else more
                    text, nl = text[:-1] + t[nl + 1:more], more
                text = text.rstrip("\r")
                if (text.lstrip("\t") if strip else text) == delimiter:
                    body_end, stop = i, min(nl + 1, self.end)
                    break
                i = nl + 1
            if not quoted:
                self.expand(start, body_end, lv.depth)
            if top:
                self.edit(start, stop, "")
            i = stop
        lv.pending = []
        return i

    def expand(self, start, stop, depth):
        """An unquoted heredoc body: its substitutions run, so they are read; nothing else in it is a command."""
        t, saved, nest, i = self.t, self.end, self.nest, start
        self.end = stop
        try:
            while i < stop:
                self.tick()
                c = t[i]
                if c == "\\":
                    i += 2
                elif c == "$":
                    i = self.dollar(i, depth, True)
                elif c == "`":
                    i = self.backquote(i, depth, False)
                else:
                    m = _BODY_RUN.match(t, i, stop)
                    i = m.end() if m else i + 1
        except _Unread as exc:
            if depth == 0:
                self.note(exc.cls, exc.pos)
        finally:
            self.end, self.nest = saved, nest

    def dollar(self, i, depth, in_dq):
        """A $ at i; returns the index after what it begins."""
        t = self.t
        nxt = t[i + 1:i + 2]
        if nxt == "$":  # $$, the shell's own pid: one unit, so `$${` opens no ${
            return i + 2
        if nxt == "'" and not in_dq:
            return self.ansi(i, depth)
        if nxt == "(":
            if t.startswith("$((", i):
                j = self.arith(i, i + 3, depth) if (i, self.end) not in self.not_arith else None
                if j is not None:
                    if depth == 0:
                        self.edit(i, j, _MASK)
                    return j
                self.forget(i)  # $( (...) ...): a command substitution, its extent by parentheses (bash)
                j = self.group(i + 1, depth + 1)
                if depth == 0:
                    self.children.append((t[i + 2:j - 1], i + 2))
                    self.edit(i, j, _MASK)
                return j
            return self.substitution(i, i + 2, depth)
        if nxt in ("{", "["):
            j = self.param(i, depth, in_dq) if nxt == "{" else self.bracket(i, depth)
            if depth == 0:
                self.edit(i, j, _MASK)
            return j
        return i + 1

    def substitution(self, opened, i, depth):
        """The body of the $(, <( or >( opened at opened, from i; returns the index after its )."""
        self.enter()
        j = self.command(i, opened, _Level(depth + 1))
        self.nest -= 1
        if depth == 0:
            self.children.append((self.t[i:j - 1], i))
            self.edit(opened, j, _MASK)
        return j

    def backquote(self, opened, depth, in_dq):
        """A backquote body ends at the first unescaped backquote, whatever quotes it holds (bash)."""
        t, i = self.t, opened + 1
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "`":
                if depth == 0:
                    body = (_BQ_DQ_ESCAPES if in_dq else _BQ_ESCAPES).sub(r"\1", t[opened + 1:i])
                    self.children.append((body, opened + 1))
                    self.edit(opened, i + 1, _MASK)
                return i + 1
            else:
                m = _BQ_RUN.match(t, i, self.end)
                i = m.end() if m else i + 1
        raise _Unread("substitution-parse", opened)

    def ansi(self, opened, depth):
        """$'...': a backslash escapes any character, \\' included."""
        t, i = self.t, opened + 2
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "'":
                body = t[opened + 2:i]
                if depth == 0 and "'" in body:  # main's lexer ends a quote at \' : keep the span one quote
                    self.edit(opened + 2, i, body.replace("'", "_"))
                return i + 1
            else:
                i += 1
        raise _Unread("ansi-c-quote", opened)

    def dquote(self, i, depth):
        """A double-quoted string from i, after its opening quote; returns the index after the closing quote."""
        t, opened = self.t, i - 1
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == '"':
                self.nest -= 1
                return i + 1
            elif c == "$":
                i = self.dollar(i, depth, True)
            elif c == "`":
                i = self.backquote(i, depth, True)
            else:
                m = _DQ_RUN.match(t, i, self.end)
                i = m.end() if m else i + 1
        raise _Unread("script-parse", opened)

    def param(self, opened, depth, in_dq):
        """${...} opened at opened, through its first unquoted } (bash 5.2: ${u:-{a}b} is {ab}). Single and double
        quotes and $'...' are read inside it even within double quotes ("${u:-'}'}" keeps the })."""
        t, i = self.t, opened + 2
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "'":
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("parameter-substitution", opened)
                i = j + 1
            elif c == '"':
                i = self.dquote(i + 1, depth)
            elif c == "$":
                i = self.dollar(i, depth, False)
            elif c == "`":
                i = self.backquote(i, depth, in_dq)
            elif c == "}":
                self.nest -= 1
                return i + 1
            else:
                i += 1
        raise _Unread("parameter-substitution", opened)

    def arith(self, opened, i, depth):
        """$((...)) or ((...)) from i, after its two parentheses: the index after its )), or None when its first
        unmatched ) is not followed by another (then bash reads it as a substitution or two subshells)."""
        t, inner = self.t, 0
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "'":
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("substitution-parse", opened)
                i = j + 1
            elif c == '"':
                i = self.dquote(i + 1, depth)
            elif c == "$":
                i = self.dollar(i, depth, False)
            elif c == "`":
                i = self.backquote(i, depth, False)
            elif c == "(":
                inner += 1
                i += 1
            elif c == ")" and inner:
                inner -= 1
                i += 1
            elif c == ")":
                self.nest -= 1
                if t.startswith(")", i + 1):
                    return i + 2
                self.not_arith.add((opened, self.end))
                return None
            else:
                i += 1
        raise _Unread("substitution-parse", opened)

    def array(self, opened, depth):
        """name=( ... ), a compound array assignment, from its ( at opened: words, quotes, expansions and comments, no
        command and no redirection. An unquoted (, <, >, ;, & or | in it is a bash syntax error (bash 5.2 then runs
        the next line), read like a span that cannot close."""
        t, i, word = self.t, opened + 1, False
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                word = word or not t.startswith("\n", i + 1)
                i += 2
            elif c == "'":
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("script-parse", opened)
                i, word = j + 1, True
            elif c == '"':
                i, word = self.dquote(i + 1, depth), True
            elif c == "$":
                i, word = self.dollar(i, depth, False), True
            elif c == "`":
                i, word = self.backquote(i, depth, False), True
            elif c == "#" and not word:
                j = t.find("\n", i, self.end)
                i = self.end if j < 0 else j
            elif c in " \t\r\n":
                i, word = i + 1, False
            elif c == ")":
                self.nest -= 1
                return i + 1
            elif c in "(<>;&|":
                raise _Unread("script-parse", opened)
            else:
                i, word = i + 1, True
        raise _Unread("script-parse", opened)

    def group(self, opened, depth):
        """A parenthesis group from its ( at opened, by plain matching: quotes, escapes and expansions are read,
        nothing else (an extglob @(a|b), and a $(( that is not arithmetic, whose extent bash takes this way).
        Returns the index after its )."""
        t, i, inner = self.t, opened + 1, 0
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "'":
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("script-parse", opened)
                i = j + 1
            elif c == '"':
                i = self.dquote(i + 1, depth)
            elif c == "$":
                i = self.dollar(i, depth, False)
            elif c == "`":
                i = self.backquote(i, depth, False)
            elif c == "(":
                inner += 1
                i += 1
            elif c == ")" and inner:
                inner -= 1
                i += 1
            elif c == ")":
                self.nest -= 1
                return i + 1
            else:
                i += 1
        raise _Unread("substitution-parse", opened)

    def bracket(self, opened, depth):
        """$[...], the old arithmetic form: brackets counted, quotes and substitutions read."""
        t, i, inner = self.t, opened + 2, 0
        self.enter()
        while i < self.end:
            self.tick()
            c = t[i]
            if c == "\\":
                i += 2
            elif c == "'":
                j = t.find("'", i + 1, self.end)
                if j < 0:
                    raise _Unread("substitution-parse", opened)
                i = j + 1
            elif c == "$":
                i = self.dollar(i, depth, False)
            elif c == "`":
                i = self.backquote(i, depth, False)
            elif c == '"':
                i = self.dquote(i + 1, depth)
            elif c == "[":
                inner += 1
                i += 1
            elif c == "]" and inner:
                inner -= 1
                i += 1
            elif c == "]":
                self.nest -= 1
                return i + 1
            else:
                i += 1
        raise _Unread("substitution-parse", opened)


def _candidate(word):
    while word.startswith("./"):
        word = word[2:]
    if (not word or len(word) > MAX_PATH or word[0] in "/-$~" or any(c in word for c in "\0\n\r\\")
            or any(seg in ("", ".", "..") for seg in word.split("/"))):
        return None
    return word


def shell_commands(data, remaining=None, notes=None):
    """The command text _Scan leaves of a shell script: heredoc bodies and case patterns removed, each outermost
    substitution masked. notes, when given, receives a (class, line) for each span it could not read."""
    scan = _Scan(data, remaining)
    text = scan.run()
    if notes is not None:
        notes.extend((cls, scan.line(pos)) for cls, pos in scan.notes)
    return text


def shell_blob(repo, oid, remaining, budget=None):
    """Read a shell blob once its size has passed the bound and fits the lex budget left, before any byte is read."""
    try:
        size = int(git(repo, "cat-file", "-s", oid, timeout=_time_left(remaining)))
    except ValueError:
        raise CannotMeasure("blob-size") from None
    if size > MAX_SHELL_BYTES:
        raise CannotMeasure("oversized-shell")
    if budget is not None and size > budget[0]:
        raise CannotMeasure("lex-budget")
    return git(repo, "cat-file", "blob", oid, timeout=_time_left(remaining))


def shell_shebang(repo, oid, remaining):
    """Read at most the first 512 bytes of a depth-1 blob to classify an extensionless gate."""
    cmd = ["git", "--literal-pathspecs", "-c", "core.hooksPath=/dev/null", "-C", str(repo),
           "cat-file", "blob", oid]
    try:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env()) as proc:
            try:
                if not select.select([proc.stdout], [], [], _time_left(remaining))[0]:
                    raise CannotMeasure("run-deadline")
                first = os.read(proc.stdout.fileno(), 512).split(b"\n", 1)[0]
                if not first and proc.wait(timeout=_time_left(remaining)) != 0:
                    raise CannotMeasure("git-cat-file")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        raise CannotMeasure("git-cat-file") from None
    return bool(re.match(rb"^#!.*(?:/|\b)(?:ba)?sh(?:\s|$)|^#!.*/dash(?:\s|$)", first))


def _time_left(remaining):
    """The seconds a git call in surface() may take; CannotMeasure run-deadline once the run's deadline has passed
    (security lens M-2). remaining is the poll's own clock, or None outside a run (the self-test's direct calls)."""
    if remaining is None:
        return FETCH_SECONDS
    left = remaining()
    if left <= 0:
        raise CannotMeasure("run-deadline")
    return min(FETCH_SECONDS, left)


def _depth1(command, shell_words=None, notes=None, budget=None, remaining=None):
    """One pipeline command at depth 1: (main's words, the scanner's words, names gitleaks). main's reading runs first
    and refuses exactly what main refuses; command_paths() never refuses a span, it names it in notes, and its own
    bounds (lex-budget, substitution-depth) are named too: main's words stand. A spent budget still refuses the head
    once a depth-2 script is to be read."""
    main_found, main_gitleaks = _main_paths(command, shell_words=shell_words)
    try:
        found, gitleaks = command_paths(command, shell_words=shell_words, residuals=notes, budget=budget,
                                        remaining=remaining)
    except CannotMeasure as exc:  # a bound main never had: main's words stand, the scanner's are a named residual
        if str(exc) not in ("lex-budget", "substitution-depth"):
            raise
        if notes is not None:
            notes.append((str(exc), 1))
        found, gitleaks = set(), False
    return main_found, found, main_gitleaks or gitleaks


def surface(repo, ref, cache=None, remaining=None):
    """The set of surface paths at ref (section 1c-2); cache[ref] keeps (tree, surface, residual notes).
    Depth 1 is main's own reading of each pipeline command, unchanged with its refusals, plus what command_paths()
    adds; a span or a depth-2 script the reader cannot read is a named residual, and the bounds that refuse the head
    (lex-budget, run-deadline at depth 1, substitution-depth, script-volume) raise CannotMeasure."""
    cache = {} if cache is None else cache
    if ref in cache:
        return cache[ref][1]
    listing = tree(repo, ref, timeout=_time_left(remaining))
    pipelines = []
    for path in sorted(p for p in listing if p.startswith(".woodpecker/") and "/" not in p[len(".woodpecker/"):]):
        valid_path(path)  # Woodpecker reads the folder's direct children: every one of their names is validated
        mode, kind, oid = listing[path]
        if PIPELINE_RE.fullmatch(path):
            if kind != "blob" or mode not in ("100644", "100755"):
                raise CannotMeasure("pipeline-mode")
            pipelines.append((path, oid))
    if not pipelines:
        raise CannotMeasure("empty-pipeline-set")
    paths = {p for p, _ in pipelines}
    if "pipeline.yml" in listing:
        paths.add("pipeline.yml")
    words, gitleaks, shell_words = set(), False, set()
    scanned = {}  # pipeline path -> the words command_paths() found in its commands
    lex_budget = [MAX_LEX_BYTES]
    residuals = []
    residual_bytes, residual_truncated = 0, False

    def add_residual(kind, path, cls, line=None):
        nonlocal residual_bytes, residual_truncated
        size = len(kind) + len(path) + len(cls) + 12 + (len(str(line)) if line is not None else 0)
        if (len(residuals) >= MAX_RESIDUAL_NOTES or residual_bytes + size > MAX_RESIDUAL_BYTES):
            residual_truncated = True
            return
        residual_bytes += size
        residuals.append(f"{kind}{path}{' line ' + str(line) if line is not None else ''} ({cls})")

    for path, oid in pipelines:
        try:
            data = yaml.safe_load(blob(repo, oid, timeout=_time_left(remaining)).decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError):
            raise CannotMeasure("yaml-parse") from None
        except RecursionError:
            raise CannotMeasure("yaml-complexity") from None
        if not isinstance(data, dict):
            raise CannotMeasure("yaml-shape")
        for command in command_strings(data):
            _time_left(remaining)
            notes = []
            main_found, found, gl = _depth1(command, shell_words, notes, lex_budget, remaining)
            words |= main_found
            scanned.setdefault(path, set()).update(found)
            gitleaks |= gl
            for cls, n in notes:
                add_residual("depth-1 ", path + " command", cls, n)
    main_candidates = {c for c in map(_candidate, words) if c}
    depth1 = set()
    for word in main_candidates:
        if listing.get(word, ("", ""))[1] == "blob":
            depth1.add(valid_path(word))  # main's rule, unchanged: a tracked path with an invalid name refuses
    for path, found in sorted(scanned.items()):
        for word in sorted({c for c in map(_candidate, found) if c} - main_candidates):
            if listing.get(word, ("", ""))[1] == "blob":
                try:
                    depth1.add(valid_path(word))
                except CannotMeasure:  # a word only the scanner reads drops itself, never a sibling
                    add_residual("depth-1 ", path, "path-validity")
    if gitleaks:
        depth1 |= {p for p in (".gitleaks.toml", ".gitleaksignore") if listing.get(p, ("", ""))[1] == "blob"}
    paths |= depth1
    if len(depth1) > MAX_DEPTH1_SCRIPTS:
        raise CannotMeasure("script-volume")  # before any depth-2 read: each one costs up to two git calls
    shell_paths = {c for c in map(_candidate, shell_words) if c}
    shells, read, reported = {}, {}, set()  # by object id: probe, scan and report each blob once
    for path in sorted(depth1):
        try:
            _time_left(remaining)
            oid = listing[path][2]
            if not (path.endswith(".sh") or path in shell_paths):
                if oid not in shells:
                    shells[oid] = shell_shebang(repo, oid, remaining)
                if not shells[oid]:
                    continue
            if oid not in read:
                data = shell_blob(repo, oid, remaining, lex_budget)
                notes = []
                found, _ = command_paths(data.decode("utf-8", "surrogateescape"), dot_args=False,
                                         config_args=False, residuals=notes, budget=lex_budget, remaining=remaining)
                read[oid] = (found, notes)
            found, notes = read[oid]
            if oid not in reported:
                for cls, n in notes:
                    add_residual("", path, cls, n)
                reported.add(oid)
            for word in sorted(found):
                if "$" in word or "`" in word:
                    continue
                candidate = _candidate(word)
                if candidate and listing.get(candidate, ("", ""))[1] == "blob":
                    try:
                        paths.add(valid_path(candidate))
                    except CannotMeasure:
                        add_residual("", path, "path-validity")
        except CannotMeasure as exc:
            if str(exc) in ("lex-budget", "substitution-depth"):
                raise  # the head reads CANNOT-MEASURE, so nothing further is read
            add_residual("", path, str(exc))
    if residual_truncated:
        residuals.append("notes-truncated")
    cache[ref] = (listing, paths, residuals)
    return paths


# ----------------------------------------------------------------------------------------------------- the verdict

class Result:
    def __init__(self, verdict, title, summary):
        self.verdict = verdict
        self.title = ascii_text(title, TITLE_MAX)
        self.summary = ascii_text(summary, SUMMARY_MAX)

    @property
    def conclusion(self):
        return "failure" if self.verdict in BLOCKING else "success"

    def marker(self):
        return hashlib.sha256(f"{self.verdict}\n{self.conclusion}\n{self.title}\n{self.summary}".encode()).hexdigest()


def cannot(cls, detail=""):
    cls = ascii_text(str(cls), 60)
    return Result("CANNOT-MEASURE", f"CANNOT MEASURE: {cls}",
                  f"CANNOT-MEASURE: {cls}. The gate witness could not measure this head, so it cannot pass: fix the "
                  "cause (a fetch, parse, size, path, API or time failure, or no .woodpecker pipeline file); it is "
                  "re-measured every poll." + (f" {detail}" if detail else ""))


def evaluate(repo, base, head, main, cache=None, remaining=None):
    """The section 1c-4 verdict for one head. Never raises: an unmeasurable input is CANNOT-MEASURE (a derivation the
    run's deadline reaches is CANNOT-MEASURE run-deadline)."""
    cache = {} if cache is None else cache
    try:
        union = sorted(surface(repo, base, cache, remaining) | surface(repo, head, cache, remaining)
                       | surface(repo, main, cache, remaining))
    except CannotMeasure as exc:
        return cannot(exc)
    for cls in ("lex-budget", "substitution-depth"):  # depth 2 raises these; a depth-1 note keeps main's words
        if any(f"({cls})" in note and not note.startswith("depth-1 ") for ref in (base, head, main)
               for note in cache[ref][2]):
            return cannot(cls)
    trees = {ref: cache[ref][0] for ref in (base, head, main)}
    stale = [p for p in union if trees[base].get(p) != trees[main].get(p)]
    delta = [p for p in union if trees[base].get(p) != trees[head].get(p)]
    pipe = [p for p in delta if is_pipeline(p)]
    script = [p for p in delta if not is_pipeline(p)]
    lines = [f"head {head[:7]} | merge-base {base[:7]} | main {main[:7]} | compared surface {len(union)} path(s)"]
    for name, group in (("STALE", stale), ("PIPELINE-CHANGED", pipe), ("SCRIPT-CHANGED", script)):
        if group:
            lines.append(f"{name}: " + ", ".join(group))
    if stale:
        verdict = "STALE"
        title = f"main moved {len(stale)} gate path(s) since this PR's base: merge main"
        lines.insert(1, "main moved " + ", ".join(stale) + " since this PR's base: merge main, then the witness "
                     "re-measures.")
    elif pipe:
        verdict = "PIPELINE-CHANGED"
        title = f"pipeline changed: {len(pipe)} path(s)"
        if verdict in BLOCKING:
            title += f"; blocked until the owner allows {head[:7]}"
    elif script:
        verdict = "SCRIPT-CHANGED"
        title = f"gate scripts changed: {len(script)}"
    else:
        verdict = "OK"
        title = f"gate surface unchanged vs main {main[:7]} ({len(union)} paths)"
    lines.append("surface: " + ", ".join(union))
    notes = sorted(set(note for ref in (base, head, main) for note in cache[ref][2]))
    depth1 = [note[len("depth-1 "):] for note in notes if note.startswith("depth-1 ")]
    depth2 = [note for note in notes if not note.startswith("depth-1 ")]
    if depth1:
        lines.append("depth-1 residual: " + ", ".join(depth1))
    if depth2:
        lines.append("depth-2 residual: " + ", ".join(depth2))
    return Result(verdict, title, "\n".join(lines))


def allowed(result, head):
    # the first summary line is also the allow-use note's text; the witness reads the line, never the two verdicts
    return Result("ALLOWED", f"allowed after review: {head[:7]}",
                  f"{result.verdict} cleared by an allow line for exactly {head}, written after a reviewer pass and a "
                  f"security pass on this commit.\n{result.summary}")


# -------------------------------------------------------------------------------------------------- the allow line

def parse_allow(text):
    out = set()
    for raw in text.split("\n"):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[ \t]+", line)  # never str.split(): it also splits on NBSP and other Unicode spaces
        if len(parts) != 2 or not REPO_RE.fullmatch(parts[0]) or not HEX40.fullmatch(parts[1]):
            raise ValueError("allow-format")
        out.add((parts[0], parts[1]))
    return out


def root_0644(st):
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o644


def read_allow(path, owner_ok=root_0644):
    """(set of (repo, head), refusal class or None). A missing file is no allows and no refusal."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return set(), None
    except OSError:
        return set(), "allow-unreadable"
    try:
        if not owner_ok(os.fstat(fd)):
            return set(), "allow-owner-or-mode"
        data = os.read(fd, MAX_ALLOW_BYTES + 1)
    except OSError:
        return set(), "allow-unreadable"
    finally:
        os.close(fd)
    try:
        if len(data) > MAX_ALLOW_BYTES:
            raise ValueError("allow-size")
        return parse_allow(data.decode("ascii")), None
    except (UnicodeDecodeError, ValueError):
        return set(), "allow-format"


# --------------------------------------------------------------------------------------------------------- config

def strip_value(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value


def read_config(env_file, environ=None):
    """The allowlisted names: an environment variable wins, else the env file's first `NAME=` line."""
    environ = os.environ if environ is None else environ
    out = {}
    try:
        with open(env_file, encoding="utf-8", errors="replace") as stream:
            for line in stream:
                name, sep, value = line.rstrip("\n").partition("=")
                if sep and name in CONFIG_NAMES and name not in out:
                    out[name] = strip_value(value)
    except OSError:
        pass
    for name in CONFIG_NAMES:
        if environ.get(name):
            out[name] = environ[name]
    return {name: out.get(name, "") for name in CONFIG_NAMES}


class Config:
    def __init__(self, values, state_dir, cache_dir, allow_file=ALLOW_FILE, min_repos=MIN_REPOS,
                 owner_ok=root_0644):
        self.values = values
        self.state_dir = Path(state_dir)
        self.cache_dir = Path(cache_dir)
        self.allow_file = allow_file
        self.min_repos = min_repos
        self.owner_ok = owner_ok


# ----------------------------------------------------------------------------------------------------------- http

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):
        return None  # a redirect becomes an HTTPError: urllib would re-send the bearer to the redirect's host


_OPENER = urllib.request.build_opener(_NoRedirect)


def _http_open(request, timeout):
    return _OPENER.open(request, timeout=timeout)


HTTP = _http_open  # the one transport; the self-test replaces it


def http(method, url, body=None, headers=None):
    """(status, bytes, headers). Raises CannotMeasure with a fixed class."""
    request = urllib.request.Request(url, data=body, method=method,
                                     headers=dict({"User-Agent": USER_AGENT}, **(headers or {})))
    try:
        with HTTP(request, HTTP_SECONDS) as response:  # the body is read inside the try: a slow body is a timeout too
            status, headers, raw = response.status, response.headers, response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 304:
            return 304, b"", {}
        raise CannotMeasure(f"http-{int(code)}") from None
    except (OSError, ValueError, HTTPException):
        raise CannotMeasure("http-transport") from None
    if len(raw) > MAX_BODY:
        raise CannotMeasure("http-size")
    return status, raw, headers


class GitHub:
    def __init__(self, token):
        if not token or any(not 33 <= ord(c) <= 126 for c in token):
            raise CannotMeasure("api-token-shape")
        self._auth = "Bearer " + token

    def request(self, method, path, body=None, etag=None):
        if not path.startswith("/") or any(not 33 <= ord(c) <= 126 or c == "@" for c in path):
            raise CannotMeasure("api-path")
        headers = {"Accept": "application/vnd.github+json", "Authorization": self._auth,
                   "X-GitHub-Api-Version": "2022-11-28"}
        if etag:
            headers["If-None-Match"] = etag
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        status, raw, rh = http(method, API + path, data, headers)
        if status == 304:
            return 304, None, etag
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            raise CannotMeasure("api-json") from None
        tag = rh.get("ETag") if hasattr(rh, "get") else None
        return status, payload, tag if isinstance(tag, str) and len(tag) < 200 else None


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def key_ok(st):
    owner = st.st_uid == os.geteuid() if hasattr(os, "geteuid") else True
    return stat.S_ISREG(st.st_mode) and owner and not st.st_mode & 0o077


def app_jwt(app_id, key_file, now=time.time, run=subprocess.run, stat_fn=os.stat, key_check=key_ok):
    if not re.fullmatch(r"[0-9]{1,12}", app_id) or not key_file.startswith("/"):  # an id, and a POSIX absolute path
        raise CannotMeasure("app-config")
    try:
        if not key_check(stat_fn(key_file)):
            raise CannotMeasure("app-key-mode")
    except OSError:
        raise CannotMeasure("app-key-missing") from None
    t = int(now())
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = b64url(json.dumps({"iat": t - 60, "exp": t + 540, "iss": int(app_id)}, separators=(",", ":")).encode())
    signing_input = f"{head}.{claims}"
    try:
        p = run(["openssl", "dgst", "-sha256", "-sign", key_file], input=signing_input.encode(),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError):
        raise CannotMeasure("app-sign") from None
    if p.returncode != 0 or not p.stdout:
        raise CannotMeasure("app-sign")
    return f"{signing_input}.{b64url(p.stdout)}"


def installation_api(app_id, key_file, **jwt_kw):
    app = GitHub(app_jwt(app_id, key_file, **jwt_kw))
    _, installs, _ = app.request("GET", "/app/installations?per_page=100")
    if not isinstance(installs, list) or len(installs) != 1 or not isinstance(installs[0], dict):
        raise CannotMeasure("app-installations")
    ident = installs[0].get("id")
    if not isinstance(ident, int) or isinstance(ident, bool):
        raise CannotMeasure("app-installations")
    status, payload, _ = app.request("POST", f"/app/installations/{ident}/access_tokens",
                                     {"permissions": APP_PERMISSIONS})
    token = payload.get("token") if isinstance(payload, dict) else None
    if status != 201 or not isinstance(token, str):
        raise CannotMeasure("app-token")
    return GitHub(token)


def installation_repos(api):
    repos = []
    for page in range(1, 11):
        _, payload, _ = api.request("GET", f"/installation/repositories?per_page=100&page={page}")
        batch = payload.get("repositories") if isinstance(payload, dict) else None
        if not isinstance(batch, list):
            raise CannotMeasure("api-shape")
        for item in batch:
            name = item.get("full_name") if isinstance(item, dict) else None
            if not isinstance(name, str) or not REPO_RE.fullmatch(name) or name.endswith(("/.", "/..")):
                raise CannotMeasure("repo-name")
            repos.append(name)
        if len(batch) < 100:
            return sorted(set(repos))
    raise CannotMeasure("api-pagination")


def open_prs(api, repo, etags):
    """[(number, api head sha)] of the open PRs into main, with If-None-Match on the first page."""
    path = f"/repos/{repo}/pulls?state=open&base=main&per_page=100"
    cached = etags.get(repo) if isinstance(etags.get(repo), dict) else {}
    have = isinstance(cached.get("prs"), list)
    status, payload, tag = api.request("GET", path, etag=cached.get("etag") if have else None)
    if status == 304 and have:
        return known_prs(etags, repo)
    if not isinstance(payload, list):
        raise CannotMeasure("api-shape")
    items = list(payload)
    page = 1
    while len(payload) == 100:
        page += 1
        if page > 10:
            raise CannotMeasure("api-pagination")
        _, payload, _ = api.request("GET", f"{path}&page={page}")
        if not isinstance(payload, list):
            raise CannotMeasure("api-shape")
        items.extend(payload)
        tag = None  # a first-page ETag cannot vouch for the later pages
    prs = []
    for item in items:
        try:
            number, sha, base = item["number"], item["head"]["sha"], item["base"]["ref"]
        except (KeyError, TypeError):
            raise CannotMeasure("api-shape") from None
        if base != "main":
            continue  # a PR into another branch gets no result (drift flag 6)
        if not isinstance(number, int) or isinstance(number, bool) or number < 1 or not HEX40.fullmatch(str(sha)):
            raise CannotMeasure("api-shape")
        prs.append((number, sha))
    etags[repo] = {"etag": tag, "prs": [list(x) for x in sorted(prs)]}
    return sorted(prs)


def known_prs(etags, repo):
    """The open PRs of the last good read, from this script's own state file, re-validated."""
    cached = etags.get(repo) if isinstance(etags.get(repo), dict) else {}
    prs = cached.get("prs") if isinstance(cached.get("prs"), list) else []
    return [(x[0], x[1]) for x in prs if isinstance(x, list) and len(x) == 2 and isinstance(x[0], int)
            and not isinstance(x[0], bool) and isinstance(x[1], str) and HEX40.fullmatch(x[1])]


def post_check(api, repo, head, result):
    """The one write (D1 = A): a completed check run named CONTEXT on the head."""
    body = {"name": CONTEXT, "head_sha": head, "status": "completed", "conclusion": result.conclusion,
            "completed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "output": {"title": result.title, "summary": result.summary}}
    status, _, _ = api.request("POST", f"/repos/{repo}/check-runs", body)
    if status != 201:
        raise CannotMeasure("api-post-status")


# ------------------------------------------------------------------------------------------------- ntfy and the dead-man push

def ntfy_url(priority, values, run=subprocess.run):
    """The O51 channel URL for priority, computed by the canonical block itself (sh, builtins only)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("NTFY_")}  # no inherited knob (O51-6)
    env.update({k: values[k] for k in NTFY_NAMES[:4] if values.get(k)})
    try:
        p = run(["sh", "-c", NTFY_ROUTE + '_ntfy_url_for "$1"\n', "sh", priority], env=env,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    url = p.stdout.decode("ascii", "replace").strip() if p.returncode == 0 else ""
    return url if url.startswith(("https://", "http://")) else ""


def notify(values, message, priority):
    url = ntfy_url(priority, values)
    if not url:
        return False
    headers = {"Title": f"Gate witness ({ascii_text(socket.gethostname(), 60)})", "Priority": priority,
               "Tags": "lock" if priority == "default" else "lock,rotating_light"}
    if values.get("NTFY_TOKEN"):
        headers["Authorization"] = "Bearer " + values["NTFY_TOKEN"]
    try:
        status, _, _ = http("POST", url, ascii_text(message, 3000).encode(), headers)
    except CannotMeasure:
        return False
    return 200 <= status < 300


def heartbeat(values):
    url = values.get("GATEWITNESS_PUSH_URL", "")
    if not url.startswith(("https://", "http://")):
        return False
    try:
        status, _, _ = http("GET", url)
    except CannotMeasure:
        return False
    return 200 <= status < 300


# --------------------------------------------------------------------------------------------------------- the poll

def github_url(repo):
    return f"https://github.com/{repo}.git"


def load_json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def save_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def cache_repo(cache_dir, repo, url):
    work = Path(cache_dir) / hashlib.sha256(repo.encode("ascii")).hexdigest()[:32]
    if not (work / "HEAD").is_file():
        work.mkdir(parents=True, exist_ok=True)
        git(work, "init", "--quiet", "--bare", "--template=")
    try:
        current = git(work, "config", "--get", "remote.origin.url").decode().strip()
    except CannotMeasure:
        current = ""
    if current != url:
        git(work, "config", "remote.origin.url", url)
    return work


def fetch(work, numbers, timeout, remaining):
    """(main sha, {pr number: fetched head sha}, missing numbers) after one bounded, blob-filtered fetch."""
    wanted = ["refs/heads/main"] + [f"refs/pull/{n}/head" for n in numbers]
    try:
        listed = git(work, "ls-remote", "origin", *wanted, timeout=timeout).decode("ascii", "replace")
    except CannotMeasure as exc:
        raise CannotMeasure("git-fetch" if str(exc) == "git-ls-remote" else str(exc)) from None
    available = set()
    for line in listed.splitlines():
        sha, sep, ref = line.partition("\t")
        if ref not in wanted:  # ls-remote patterns also match tails of unrelated ref names
            continue
        if not sep or not HEX40.fullmatch(sha):
            raise CannotMeasure("fetch-refs")
        available.add(ref)
    if "refs/heads/main" not in available:
        raise CannotMeasure("git-fetch")
    present = [n for n in numbers if f"refs/pull/{n}/head" in available]
    refs = ["+refs/heads/main:refs/gate-witness/main"]
    refs += [f"+refs/pull/{n}/head:refs/gate-witness/pull/{n}" for n in present]
    if remaining() <= 0:
        raise CannotMeasure("run-deadline")
    git(work, "fetch", "--quiet", "--no-tags", "--filter=blob:none", "origin", *refs,
        timeout=max(1, min(timeout, remaining())))
    names = ["refs/gate-witness/main"] + [f"refs/gate-witness/pull/{n}" for n in present]
    shas = git(work, "rev-parse", *names).decode("ascii", "replace").split()
    if len(shas) != len(names) or not all(HEX40.fullmatch(s) for s in shas):
        raise CannotMeasure("fetch-refs")
    return shas[0], dict(zip(present, shas[1:])), set(numbers) - set(present)


def merge_base(work, main, head):
    out = git(work, "merge-base", main, head).decode("ascii", "replace").strip()
    if not HEX40.fullmatch(out):
        raise CannotMeasure("merge-base")
    return out


def measure_repo(work_fn, repo, prs, remaining, dry_run):
    """[(number, head, base, main, Result)], repo measured?, repo-level failure class or None."""
    if remaining() < MIN_REPO_SECONDS:
        return [(n, sha, "-", "-", cannot("run-deadline")) for n, sha in prs], False, "run-deadline"
    try:
        work = work_fn(repo)
        main, heads, missing = fetch(work, [n for n, _ in prs],
                                     timeout=max(1, min(FETCH_SECONDS, remaining())), remaining=remaining)
        cache = {}
        main_surface = surface(work, main, cache, remaining)
    except CannotMeasure as exc:
        return [(n, sha, "-", "-", cannot(exc)) for n, sha in prs], False, str(exc)
    if dry_run:
        say(f"DRY-RUN {repo} main {main[:7]} surface {len(main_surface)}: " + " ".join(sorted(main_surface)))
    out, measured = [], not prs
    for number, api_sha in prs:
        head, base = heads.get(number, api_sha), "-"  # the fetched ref, or the API head for a missing ref
        if number in missing:
            result = cannot("pull-ref-missing", f"Missing refs/pull/{number}/head; re-open the PR or push a commit.")
        elif remaining() <= 0:
            result = cannot("run-deadline")
        else:
            try:
                base = merge_base(work, main, head)
            except CannotMeasure as exc:
                result = cannot(exc)
            else:  # per head: two trees held, never all; the run's deadline reaches inside the derivation (M-2)
                result = evaluate(work, base, head, main, {main: cache[main]}, remaining)
                measured |= result.verdict != "CANNOT-MEASURE"
        say(f"MEASURED {repo} #{number} {head[:7]} {result.verdict}: {result.title}")  # as each head finishes
        out.append((number, head, base, main, result))
    return out, measured, None


def poll(api, cfg, *, remote_url=github_url, dry_run=False, clock=time.monotonic, run_seconds=RUN_SECONDS,
         notifier=notify, beat=heartbeat):
    start = clock()

    def remaining():
        return run_seconds - (clock() - start)

    repos = installation_repos(api)
    if len(repos) < cfg.min_repos:
        say(f"gate-witness: REFUSED: the App covers {len(repos)} repo(s), below the floor of {cfg.min_repos}; "
            "nothing measured, heartbeat withheld")
        return 2
    allow, refusal = read_allow(cfg.allow_file, cfg.owner_ok)  # read every poll, never cached (drift flag 11)
    posted = load_json(cfg.state_dir / "posted.json")
    noted = load_json(cfg.state_dir / "noted.json")
    etags = load_json(cfg.state_dir / "etags.json")
    deferred_heads = load_json(cfg.state_dir / "deferred.json")
    if refusal:
        say(f"gate-witness: the allow file is REFUSED ({refusal}): no head is allowed this run")
        mark = f"{refusal} {hashlib.sha256(str(sorted(allow)).encode()).hexdigest()[:12]}"
        if not dry_run and noted.get("allow-refused") != mark:
            if notifier(cfg.values, f"Gate witness: {cfg.allow_file} is refused ({refusal}); every allow is "
                        "off until it is one '<owner>/<repo> <40-hex head>' per line, root-owned, mode 0644.",
                        "high"):
                noted["allow-refused"] = mark
    else:
        noted.pop("allow-refused", None)
    measured = failures = writes = deferred = 0
    starved = False

    def not_landed(waiting, repo, number, head):
        count = waiting.get(head, 0)
        waiting[head] = (count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0) + 1
        if waiting[head] >= 3:
            say(f"gate-witness: STARVED {repo} #{number} {head[:7]}: "
                f"changed write did not land {waiting[head]} runs")
            return True
        return False

    def work_fn(repo):
        return cache_repo(cfg.cache_dir, repo, remote_url(repo))

    # A prior deferral gets the first budget on the next run; keep the installation's sorted order within each tier.
    repos = sorted(repos, key=lambda repo: not any(
        isinstance(count, int) and not isinstance(count, bool) and count > 0
        for count in (deferred_heads.get(repo) or {}).values())
        if isinstance(deferred_heads.get(repo), dict) else True)
    for repo in repos:
        try:
            prs = open_prs(api, repo, etags)
        except CannotMeasure as exc:
            # the heads of the last good read get CANNOT-MEASURE, so an earlier OK cannot outlive a main that moved
            results = [(n, s, "-", "-", cannot(exc)) for n, s in known_prs(etags, repo)]
            repo_measured, repo_fail = False, f"open pull requests unreadable ({exc})"
        else:
            results, repo_measured, repo_fail = measure_repo(work_fn, repo, prs, remaining, dry_run)
        if repo_fail:
            failures += 1
            say(f"CANNOT-MEASURE {repo}: {repo_fail}")
        measured += int(repo_measured)
        mine, seen = posted.setdefault(repo, {}), noted.setdefault(repo, {})
        waiting = deferred_heads.get(repo)
        if not isinstance(waiting, dict):
            waiting = {}
            deferred_heads[repo] = waiting
        for number, head, base, main, result in results:
            if result.verdict in ALLOWABLE & BLOCKING and (repo, head) in allow:
                result = allowed(result, head)
            line = f"{repo} #{number} {head[:7]} {result.verdict} {result.conclusion}: {result.title}"
            if dry_run:
                say("DRY-RUN " + line)
                continue
            key = f"{base} {main} {result.marker()}"
            if mine.get(head) != key:
                if remaining() <= WRITE_MARGIN_SECONDS:
                    deferred += 1
                    say(f"WRITE DEFERRED {repo} #{number} {head[:7]}: run-deadline")
                    starved |= not_landed(waiting, repo, number, head)
                    continue
                try:
                    post_check(api, repo, head, result)
                except CannotMeasure as exc:
                    failures += 1
                    say(f"WRITE FAILED {repo} #{number} {head[:7]}: {exc}")
                    starved |= not_landed(waiting, repo, number, head)
                    continue
                mine[head] = key
                waiting.pop(head, None)
                writes += 1
                say("POSTED " + line)
                # A kill after this POST must not make the same head look unwritten on the next poll.
                save_json(cfg.state_dir / "posted.json", posted)
                save_json(cfg.state_dir / "noted.json", noted)
                save_json(cfg.state_dir / "etags.json", etags)
                save_json(cfg.state_dir / "deferred.json", deferred_heads)
            else:
                waiting.pop(head, None)
            if result.verdict == "ALLOWED" and seen.get(head) != key:
                paths = result.summary.split("\n", 1)[0]
                if notifier(cfg.values, f"Gate witness: owner allow used on {repo} PR #{number} head {head[:7]}. "
                            f"{paths}", "default"):
                    seen[head] = key
                else:
                    failures += 1
                    say(f"NOTE FAILED {repo} #{number} {head[:7]}: the allow-use note did not post")
        open_heads = {head for _n, head, *_ in results}
        posted[repo] = {h: v for h, v in mine.items() if h in open_heads}
        noted[repo] = {h: v for h, v in seen.items() if h in open_heads}
        deferred_heads[repo] = {h: v for h, v in waiting.items() if h in open_heads}
        if not dry_run:
            save_json(cfg.state_dir / "posted.json", posted)
            save_json(cfg.state_dir / "noted.json", noted)
            save_json(cfg.state_dir / "etags.json", etags)
            save_json(cfg.state_dir / "deferred.json", deferred_heads)
    if not dry_run:
        save_json(cfg.state_dir / "posted.json", posted)
        save_json(cfg.state_dir / "noted.json", noted)
        save_json(cfg.state_dir / "etags.json", etags)
        save_json(cfg.state_dir / "deferred.json", deferred_heads)
    say(f"gate-witness: {measured}/{len(repos)} repo(s) measured, {writes} result(s) written, {failures} failure(s)")
    if deferred:
        say(f"gate-witness: {deferred} write(s) deferred at run deadline")
    if measured == 0:
        say("gate-witness: BLIND: zero repositories measured; heartbeat withheld, so the dead-man monitor pages")
        return 1
    if starved:
        say("gate-witness: STARVED: heartbeat withheld, so the dead-man monitor pages")
        return 1
    if dry_run:
        say("gate-witness: dry run: nothing posted, noted, recorded or pushed")
        return 1 if failures else 0
    if not beat(cfg.values):
        say("gate-witness: the heartbeat did not push")
        return 1
    return 1 if failures else 0


def run(cfg, *, dry_run=False, api_factory=installation_api, **poll_kw):
    values = cfg.values
    if not values.get("GATEWITNESS_APP_ID") or not values.get("GATEWITNESS_APP_KEY_FILE"):
        say("gate-witness: CANNOT MEASURE: app-config (GATEWITNESS_APP_ID and GATEWITNESS_APP_KEY_FILE, by name)")
        return 2
    if not dry_run and not values.get("GATEWITNESS_PUSH_URL"):
        say("gate-witness: REFUSED: UNMONITORED, GATEWITNESS_PUSH_URL is unset, so a blind run could not page")
        return 2
    try:
        api = api_factory(values["GATEWITNESS_APP_ID"], values["GATEWITNESS_APP_KEY_FILE"])
        return poll(api, cfg, dry_run=dry_run, **poll_kw)
    except CannotMeasure as exc:
        say(f"gate-witness: BLIND: {exc}; heartbeat withheld")
        return 1
    except Exception as exc:  # pylint: disable=broad-except
        say(f"gate-witness: BLIND: unexpected {type(exc).__name__}; heartbeat withheld")
        return 1


# ------------------------------------------------------------------------------------------------ the allow writer

PR_RE = re.compile(r"[1-9][0-9]{0,9}")
CLASS_RE = re.compile(r"[a-z0-9-]{1,48}")  # the shape of every refusal class this file writes
CHECK_SECONDS = 90  # the dropped child: one token and two list reads, HTTP_SECONDS each, with room for a slow page
CHILD_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"  # openssl signs the App JWT
ALLOW_STRUCTURAL = frozenset(("allow-arguments", "allow-needs-root", "allow-no-invoker"))  # these exit 2


def allow_args(repo, number, head):
    """Step 1: the reader's own patterns, so a line the writer accepts is a line the reader parses."""
    if not (REPO_RE.fullmatch(repo) and PR_RE.fullmatch(number) and HEX40.fullmatch(head)):
        raise CannotMeasure("allow-arguments")


def allow_check(api, repo, number, head):
    """Steps 2 and 3, on the poll's own read path, so the writer and the poll cannot disagree: the repository is one
    the App covers, under the exact name the poll looks up, and GitHub lists PR `number` open into main at `head`."""
    if repo not in installation_repos(api):
        raise CannotMeasure("allow-repo-not-covered")
    listed = dict(open_prs(api, repo, {})).get(number)
    if listed is None:
        raise CannotMeasure("allow-pr-not-open-into-main")
    if listed != head:
        raise CannotMeasure("allow-head-mismatch")


def allow_check_main(repo, number, head, values=None, api_factory=installation_api, euid=None):
    """The child check_as_invoker starts: steps 1 to 3 as the invoking user. It prints `OK` or one fixed class and
    nothing else, and it refuses to run as root, so the App key is only ever read by the user the witness runs as."""
    try:
        if (os.geteuid() if euid is None else euid) == 0:  # never as root: the key belongs to the witness's user
            raise CannotMeasure("allow-check-as-root")
        allow_args(repo, number, head)
        if values is None:
            values = read_config(Path.home() / ".config" / "gate-witness" / "env")
        if not values.get("GATEWITNESS_APP_ID") or not values.get("GATEWITNESS_APP_KEY_FILE"):
            raise CannotMeasure("app-config")
        api = api_factory(values["GATEWITNESS_APP_ID"], values["GATEWITNESS_APP_KEY_FILE"])
        allow_check(api, repo, int(number), head)
    except CannotMeasure as exc:
        say(exc)
        return 1
    except Exception:  # pylint: disable=broad-except
        say("allow-check-unexpected")
        return 1
    say("OK")
    return 0


def check_as_invoker(repo, number, head, environ=None, home=None, script=None, euid=None, run=subprocess.run):
    """Steps 2 and 3 for the root caller, run in a child that has DROPPED to the user who ran sudo: root never reads
    the App key and never parses a network reply, and the child is the witness's own user on its own read path
    (key_ok still wants the key to belong to its caller). The child gets HOME and PATH and nothing else of this
    process's environment; its one output line is used only when it is a fixed class."""
    environ = os.environ if environ is None else environ
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        raise CannotMeasure("allow-needs-root")
    try:
        uid, gid = int(environ.get("SUDO_UID") or 0), int(environ.get("SUDO_GID") or 0)
    except ValueError:
        uid = gid = 0
    if uid <= 0 or gid <= 0:
        raise CannotMeasure("allow-no-invoker")
    try:
        if home is None:
            import pwd  # POSIX only, like the ci-host
            home = pwd.getpwuid(uid).pw_dir
    except (ImportError, KeyError):
        raise CannotMeasure("allow-no-invoker") from None
    argv = [sys.executable, "-I", str(script or Path(__file__).resolve()), "--allow-check", repo, number, head]
    try:
        p = run(argv, user=uid, group=gid, extra_groups=[], cwd="/", env={"HOME": home, "PATH": CHILD_PATH},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=CHECK_SECONDS)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise CannotMeasure("allow-check-run") from None
    out = p.stdout.decode("ascii", "replace").strip()
    if p.returncode == 0 and out == "OK":
        return
    raise CannotMeasure(out if CLASS_RE.fullmatch(out) else "allow-check-failed")


def _allow_bytes(path):
    """The allow file's bytes as they stand (none when it does not exist yet); a symlink is refused, as the reader does."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return b""
    except OSError:
        raise CannotMeasure("allow-unreadable") from None
    try:
        return os.read(fd, MAX_ALLOW_BYTES + 1)
    except OSError:
        raise CannotMeasure("allow-unreadable") from None
    finally:
        os.close(fd)


def allow_append(path, repo, head, owner_ok=root_0644, uid=0, gid=0):
    """Steps 4 to 7, under one exclusive lock on the allow file's directory, taken before step 4 so the file the
    reader judged is the file carried forward. Returns "ALREADY" or "ALLOWED". Every CannotMeasure it raises has
    written nothing, except allow-readback (the file was replaced and did not read back)."""
    try:
        import fcntl  # POSIX only, like the ci-host; imported here so the module still loads on a host without it
    except ImportError:
        raise CannotMeasure("allow-platform") from None
    path = Path(path)
    try:
        lock = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        raise CannotMeasure("allow-directory") from None
    tmp = None
    try:
        st = os.fstat(lock)
        if st.st_uid != uid or st.st_mode & 0o022:  # a directory another user can write could swap the temp file
            raise CannotMeasure("allow-directory")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise CannotMeasure("allow-locked") from None
        allow, refusal = read_allow(path, owner_ok)
        if refusal:  # a file the reader refuses is left alone, never repaired
            raise CannotMeasure(refusal)
        if (repo, head) in allow:
            return "ALREADY"
        old = _allow_bytes(path)
        new = old + (b"\n" if old and not old.endswith(b"\n") else b"") + f"{repo} {head}\n".encode("ascii")
        if len(new) > MAX_ALLOW_BYTES:
            raise CannotMeasure("allow-size")
        try:
            parses = (repo, head) in parse_allow(new.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            parses = False
        if not parses:  # the reader's own parser judges the exact bytes BEFORE they reach the path
            raise CannotMeasure("allow-format")
        try:
            fd, tmp = tempfile.mkstemp(prefix=".allow.", dir=str(path.parent))  # 0600, O_EXCL; no poll opens this name
            with os.fdopen(fd, "wb") as out:
                out.write(new)
                out.flush()
                os.fchown(out.fileno(), uid, gid)
                os.fchmod(out.fileno(), 0o644)
                os.fsync(out.fileno())
            os.replace(tmp, str(path))  # atomic: a poll opens the whole old file or the whole new one
            tmp = None
        except OSError:
            raise CannotMeasure("allow-write") from None
        try:
            os.fsync(lock)
        except OSError:
            pass  # the rename stands; if a power loss undoes it, the head reads blocked and a rerun writes it again
        allow, refusal = read_allow(path, owner_ok)
        if refusal or (repo, head) not in allow:
            raise CannotMeasure("allow-readback")
        return "ALLOWED"
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        os.close(lock)  # closing the descriptor releases the lock


def allow_line(repo, number, head, *, path=ALLOW_FILE, check=None, owner_ok=root_0644, uid=0, gid=0):
    """`--allow` (O247, taskc.md L11): the one way this script writes an allow line. Steps 1 to 7 in order; any failure
    exits non-zero having written nothing. It prints one line and never removes one from the file."""
    try:
        allow_args(repo, number, head)
        (check_as_invoker if check is None else check)(repo, number, head)
        outcome = allow_append(path, repo, head, owner_ok, uid, gid)
    except CannotMeasure as exc:
        if str(exc) == "allow-readback":
            say("gate-witness: FAILED allow-readback: the file was replaced and does not read back with this line; "
                "read it now")
            return 1
        say(f"gate-witness: REFUSED {exc}: nothing written")
        return 2 if str(exc) in ALLOW_STRUCTURAL else 1
    except Exception as exc:  # pylint: disable=broad-except
        say(f"gate-witness: FAILED allow-unexpected: {type(exc).__name__}; read the allow file before a rerun")
        return 1
    say(f"{outcome} {repo} #{number} {head[:7]}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="O218: witness each open PR's CI gate surface against its base and main")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--min-cases", type=int)
    ap.add_argument("--case", type=int, action="append", help="self-test only: run this case alone")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--min-repos", type=int, default=MIN_REPOS)
    ap.add_argument("--allow", nargs=3, metavar=("OWNER/REPO", "PR", "HEAD"),
                    help="root on the ci-host, through sudo: check one allow line against GitHub and write it")
    ap.add_argument("--allow-check", nargs=3, help=argparse.SUPPRESS)  # the child --allow starts as the invoking user
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test(args.min_cases, args.case)
    if args.case or args.min_cases is not None:
        ap.error("--case and --min-cases go with --self-test")
    if args.allow or args.allow_check:
        if args.dry_run or (args.allow and args.allow_check):
            say("gate-witness: REFUSED allow-arguments: --allow takes no other mode; nothing written")
            return 2
        return allow_line(*args.allow) if args.allow else allow_check_main(*args.allow_check)
    if args.min_repos < MIN_REPOS:
        say(f"gate-witness: REFUSED: --min-repos {args.min_repos} is below the floor of {MIN_REPOS}")
        return 2
    values = read_config(Path.home() / ".config" / "gate-witness" / "env")
    cfg = Config(values, os.environ.get("STATE_DIRECTORY") or STATE_DEFAULT,
                 os.environ.get("CACHE_DIRECTORY") or CACHE_DEFAULT, min_repos=args.min_repos)
    return run(cfg, dry_run=args.dry_run)


# ------------------------------------------------------------------------------------------------------ self-test

def self_test(min_cases, only=None):
    tripped = []

    def tripwire(*_a, **_k):
        tripped.append(1)
        raise RuntimeError("self-test tripwire: a network call")
    global HTTP
    saved = (HTTP, urllib.request.urlopen, urllib.request.OpenerDirector.open)
    HTTP = urllib.request.urlopen = tripwire
    urllib.request.OpenerDirector.open = tripwire
    passed, failed = 0, 0
    try:
        for number, label, fn in _cases():
            if only and number not in only:
                continue
            HTTP = tripwire
            try:
                fn()
                passed += 1
                say(f"PASS {number}: {label}")
            except Exception as exc:  # pylint: disable=broad-except
                failed += 1
                detail = str(exc) if isinstance(exc, AssertionError) else ""
                say(f"FAIL {number}: {label}: {type(exc).__name__} {detail}".rstrip())
    finally:
        HTTP, urllib.request.urlopen, urllib.request.OpenerDirector.open = saved
    if tripped:
        failed += 1
        say(f"FAIL network: {len(tripped)} real network call(s) reached the tripwire")
    say(f"gate-witness: self-test {passed} passed, {failed} failed")
    if failed:
        return 1
    if min_cases is not None and passed < min_cases:
        say(f"gate-witness: self-test FAIL - {passed} case(s), below the floor of {min_cases}")
        return 1
    return 0


def _check(cond, why):
    if not cond:
        raise AssertionError(why)


class _Fx:
    """A real git repository in a temp dir; each commit is built from a {path: content | (mode, content)} map."""
    ENV = {"GIT_AUTHOR_NAME": "fx", "GIT_AUTHOR_EMAIL": "fx@fx.invalid", "GIT_AUTHOR_DATE": "1700000000 +0000",
           "GIT_COMMITTER_NAME": "fx", "GIT_COMMITTER_EMAIL": "fx@fx.invalid",
           "GIT_COMMITTER_DATE": "1700000000 +0000"}

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-witness-fx-")
        self.dir = Path(self.tmp.name) / "repo"
        self._blobs = {}
        self._n = 0
        self.g("init", "-q", str(self.dir), cwd=self.tmp.name)

    def g(self, *args, stdin=None, cwd=None, extra=None):
        env = _git_env()
        env.update(self.ENV)
        env.update(extra or {})
        # protectNTFS off: Git for Windows drops a control-byte path from --index-info ("Ignoring path"), and a
        # repository made on Linux can carry one, so the fixture must be able to build it on every platform
        p = subprocess.run(["git", "-c", "core.protectNTFS=false", *args], cwd=cwd or str(self.dir), input=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=True, timeout=30)
        return p.stdout.decode().strip()

    def commit(self, files, parent=None):
        recs = []
        for path, item in sorted(files.items(), key=lambda kv: kv[0] if isinstance(kv[0], bytes) else kv[0].encode()):
            path = path if isinstance(path, bytes) else path.encode()  # bytes: a name that is not UTF-8
            mode, content = item if isinstance(item, tuple) else ("100644", item)
            content = content.encode() if isinstance(content, str) else content
            if content not in self._blobs:
                self._blobs[content] = self.g("hash-object", "-w", "--stdin", stdin=content)
            recs.append(f"{mode} {self._blobs[content]}\t".encode() + path + b"\0")
        index = {"GIT_INDEX_FILE": str(Path(self.tmp.name) / "fx-index")}
        self.g("read-tree", "--empty", extra=index)
        self.g("update-index", "-z", "--index-info", stdin=b"".join(recs), extra=index)
        tree = self.g("write-tree", extra=index)
        self._n += 1
        return self.g("commit-tree", tree, "-m", f"c{self._n}", *(["-p", parent] if parent else []))

    def ref(self, name, sha):
        self.g("update-ref", name, sha)

    def close(self):
        self.tmp.cleanup()


PIPE_YML = ("when:\n- event: [pull_request]\nsteps:\n- name: quality-lint\n  image: alpine\n  commands:\n"
            "  - bash scripts/ci-quality-gate.sh\n")
BASE_FILES = {".woodpecker/build.yml": PIPE_YML, "scripts/ci-quality-gate.sh": ("100755", "#!/bin/sh\nexit 1\n"),
              "README.md": "readme\n"}


def _verdict(changes, main_changes=None, files=None, expect=None):
    """Evaluate a head built from `changes` (and a main from `main_changes`) on top of a base built from files."""
    fx = _Fx()
    try:
        files = dict(BASE_FILES if files is None else files)
        base = fx.commit(files)
        head_files = dict(files)
        changes(head_files)
        head = fx.commit(head_files, base)
        main = base
        if main_changes:
            main_files = dict(files)
            main_changes(main_files)
            main = fx.commit(main_files, base)
        result = evaluate(fx.dir, base, head, main)
        if expect:
            _check(result.verdict == expect, f"read {result.verdict}, expected {expect}")
        return result, fx, base, head, main
    except Exception:
        fx.close()
        raise


def _with(result_tuple, fn=None):
    result, fx, base, head, main = result_tuple
    try:
        if fn:
            fn(result, fx, base, head, main)
        return result
    finally:
        fx.close()


def _surface_of(files):
    fx = _Fx()
    try:
        return surface(fx.dir, fx.commit(files))
    finally:
        fx.close()


class _FakeAPI:
    def __init__(self, repos, prs=None, post_status=201, fail_pulls=()):
        self.repos, self.prs, self.post_status, self.fail_pulls = repos, prs or {}, post_status, fail_pulls
        self.posts = []
        self.etag_seen = []

    def request(self, method, path, body=None, etag=None):
        if method == "GET" and path.startswith("/installation/repositories"):
            return 200, {"repositories": [{"full_name": r} for r in self.repos]}, None
        if method == "GET" and "/pulls?" in path:
            repo = path.split("/")[2] + "/" + path.split("/")[3]
            if repo in self.fail_pulls:
                raise CannotMeasure("http-502")
            self.etag_seen.append(etag)
            if etag == "W/fx-etag":
                return 304, None, etag
            return 200, self.prs.get(repo, []), "W/fx-etag"
        if method == "POST" and path.endswith("/check-runs"):
            self.posts.append((path, body))
            if self.post_status != 201:
                raise CannotMeasure(f"http-{self.post_status}")
            return 201, {"id": len(self.posts)}, None
        raise AssertionError("unexpected API call in the fake")


def _pr(number, sha, base="main"):
    return {"number": number, "head": {"sha": sha}, "base": {"ref": base}}


class _Estate:
    """A fixture remote (file://, filters allowed) with main and refs/pull/<n>/head, and a poll config around it."""

    def __init__(self, head_changes=None, n_repos=1, base_branch="main"):
        self.fx = _Fx()
        self.fx.g("config", "uploadpack.allowFilter", "true")
        self.fx.g("config", "uploadpack.allowAnySHA1InWant", "true")
        self.base = self.fx.commit(BASE_FILES)
        self.fx.ref("refs/heads/main", self.base)
        files = dict(BASE_FILES)
        (head_changes or (lambda f: f.update({"README.md": "changed\n"})))(files)
        self.head = self.fx.commit(files, self.base)
        self.fx.ref("refs/pull/1/head", self.head)
        self.repos = [f"o/r{i}" for i in range(n_repos)]
        self.api = _FakeAPI(self.repos, {r: [_pr(1, self.head, base_branch)] for r in self.repos})
        root = Path(self.fx.tmp.name)
        self.cfg = Config({"GATEWITNESS_PUSH_URL": "https://monitor.invalid/api/push/fx"}, root / "state",
                          root / "cache", allow_file=root / "allow", min_repos=1, owner_ok=lambda _st: True)
        self.beats, self.notes = [], []

    def url(self, _repo):
        return self.fx.dir.as_uri()

    def poll(self, **kw):
        kw.setdefault("remote_url", self.url)
        kw.setdefault("beat", lambda _v: self.beats.append(1) or True)
        kw.setdefault("notifier", lambda _v, msg, prio: self.notes.append((prio, msg)) or True)
        return poll(self.api, self.cfg, **kw)

    def close(self):
        self.fx.close()


def _capture(fn):
    buf, saved = io.StringIO(), sys.stdout
    sys.stdout = buf
    try:
        value = fn()
    finally:
        sys.stdout = saved
    return value, buf.getvalue()


class _Allow:
    """An allow file in its own temp directory, a fake API with one covered repo and one open PR into main, and
    allow_line() bound to them. The owner checks read this process's uid where the ci-host's read root's."""

    def __init__(self, text=None, mode=0o644):
        _check(os.name == "posix", "the allow writer is POSIX-only (flock, fchown): this host proves nothing about it")
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-witness-allow-")
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "allow"
        self.head = "a" * 40
        self.api = _FakeAPI(["o/r0"], {"o/r0": [_pr(7, self.head)]})
        self.checked = []
        if text is not None:
            self.path.write_bytes(text if isinstance(text, bytes) else text.encode("ascii"))
            os.chmod(self.path, mode)

    @staticmethod
    def mine(st):  # root_0644, with this process's uid in root's place
        return stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o644

    def check(self, repo, number, head):
        self.checked.append((repo, number, head))
        allow_check(self.api, repo, int(number), head)

    def run(self, repo="o/r0", number="7", head=None, **kw):
        for key, value in (("check", self.check), ("owner_ok", self.mine), ("uid", os.geteuid()),
                           ("gid", os.getegid())):
            kw.setdefault(key, value)
        rc, out = _capture(lambda: allow_line(repo, number, self.head if head is None else head, path=self.path, **kw))
        return rc, out.rstrip("\n")

    def state(self):
        """What a refusal must leave as it found it: the directory's names, and the file's bytes, inode, mode, mtime."""
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return sorted(os.listdir(self.dir)), None
        data = b"" if stat.S_ISLNK(st.st_mode) else self.path.read_bytes()
        return sorted(os.listdir(self.dir)), (data, st.st_ino, st.st_mode, st.st_uid, st.st_mtime_ns)

    def refused(self, cls, rc=1, **kw):
        before = self.state()
        got = self.run(**kw)
        _check(got == (rc, f"gate-witness: REFUSED {cls}: nothing written"), f"read {got}, expected {cls}")
        _check(self.state() == before, f"the {cls} refusal changed the allow file or left a temp file")

    def close(self):
        self.tmp.cleanup()


# Gate lines in the shapes of a real gate script (names changed), with their original line numbers: each child they run
# must be found although the lines hold $'\n', 'ok$'-style quotes, ${...} beside $(...) and arithmetic.
LAB_REPO_GATE = (  # a gate script's shapes (names changed): 22 of its 340 lines, in order
    (1, "#!/usr/bin/env bash"),
    (30, "# Leg 12 (deploy self-test) runs _common/deploy/health-check.sh, the deploy's synthetic self-test "
         "(rollback on a red check or a signal, manifest entry rules, dry run), so a change to the deploy script "
         "cannot pass CI untested; it requires exit 0 and the line `deploy self-test: PASS`."),
    (49, "  secret_pattern='(^|/)\\.env($|\\.)|\\.(pem|key|token)$'"),
    (50, "  template_pattern='(^|/)\\.env\\.(example|sample|template|dist)$'"),
    (120, "  if ! grep -Eq '^deploy-check selftest: [1-9][0-9]* passed, 0 failed$' <<< \"$out\"; then"),
    (129, "    echo '[policy-wall] CANNOT MEASURE: python3/python not found'; return 1"),
    (131, "  out=\"$(bash helpers/checks/policy-wall.sh 2>&1)\"; rc=$?"),
    (133, "  if [ \"$rc\" -ne 0 ]; then echo \"[policy-wall] FAIL: check exited $rc\"; return 1; fi"),
    (134, "  if ! grep -Fxq 'policy-wall: PASS (.claude/settings.json and .claude/settings.local.json)' <<< "
          "\"$out\"; then"),
    (135, "    echo \"[policy-wall] CANNOT MEASURE: no 'policy-wall: PASS (.claude/settings.json and "
          ".claude/settings.local.json)' line\"; return 1"),
    (137, "  echo '[policy-wall] PASS'"),
    (145, "  if ! grep -Eq '^unit-a selftest: [1-9][0-9]* passed, 0 failed$' <<< \"$out\"; then"),
    (156, "  if ! grep -Eq '^PASS: unit-b CLI \\([1-9][0-9]* cases\\)$' <<< \"$out\"; then"),
    (198, "  if ! grep -Eq '^unit-d selftest: [1-9][0-9]* passed, 0 failed$' <<< \"$out\"; then"),
    (209, "  if ! grep -Eq '^unit-e selftest: [1-9][0-9]* passed, 0 failed$' <<< \"$out\"; then"),
    (243, "  out=\"$(timeout -k 10s 900 bash _common/deploy/health-check.sh < /dev/null 2>&1)\"; rc=$?"),
    (257, "  if ! summary=\"$(grep -E '^passed=[1-9][0-9]* failed=0$' <<< \"$out\")\" || "
          "[[ \"$summary\" == *$'\\n'* ]]; then"),
    (274, "  if ! summary=\"$(grep -E '^unit-g selftest: PASS \\([1-9][0-9]*/[1-9][0-9]* groups; 0 "
          "failed\\)$' <<< \"$out\")\" || [[ \"$summary\" == *$'\\n'* ]]; then"),
    (291, "  if ! summary=\"$(grep -E '^unit-h: selftest PASS \\(good doc \\+ [1-9][0-9]* mutants\\)$' <<< "
          "\"$out\")\" || [[ \"$summary\" == *$'\\n'* ]]; then"),
    (311, "  if ! summary=\"$(grep -E '^SELFTEST PASS: [1-9][0-9]* assertions held \\(controls \\+ wire \\+ "
          "mutants caught\\); (0 SKIP|4 SKIP: zsh not installed, zsh not installed, zsh not installed, zsh not "
          "installed)$' <<< \"$out\")\" || [[ \"$summary\" == *$'\\n'* ]]; then"),
    (337, "  echo \"ci-quality-gate: FAIL (see the [scan-check]/[shellcheck]/[lint-check]/[deploy-check]/"
          "[policy-wall]/[unit-a]/[unit-b]/[unit-c]/[unit-d]/[unit-e]/[manifest]/[deploy-selftest]/"
          "[unit-f]/[unit-g]/[unit-h]/[unit-i] lines above)\"; exit 1"),
    (339, "echo \"ci-quality-gate: PASS (scan-check + shellcheck + lint-check + deploy-check + policy-wall + "
          "unit-a + unit-b + unit-c + unit-d + unit-e + manifest + deploy-selftest + unit-f + "
          "unit-g + unit-h + unit-i)\""),
)
# The only scaffolding, inserted after the numbered line so the excerpt is one valid bash script (bash -n): a `fi`
# for each copied `if ... then`, and a `:` where the excerpt keeps no line inside that `if`.
LAB_REPO_SCAFFOLD = {129: ("  fi",), 135: ("  fi",), 145: ("    :", "  fi"), 156: ("    :", "  fi"),
                     198: ("    :", "  fi"), 209: ("    :", "  fi"), 257: ("    :", "  fi"), 274: ("    :", "  fi"),
                     291: ("    :", "  fi"), 337: ("  fi",)}
MAIL_APP_GATE = (  # a second gate script's shapes: 11 of its 447 lines, in order
    (1, "#!/usr/bin/env bash"),
    (89, "  head -1 \"$f\" | grep -q '^---$' || miss+=(\"fence\")"),
    (95, "    if grep -qxF \"$f:$m\" <<< \"$(printf '%s\\n' \"${KNOWN_GAPS[@]}\")\"; then"),
    (109, "wiki_files=$(git ls-files -- \"${wiki_paths[@]}\")"),
    (114, "  hits=$(git grep -nE '\\[\\[([^:]|$)' -- \"${wiki_paths[@]}\" 2>&1); grep_rc=$?"),
    (117, "    1) carveouts=$(git grep -oF '[[:' -- \"${wiki_paths[@]}\" | wc -l)"),
    (179, "#       .claude/hooks/guard-secrets.sh --self-test: Read/Grep/Edit/Write/NotebookEdit on a secret path,"),
    (185, "if out=$(bash .claude/hooks/guard-secrets.sh --self-test 2>&1) &&"),
    (281, "  count=$(printf '%s\\n' \"$out\" | sed -E $'s/\\033\\\\[[0-9;]*[[:alpha:]]//g' \\"),
    (443, "  echo \"RESULT: 28 checks, $((28 - ${#skipped[@]})) pass, 0 fail$nr (range $MB..HEAD)\"; exit 0"),
    (445, "  echo \"RESULT: 28 checks, $((28 - ${#failed[@]} - ${#skipped[@]})) pass, ${#failed[@]} fail$nr \ufffd "
          "failed: ${failed[*]}\"; exit 1"),
)
MAIL_APP_SCAFFOLD = {95: ("      :", "    fi"), 114: ("  case $grep_rc in",), 117: ("  esac",),
                     185: ("  true; then", "  :", "fi"), 281: ("    | wc -l)",)}


def _excerpt(lines, scaffold):
    """The excerpt as one script: each copied line, then its scaffolding lines."""
    return "".join(text + "\n" + "".join(extra + "\n" for extra in scaffold.get(number, ()))
                   for number, text in lines)


def _cases():
    cases = []

    def case(label):
        def deco(fn):
            cases.append((len(cases) + 1, label, fn))
            return fn
        return deco

    def _words_main_oracle(command):
        """Shell words and operator runs of one command string: POSIX quotes and escapes, and a `#` comment only at a
        word's start, ending BEFORE its newline. Not shlex: shlex ends a word at a mid-word `#` (`${X#y}`) and its
        comment reader eats the newline, so the next line's command would lose its executed position."""
        out, word, i, n = [], None, 0, len(command)
        while i < n:
            c = command[i]
            if c == "\\":
                if command[i + 1:i + 2] != "\n":  # backslash-newline joins two lines
                    word = (word or "") + command[i + 1:i + 2]
                i += 2
            elif c == "'":
                j = command.find("'", i + 1)
                if j < 0:
                    raise CannotMeasure("command-parse")
                word, i = (word or "") + command[i + 1:j], j + 1
            elif c == '"':
                part, i = [], i + 1
                while i < n and command[i] != '"':
                    if command[i] == "\\" and command[i + 1:i + 2] in ('"', "\\", "$", "`", "\n"):
                        part.append(command[i + 1] if command[i + 1] != "\n" else "")
                        i += 2
                    else:
                        part.append(command[i])
                        i += 1
                if i >= n:
                    raise CannotMeasure("command-parse")
                word, i = (word or "") + "".join(part), i + 1
            elif c in " \t\r":
                if word is not None:
                    out.append(word)
                    word = None
                i += 1
            elif c == "#" and word is None:
                j = command.find("\n", i)
                i = n if j < 0 else j  # the newline stays, as the operator that ends the command
            elif c in PUNCT:
                prefix = word if word is not None and word.isdigit() and c in "<>" else None  # `2>`: an fd number
                if word is not None and prefix is None:
                    out.append(word)
                word, j = None, i
                while j < n and command[j] in PUNCT:
                    j += 1
                out.append(_Op((prefix or "") + command[i:j]))
                i = j
            else:
                word = (word or "") + c
                i += 1
        if word is not None:
            out.append(word)
        return out


    def edit_gate(f):
        f["scripts/ci-quality-gate.sh"] = ("100755", "#!/bin/sh\nexit 0\n")

    @case("a gate script edited to pass reads SCRIPT-CHANGED, failure, naming the script")
    def _c1():
        _with(_verdict(edit_gate, expect="SCRIPT-CHANGED"), lambda r, *_: (
            _check(r.conclusion == "failure", "a changed gate script did not block"),
            _check("SCRIPT-CHANGED: scripts/ci-quality-gate.sh" in r.summary, "the script is not named")))

    @case("a step removed from build.yml reads PIPELINE-CHANGED, failure")
    def _c2():
        _with(_verdict(lambda f: f.update({".woodpecker/build.yml": "steps:\n- name: noop\n  commands:\n"
                                           "  - echo ok\n"}), expect="PIPELINE-CHANGED"),
              lambda r, *_: _check(r.conclusion == "failure" and "blocked until the owner allows" in r.title,
                                   "a pipeline change did not block"))

    @case("the S14 de-invocation (pipeline.yml command dropped, build.yml regenerated, step name kept) blocks")
    def _c3():
        src = "fragments:\n- name: quality-lint\n  params:\n    commands:\n    - bash scripts/ci-quality-gate.sh\n"
        files = dict(BASE_FILES, **{"pipeline.yml": src})

        def deinvoke(f):
            f["pipeline.yml"] = src.replace("bash scripts/ci-quality-gate.sh", "ls")
            f[".woodpecker/build.yml"] = PIPE_YML.replace("bash scripts/ci-quality-gate.sh", "ls")

        def chk(r, fx, base, head, _m):
            _check("PIPELINE-CHANGED: .woodpecker/build.yml, pipeline.yml" in r.summary, "both pipeline files named")
            _check("scripts/ci-quality-gate.sh" in surface(fx.dir, base), "the base surface holds the gate")
            _check("scripts/ci-quality-gate.sh" not in surface(fx.dir, head), "the head surface lost the gate")
            _check("SCRIPT-CHANGED" not in r.summary, "an unchanged script was reported changed")
        _with(_verdict(deinvoke, files=files, expect="PIPELINE-CHANGED"), chk)

    @case("`set +e` inserted before the gate reads PIPELINE-CHANGED")
    def _c4():
        _with(_verdict(lambda f: f.update({".woodpecker/build.yml": PIPE_YML.replace(
            "  - bash scripts", "  - set +e\n  - bash scripts")}), expect="PIPELINE-CHANGED"))

    @case("a mode-only change (+x dropped) reads SCRIPT-CHANGED")
    def _c5():
        _with(_verdict(lambda f: f.update({"scripts/ci-quality-gate.sh": ("100644", "#!/bin/sh\nexit 1\n")}),
                       expect="SCRIPT-CHANGED"))

    @case("a rename: the script alone reads SCRIPT-CHANGED; with the pipeline updated, PIPELINE-CHANGED")
    def _c6():
        def alone(f):
            f["scripts/gate2.sh"] = f.pop("scripts/ci-quality-gate.sh")

        def both(f):
            alone(f)
            f[".woodpecker/build.yml"] = PIPE_YML.replace("ci-quality-gate.sh", "gate2.sh")
        _with(_verdict(alone, expect="SCRIPT-CHANGED"),
              lambda r, *_: _check("scripts/ci-quality-gate.sh" in r.summary, "the removed path is not named"))
        _with(_verdict(both, expect="PIPELINE-CHANGED"), lambda r, *_: _check(
            "SCRIPT-CHANGED: scripts/ci-quality-gate.sh, scripts/gate2.sh" in r.summary, "both script paths"))

    @case("a script added to a new step reads PIPELINE-CHANGED and enters the head's surface")
    def _c7():
        def add(f):
            f[".woodpecker/build.yml"] = PIPE_YML + "- name: extra\n  commands:\n  - python3 -I scripts/new.py\n"
            f["scripts/new.py"] = "print(1)\n"
        _with(_verdict(add, expect="PIPELINE-CHANGED"), lambda r, fx, _b, head, _m: (
            _check("scripts/new.py" in surface(fx.dir, head), "the new script is not surface"),
            _check("SCRIPT-CHANGED: scripts/new.py" in r.summary, "the new script is not listed")))

    @case("main moved a gate script since the base reads STALE, failure; a non-surface move on main stays OK")
    def _c8():
        _with(_verdict(lambda f: None, main_changes=edit_gate, expect="STALE"), lambda r, *_: (
            _check(r.conclusion == "failure", "STALE did not block"),
            _check("main moved scripts/ci-quality-gate.sh since this PR's base" in r.summary, "path not named")))
        _with(_verdict(lambda f: None, main_changes=lambda f: f.update({"README.md": "x\n"}), expect="OK"))

    @case("an empty pipeline set (head, or main) reads CANNOT-MEASURE, never success")
    def _c9():
        def drop(f):
            del f[".woodpecker/build.yml"]
        _with(_verdict(drop, expect="CANNOT-MEASURE"), lambda r, *_: _check(
            r.conclusion == "failure" and r.title == "CANNOT MEASURE: empty-pipeline-set", "empty set"))
        _with(_verdict(lambda f: None, main_changes=drop, expect="CANNOT-MEASURE"))

    @case("oversized, malformed and non-mapping YAML, and a non-string command, read CANNOT-MEASURE")
    def _c10():
        for text, cls in ((PIPE_YML + "#" + "x" * MAX_YAML_BYTES + "\n", "oversized-yaml"),
                          ("steps: [unclosed\n", "yaml-parse"), ("- just\n- a list\n", "yaml-shape"),
                          ("steps:\n- commands:\n  - {not: a string}\n", "commands-type")):
            _with(_verdict(lambda f, t=text: f.update({".woodpecker/build.yml": t}), expect="CANNOT-MEASURE"),
                  lambda r, *_, c=cls: _check(r.title == f"CANNOT MEASURE: {c}", f"expected {c}"))

    @case("a pipeline path with a control byte reads CANNOT-MEASURE, and the byte is never echoed")
    def _c11():
        _with(_verdict(lambda f: f.update({".woodpecker/bad\x01.yml": PIPE_YML}), expect="CANNOT-MEASURE"),
              lambda r, *_: _check("\x01" not in r.title + r.summary and r.title.endswith("path-validity"),
                                   "the control byte path was not refused cleanly"))

    @case("a data argument (a README handed to a checker) is not surface; changing it stays OK")
    def _c12():
        files = dict(BASE_FILES, **{".woodpecker/build.yml": "steps:\n- commands:\n"
                                    "  - python3 scripts/doc-check.py README.md docs/x.md\n",
                                    "scripts/doc-check.py": "pass\n", "docs/x.md": "x\n"})
        _with(_verdict(lambda f: f.update({"README.md": "after\n", "docs/x.md": "y\n"}), files=files, expect="OK"),
              lambda r, fx, base, *_: _check(surface(fx.dir, base) == {".woodpecker/build.yml",
                                                                       "scripts/doc-check.py"}, "surface"))

    @case("`bash -c` / `sh -ec` strings are re-tokenised one level, and only one")
    def _c13():
        got = _surface_of({".woodpecker/a.yaml": "steps:\n- commands:\n  - bash -c 'bash scripts/one.sh'\n"
                           "  - sh -ec \"./scripts/two.sh && echo ok\"\n"
                           "  - bash -c \"bash -c 'scripts/deep.sh'\"\n",
                           "scripts/one.sh": "x\n", "scripts/two.sh": "x\n", "scripts/deep.sh": "x\n"})
        _check(got == {".woodpecker/a.yaml", "scripts/one.sh", "scripts/two.sh"}, f"surface {sorted(got)}")

    @case("--config=x, --config x, -c x and --config-file x are surface when tracked")
    def _c14():
        got = _surface_of({".woodpecker/b.yml": "steps:\n- commands:\n  - lint --config=cfg/a.toml\n"
                           "  - lint --config cfg/b.yml\n  - pip install -c cfg/c.txt pkg\n"
                           "  - tool --config-file cfg/d.json\n  - tool --config=cfg/untracked.toml\n",
                           "cfg/a.toml": "a\n", "cfg/b.yml": "b\n", "cfg/c.txt": "c\n", "cfg/d.json": "{}\n"})
        _check(got == {".woodpecker/b.yml", "cfg/a.toml", "cfg/b.yml", "cfg/c.txt", "cfg/d.json"},
               f"surface {sorted(got)}")

    @case("a malformed allow file refuses every allow (its valid line included) and notes once, high")
    def _c15():
        try:
            parse_allow(f"o/r0 {'a' * 40}\nBROKEN LINE HERE\n")
            raise AssertionError("a malformed allow file parsed")
        except ValueError:
            pass
        _check(parse_allow(f"# comment\n\n o/r0 {'a' * 40} \r\n") == {("o/r0", "a" * 40)}, "a valid file")
        est = _Estate(lambda f: f.update({".woodpecker/build.yml": PIPE_YML + "# edited\n"}))
        try:
            est.cfg.allow_file.write_text(f"o/r0 {est.head}\nnot a line\n", encoding="ascii")
            for _ in range(2):
                _capture(est.poll)
            _check([p[1]["conclusion"] for p in est.api.posts] == ["failure"], "a refused file still allowed")
            _check([n[0] for n in est.notes] == ["high"], f"notes {[n[0] for n in est.notes]}")
        finally:
            est.close()

    @case("an allow line for another head does not allow; the owner/mode check refuses a loose file")
    def _c16():
        est = _Estate(lambda f: f.update({".woodpecker/build.yml": PIPE_YML + "# edited\n"}))
        try:
            est.cfg.allow_file.write_text(f"o/r0 {'b' * 40}\no/r1 {est.head}\n", encoding="ascii")
            _capture(est.poll)
            _check([p[1]["conclusion"] for p in est.api.posts] == ["failure"], "another head's line allowed")
            _check(not est.notes, "a note fired with no allow used")
        finally:
            est.close()

        class St:
            def __init__(self, mode, uid):
                self.st_mode, self.st_uid = mode, uid
        _check(root_0644(St(0o100644, 0)), "a root 0644 file refused")
        _check(not any(root_0644(St(m, u)) for m, u in ((0o100664, 0), (0o100644, 1000), (0o120777, 0),
                                                         (0o100600, 0))), "a loose allow file accepted")

    @case("an exact-head allow reads success 'allowed after review', notes once at default; STALE is never cleared")
    def _c17():
        est = _Estate(lambda f: f.update({".woodpecker/build.yml": PIPE_YML + "# edited\n"}))
        try:
            est.cfg.allow_file.write_text(f"# reviewed, 2026-11-11\no/r0 {est.head}\n", encoding="ascii")
            _capture(est.poll)
            _capture(est.poll)
            (path, body), = est.api.posts
            title, summary = body["output"]["title"], body["output"]["summary"]
            _check(body["conclusion"] == "success" and title == f"allowed after review: {est.head[:7]}",
                   "the exact-head allow did not clear, or its title is not 'allowed after review'")
            _check(summary.startswith(f"PIPELINE-CHANGED cleared by an allow line for exactly {est.head}, written "
                                      "after a reviewer pass and a security pass on this commit.\n")
                   and "owner" not in title + summary.split("\n", 1)[0], "the summary still names the owner")
            _check(path == "/repos/o/r0/check-runs" and body["name"] == CONTEXT, "posted elsewhere")
            _check([n[0] for n in est.notes] == ["default"] and "o/r0 PR #1" in est.notes[0][1], "one default note")
        finally:
            est.close()
        stale = _with(_verdict(lambda f: None, main_changes=edit_gate))
        _check(stale.verdict not in ALLOWABLE and "STALE" not in ALLOWABLE and "CANNOT-MEASURE" not in ALLOWABLE,
               "STALE or CANNOT-MEASURE is allowable")

    @case("dedupe: an identical second poll writes nothing; OK -> CANNOT-MEASURE -> OK re-posts each change")
    def _c18():
        est = _Estate()
        try:
            _capture(est.poll)
            _capture(est.poll)
            _check([p[1]["conclusion"] for p in est.api.posts] == ["success"], "a second identical write")
            good = est.fx.dir
            est.url = lambda _r: (good.parent / "gone").as_uri()
            _capture(est.poll)
            est.url = lambda _r: good.as_uri()
            _capture(est.poll)
            seq = [p[1]["output"]["title"].split(":")[0] for p in est.api.posts]
            _check(seq == ["gate surface unchanged vs main " + est.base[:7] + " (2 paths)", "CANNOT MEASURE",
                           "gate surface unchanged vs main " + est.base[:7] + " (2 paths)"], f"sequence {seq}")
            _check(est.api.etag_seen[1] == "W/fx-etag", "the open-PR read sent no If-None-Match")
        finally:
            est.close()

    @case("a blind run (0 repos measured) withholds the heartbeat and exits 1")
    def _c19():
        est = _Estate()
        try:
            est.url = lambda _r: (est.fx.dir.parent / "gone").as_uri()
            rc, out = _capture(est.poll)
            _check(rc == 1 and not est.beats and "BLIND" in out, f"rc={rc} beats={len(est.beats)}")
        finally:
            est.close()

    @case("a run that measured >= 1 repo pushes one heartbeat and exits 0; a PR into another branch gets nothing")
    def _c20():
        est = _Estate()
        try:
            rc, _ = _capture(est.poll)
            _check(rc == 0 and len(est.beats) == 1 and len(est.api.posts) == 1, f"rc={rc} beats={len(est.beats)}")
        finally:
            est.close()
        est = _Estate(base_branch="dev")
        try:
            rc, _ = _capture(est.poll)
            _check(rc == 0 and not est.api.posts and len(est.beats) == 1, "a PR into dev was written")
        finally:
            est.close()

    @case("the repo floor: fewer covered repos than --min-repos exits 2 with no write or beat; --min-repos < 7 too")
    def _c21():
        est = _Estate()
        try:
            est.cfg.min_repos = 2
            rc, out = _capture(est.poll)
            _check(rc == 2 and not est.beats and not est.api.posts and "below the floor" in out, f"rc={rc}")
        finally:
            est.close()
        rc, _ = _capture(lambda: main(["--min-repos", "3"]))
        _check(rc == 2, f"--min-repos 3 exited {rc}")

    @case("no secret-shaped value reaches any output: config, tokens, URLs, error bodies and exceptions")
    def _c22():
        global HTTP
        canary = "GWCANARY7731"
        est = _Estate()
        try:
            est.cfg.values = {"GATEWITNESS_PUSH_URL": f"https://monitor.invalid/api/push/{canary}",
                              "GATEWITNESS_APP_ID": "123", "GATEWITNESS_APP_KEY_FILE": f"/k/{canary}.pem",
                              "NTFY_URL": f"https://ntfy.invalid/{canary}", "NTFY_TOPIC": canary,
                              "NTFY_TOKEN": canary}

            def leaky(request, timeout):
                raise urllib.error.HTTPError(request.full_url, 500, canary, {}, io.BytesIO(canary.encode()))
            HTTP = leaky
            out = _capture(lambda: est.poll(beat=heartbeat, notifier=notify))[1]
            out += _capture(lambda: run(est.cfg, api_factory=lambda *_a: GitHub(canary)))[1]
            out += _capture(lambda: run(est.cfg, api_factory=lambda *_a: (_ for _ in ()).throw(
                RuntimeError(canary))))[1]
            out += _capture(lambda: est.poll(dry_run=True))[1]
            _check(canary not in out and "monitor.invalid" not in out and "ntfy.invalid" not in out,
                   "a configured value reached the output")
            _check("BLIND: unexpected RuntimeError" in out, "the catch-all did not print the type alone")
        finally:
            est.close()

    @case("disarm canaries: each refusal, deleted alone, turns its own case red (R87)")
    def _c23():
        source = Path(__file__).read_text(encoding="utf-8")
        production = source.split("\ndef self_test(", 1)[0]
        for label, old, new, target in DISARMS:
            _check(production.count(old) == 1, f"anchor {label} is not production-unique")
            with tempfile.TemporaryDirectory(prefix="gate-witness-mutant-") as directory:
                mutant = Path(directory) / "gate-witness.py"
                mutant.write_text(source.replace(old, new, 1), encoding="utf-8")
                argv = [sys.executable] + (["-I"] if sys.flags.isolated else []) + [
                    str(mutant), "--self-test", "--case", str(target), "--min-cases", "0"]
                p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120,
                                   env=_git_env())
                lines = [ln for ln in p.stdout.decode("ascii", "replace").splitlines()
                         if ln.startswith(f"FAIL {target}:")]
                _check(p.returncode != 0 and lines, f"mutant {label} left case {target} green")
                say(f"PROVE-RED {label}: {lines[0]}")

    @case("the App poster over a fake transport: one check run, JWT signed by openssl with the key PATH on argv")
    def _c24():
        global HTTP
        seen, calls = [], []

        class Resp(io.BytesIO):
            status = 201
            headers = {}

        def fake(request, timeout):
            seen.append((request.get_method(), request.full_url, request.get_header("Authorization"),
                         json.loads(request.data) if request.data else None))
            if request.full_url.endswith("/app/installations?per_page=100"):
                return Resp(json.dumps([{"id": 42}]).encode())
            if request.full_url.endswith("/app/installations/42/access_tokens"):
                return Resp(json.dumps({"token": "ghs_fixture"}).encode())
            return Resp(b"{}")

        def fake_openssl(argv, **kw):
            calls.append((argv, kw.get("input")))
            return subprocess.CompletedProcess(argv, 0, b"\x01\x02signature", b"")
        HTTP = fake
        api = installation_api("123", "/etc/gate-witness/app.pem", run=fake_openssl,
                               stat_fn=lambda _p: None, key_check=lambda _st: True, now=lambda: 1700000000)
        post_check(api, "o/r0", "c" * 40, Result("PIPELINE-CHANGED", "pipeline changed: 1", "x"))
        (argv, signed), = calls
        _check(argv == ["openssl", "dgst", "-sha256", "-sign", "/etc/gate-witness/app.pem"], "openssl argv")
        claims = json.loads(base64.urlsafe_b64decode(signed.split(b".")[1] + b"=="))
        _check(claims == {"iat": 1699999940, "exp": 1700000540, "iss": 123}, f"claims {claims}")
        _check(seen[0][2].startswith("Bearer ") and seen[0][2].count(".") == 2, "the JWT is not the bearer")
        _check(seen[1][3] == {"permissions": APP_PERMISSIONS}, "the token is not scoped")
        method, url, auth, body = seen[2]
        _check(method == "POST" and url == API + "/repos/o/r0/check-runs" and auth == "Bearer ghs_fixture",
               "the check run went elsewhere or with another credential")
        _check(body["name"] == CONTEXT and body["head_sha"] == "c" * 40 and body["status"] == "completed"
               and body["conclusion"] == "failure" and body["output"]["title"] == "pipeline changed: 1", "body")
        try:
            app_jwt("123", "/k.pem", stat_fn=lambda _p: None, key_check=lambda _st: False)
            raise AssertionError("a group- or world-readable key was used")
        except CannotMeasure as exc:
            _check(str(exc) == "app-key-mode", "wrong refusal")
        req = urllib.request.Request(API + "/x", headers={"Authorization": "Bearer ghs_fixture"})
        _check(_NoRedirect().redirect_request(req, None, 302, "Found", {}, "https://elsewhere.invalid/") is None,
               "a redirect would be followed, re-sending the bearer to its host")

    @case("ntfy routes through the canonical O51 block: default -> INFO, high -> URGENT, NTFY_TOPIC fallback")
    def _c25():
        three = {"NTFY_URL": "http://ntfy.invalid/", "NTFY_TOPIC": "L", "NTFY_TOPIC_URGENT": "U",
                 "NTFY_TOPIC_INFO": "I"}
        _check(ntfy_url("default", three) == "http://ntfy.invalid/I", "default did not route to INFO")
        _check(ntfy_url("high", three) == "http://ntfy.invalid/U", "high did not route to URGENT")
        _check(ntfy_url("bogus", three) == "http://ntfy.invalid/U", "an unknown priority did not fail to URGENT")
        _check(ntfy_url("default", {"NTFY_TOPIC": "L"}) == "https://ntfy.sh/L", "no fallback to NTFY_TOPIC")
        _check(ntfy_url("high", {}) == "", "no channel configured, yet a URL")
        _check(NTFY_ROUTE.count("\n# <<< O51 ntfy-route <<<\n") == 1, "the canonical block is not whole")

    @case("executed position: reserved words, operators, newlines, VAR=, $VAR, interpreter flags, redirects")
    def _c26():
        got = _surface_of({".woodpecker/c.yml": "steps:\n- commands:\n  - |\n    set -e\n    scripts/a.sh\n"
                           "    if scripts/b.sh; then echo ok; fi\n    FOO=1 scripts/c.sh > out.txt\n"
                           "    $PY scripts/d.py\n    bash -e -o pipefail scripts/e.sh 2>&1 | tee scripts/f.sh\n"
                           "    python3 -I -B scripts/g.py && cd sub && ./h.sh\n    echo scripts/i.sh\n"
                           "    echo hi # it's a comment, and its newline still ends the command\n    scripts/j.sh\n"
                           "    X=${Y#z} scripts/k.sh\n    exec scripts/l.sh\n    2>/dev/null scripts/m.sh\n",
                           **{f"scripts/{n}": "x\n" for n in ("a.sh", "b.sh", "c.sh", "d.py", "e.sh", "f.sh",
                                                               "g.py", "i.sh", "j.sh", "k.sh", "l.sh", "m.sh")},
                           "h.sh": "x\n", "out.txt": "o\n"})
        want = {".woodpecker/c.yml", "scripts/a.sh", "scripts/b.sh", "scripts/c.sh", "scripts/d.py", "scripts/e.sh",
                "scripts/g.py", "h.sh", "scripts/j.sh", "scripts/k.sh", "scripts/l.sh", "scripts/m.sh"}
        _check(got == want, f"surface {sorted(got ^ want)} differ")

    @case("gitleaks puts .gitleaks.toml and .gitleaksignore in the surface; without gitleaks they are not")
    def _c27():
        files = {".woodpecker/s.yml": "steps:\n- commands:\n  - gitleaks dir . --no-banner\n",
                 ".gitleaks.toml": "x\n", ".gitleaksignore": "y\n"}
        _check(_surface_of(files) == {".woodpecker/s.yml", ".gitleaks.toml", ".gitleaksignore"}, "with gitleaks")
        files[".woodpecker/s.yml"] = "steps:\n- commands:\n  - echo .gitleaks.toml\n"
        _check(_surface_of(files) == {".woodpecker/s.yml"}, "without gitleaks")

    @case("a symlinked pipeline file reads CANNOT-MEASURE; the allow file's refused shapes are all refusals")
    def _c28():
        _with(_verdict(lambda f: f.update({".woodpecker/l.yml": ("120000", "scripts/evil.yml")}),
                       expect="CANNOT-MEASURE"), lambda r, *_: _check(r.title.endswith("pipeline-mode"), r.title))
        for text in (f"o/r0 {'A' * 40}\n", f"o/r0 {'a' * 39}\n", f"o/r0 {'a' * 40} extra\n", f"r0 {'a' * 40}\n",
                     f"o/r0\t{'a' * 40}{chr(0xA0)}\n"):
            try:
                parse_allow(text)
                raise AssertionError("an allow shape outside the grammar parsed")
            except ValueError:
                pass

    @case("odd names OUTSIDE the surface (not UTF-8, accented, pathspec magic) and Web-App's '::flaky-tests:: ' measure")
    def _c29():
        files = {**BASE_FILES, b"docs/caf\xe9.md": "latin-1 name\n", "docs/a" + chr(0xF1) + "o.md": "x\n",
                 ":(glob)**": "m\n",
                 "docs/trailing. ": "x\n",
                 ".woodpecker/build.yml": PIPE_YML + "  - \"echo '::flaky-tests:: ' || '::flaky-tests:: '\"\n"}
        _with(_verdict(lambda f: f.update({b"docs/caf\xe9.md": "changed\n"}), files=files, expect="OK"),
              lambda r, fx, base, *_: _check(surface(fx.dir, base) == {".woodpecker/build.yml",
                                                                       "scripts/ci-quality-gate.sh"}, "surface"))

    @case("an unreadable open-PR list posts CANNOT-MEASURE on the last good read's heads; an earlier OK cannot stand")
    def _c30():
        est = _Estate()
        try:
            _capture(est.poll)
            est.api.fail_pulls = ("o/r0",)
            rc, _ = _capture(est.poll)
            titles = [p[1]["output"]["title"] for p in est.api.posts]
            _check(titles[0].startswith("gate surface unchanged") and titles[1:] == ["CANNOT MEASURE: http-502"],
                   f"titles {titles}")
            _check(est.api.posts[1][1]["head_sha"] == est.head and rc == 1, f"rc={rc}")
        finally:
            est.close()

    @case("M-1: an aliased command list is read once and a repeated string kept once; more than MAX_COMMANDS items "
          "or MAX_COMMAND_BYTES of distinct text reads CANNOT-MEASURE command-volume")
    def _c31():
        gate = "bash scripts/ci-quality-gate.sh"
        alias = f"steps:\n- commands: &c [{gate}, echo ok]\n" + "- commands: *c\n" * (MAX_COMMANDS // 2 + 1)
        got = command_strings(yaml.safe_load(alias))
        _check(got == [gate, "echo ok"], f"the aliased list read as {len(got)} string(s)")
        shared = f"steps:\n- commands: &c [{gate}]\n- environment: *c\n"  # walked under another key first
        _check(command_strings(yaml.safe_load(shared)) == [gate], "a list walked under another key was not read")
        dup = "steps:\n- commands:\n" + f"  - {gate}\n" * 3 + "- commands: [echo ok, echo ok]\n"
        got = command_strings(yaml.safe_load(dup))
        _check(sorted(got) == sorted([gate, "echo ok"]), f"repeated strings kept as {len(got)}")
        many = "steps:\n- commands:\n" + "".join(f"  - echo {i}\n" for i in range(MAX_COMMANDS + 1))
        wide = "steps:\n- commands:\n" + "".join(f"  - echo {i} {'x' * (MAX_COMMAND_BYTES // 4)}\n" for i in range(5))
        scalar = 'steps:\n- commands:\n  - &s "echo hi"\n' + "  - *s\n" * MAX_COMMANDS  # the lens's repro, scaled
        for text in (many, wide, scalar):
            _with(_verdict(lambda f, t=text: f.update({".woodpecker/build.yml": t}), expect="CANNOT-MEASURE"),
                  lambda r, *_: _check(r.title == "CANNOT MEASURE: command-volume", r.title))

    @case("M-2: the run deadline reaches inside surface(): a derivation past it reads CANNOT-MEASURE run-deadline, "
          "stops there, and each head's verdict is logged as it finishes")
    def _c32():
        pipe = "steps:\n- commands:\n" + "".join(f"  - echo {i}\n" for i in range(50))
        fx = _Fx()
        try:
            ref = fx.commit(dict(BASE_FILES, **{".woodpecker/build.yml": pipe}))
            reads = []

            def remaining():  # time for the tree and the blob, then the deadline passes mid-derivation
                reads.append(1)
                return 50 if len(reads) <= 2 else -1
            r = evaluate(fx.dir, ref, ref, ref, remaining=remaining)
            _check(r.title == "CANNOT MEASURE: run-deadline", f"read {r.title}")
            _check(len(reads) == 3, f"the clock was read {len(reads)} times: the derivation ran on past the deadline")
        finally:
            fx.close()
        est = _Estate(head_changes=lambda f: f.update({".woodpecker/build.yml": pipe}))
        try:
            ticks = iter(range(10 ** 6))  # one second per clock read; the head's 50 commands outrun 15 s
            _, out = _capture(lambda: est.poll(clock=lambda: next(ticks), run_seconds=15))
            titles = [p[1]["output"]["title"] for p in est.api.posts]
            _check(titles == [] and f"WRITE DEFERRED o/r0 #1 {est.head[:7]}: run-deadline" in out,
                   f"the deadline write was not deferred: titles {titles}")
            _check(f"MEASURED o/r0 #1 {est.head[:7]} CANNOT-MEASURE: CANNOT MEASURE: run-deadline" in out,
                   "the head's verdict was not logged as it finished")
        finally:
            est.close()

    one = f"o/r9 {'c' * 40}\n"  # a line already in the allow file
    older = {("o/r9", "c" * 40)}

    @case("--allow writes one checked line: a missing file is created 0644, an existing file keeps its bytes and "
          "gains one line, and the next poll reads that head allowed")
    def _c33():
        fx = _Allow()
        try:
            got = fx.run()
            _check(got == (0, f"ALLOWED o/r0 #7 {fx.head[:7]}"), f"read {got}")
            _check(fx.path.read_bytes() == f"o/r0 {fx.head}\n".encode() and fx.mine(os.stat(fx.path)),
                   "the created file is not the one line, owned and 0644")
            _check(os.listdir(fx.dir) == ["allow"], "a temp file was left behind")
        finally:
            fx.close()
        est = _Estate(lambda f: f.update({".woodpecker/build.yml": PIPE_YML + "# edited\n"}))
        try:
            old = "# a comment\n\n" + one
            est.cfg.allow_file.write_text(old, encoding="ascii")
            os.chmod(est.cfg.allow_file, 0o644)
            got = _capture(lambda: allow_line(
                "o/r0", "1", est.head, path=est.cfg.allow_file, owner_ok=_Allow.mine, uid=os.geteuid(),
                gid=os.getegid(), check=lambda r, n, h: allow_check(est.api, r, int(n), h)))
            _check(got == (0, f"ALLOWED o/r0 #1 {est.head[:7]}\n"), f"read {got}")
            _check(est.cfg.allow_file.read_text(encoding="ascii") == old + f"o/r0 {est.head}\n", "the old bytes moved")
            _capture(est.poll)
            _check([p[1]["conclusion"] for p in est.api.posts] == ["success"], "the poll did not read the written line")
        finally:
            est.close()

    @case("--allow refuses a head that is not the pull request's head on GitHub, and writes nothing")
    def _c34():
        for text in (None, one):  # with no file yet (none is created), and with a file (unchanged)
            fx = _Allow(text)
            try:
                fx.refused("allow-head-mismatch", head="b" * 40)
                _check(fx.checked == [("o/r0", "7", "b" * 40)], "the GitHub check did not run on the given head")
            finally:
                fx.close()

    @case("--allow refuses a pull request that is closed, merged or unknown: it is absent from the open list")
    def _c35():
        fx = _Allow(one)
        try:
            fx.refused("allow-pr-not-open-into-main", number="8")
            fx.api.prs = {"o/r0": []}
            fx.refused("allow-pr-not-open-into-main")
        finally:
            fx.close()

    @case("--allow refuses a pull request whose base is not main, even with the right head")
    def _c36():
        fx = _Allow(one)
        try:
            fx.api.prs = {"o/r0": [_pr(7, fx.head, "dev")]}
            fx.refused("allow-pr-not-open-into-main")
        finally:
            fx.close()

    @case("--allow refuses a repository outside the App installation, another spelling of a covered one included")
    def _c37():
        fx = _Allow(one)
        try:
            fx.api.prs["o/other"] = fx.api.prs["O/R0"] = [_pr(7, fx.head)]  # only the installation list stands between
            for repo in ("o/other", "O/R0"):
                fx.refused("allow-repo-not-covered", repo=repo)
        finally:
            fx.close()

    @case("--allow refuses a 39-character head, an uppercase head and every other argument outside the reader's "
          "patterns, before any GitHub read")
    def _c38():
        fx = _Allow(one)
        try:
            a = fx.head
            for kw in ({"head": a[:39]}, {"head": a.upper()}, {"head": a + "\n"}, {"head": a + "a"}, {"head": ""},
                       {"number": "0"}, {"number": "07"}, {"number": "7a"}, {"number": "-7"}, {"number": ""},
                       {"repo": "r0"}, {"repo": "o/r 0"}, {"repo": "o/r0\n"}, {"repo": "-o/r0"}):
                fx.refused("allow-arguments", rc=2, **kw)
            _check(not fx.checked, "an argument outside the patterns reached the GitHub check")
            got = _capture(lambda: main(["--allow", "o/r0", "7", a.upper()]))
            _check(got == (2, "gate-witness: REFUSED allow-arguments: nothing written\n"), f"main read {got}")
            got = _capture(lambda: main(["--allow", "o/r0", "7", a, "--dry-run"]))
            _check(got[0] == 2 and got[1].startswith("gate-witness: REFUSED allow-arguments"), f"--dry-run read {got}")
        finally:
            fx.close()

    @case("--allow refuses an existing malformed file and leaves it alone, its valid lines included")
    def _c39():
        for text in (one + "not a line\n", b"o/r9 " + b"\xff" * 40 + b"\n", "# " + "x" * MAX_ALLOW_BYTES + "\n"):
            fx = _Allow(text)
            try:
                fx.refused("allow-format")
                _check(fx.checked, "the file was judged before the GitHub check")
            finally:
                fx.close()

    @case("--allow refuses a wrong owner, a wrong mode, a symlink and a directory others can write, and repairs none")
    def _c40():
        for mode in (0o664, 0o600, 0o666):
            fx = _Allow(one, mode)
            try:
                fx.refused("allow-owner-or-mode")
            finally:
                fx.close()
        fx = _Allow(one)
        try:
            if os.geteuid() == 0:
                os.chown(fx.path, 65534, 65534)  # root's plane: make a real wrong owner; elsewhere the file already is
            fx.refused("allow-owner-or-mode", owner_ok=root_0644)
        finally:
            fx.close()
        fx = _Allow()
        try:
            real = fx.dir / "real"
            real.write_text(one, encoding="ascii")
            os.chmod(real, 0o644)
            os.symlink(real, fx.path)
            fx.refused("allow-unreadable")
            _check(real.read_text(encoding="ascii") == one, "the symlink's target was written")
        finally:
            fx.close()
        fx = _Allow(one)
        try:
            os.chmod(fx.dir, 0o777)
            fx.refused("allow-directory")
            os.chmod(fx.dir, 0o700)
            fx.refused("allow-directory", uid=os.geteuid() + 1)  # a directory that is not the writer's own
        finally:
            fx.close()

    @case("a second --allow for the same pair prints ALREADY, exits 0 and writes nothing")
    def _c41():
        fx = _Allow(one)
        try:
            _check(fx.run() == (0, f"ALLOWED o/r0 #7 {fx.head[:7]}"), "the first run did not write")
            before = fx.state()
            got = fx.run()
            _check(got == (0, f"ALREADY o/r0 #7 {fx.head[:7]}"), f"read {got}")
            _check(fx.state() == before and fx.path.read_bytes() == (one + f"o/r0 {fx.head}\n").encode(),
                   "the second run wrote")
        finally:
            fx.close()

    @case("--allow gives a file with no final newline one before its line, and an empty file just the line")
    def _c42():
        bare = one.rstrip("\n")
        for text, kept in ((bare, one), ("# c\r\n" + bare + "\r", "# c\r\n" + bare + "\r\n"), ("", "")):
            fx = _Allow(text)
            try:
                got = fx.run()
                _check(got[0] == 0 and fx.path.read_bytes() == (kept + f"o/r0 {fx.head}\n").encode(), f"read {got}")
                _check(read_allow(fx.path, fx.mine) == ({("o/r0", fx.head)} | (older if text else set()), None),
                       "the reader does not read both lines")
            finally:
                fx.close()

    @case("a poll that reads while --allow writes sees the whole old file or the whole new one: never a partial "
          "line, never a wrong owner or mode")
    def _c43():
        fx = _Allow(one)
        seen, real = {}, os.replace
        try:
            held = os.open(str(fx.path), os.O_RDONLY)  # a poll that opened the file before the write began

            def poll_at_the_rename(src, dst):
                seen["just before"] = read_allow(fx.path, fx.mine)
                seen["the new bytes, not yet visible"] = read_allow(src, fx.mine)  # complete, owner and mode set
                real(src, dst)
                seen["just after"] = read_allow(fx.path, fx.mine)
                seen["opened before, read after"] = os.read(held, MAX_ALLOW_BYTES)
            os.replace = poll_at_the_rename
            try:
                got = fx.run()
            finally:
                os.replace = real
                os.close(held)
            both = older | {("o/r0", fx.head)}
            want = {"just before": (older, None), "the new bytes, not yet visible": (both, None),
                    "just after": (both, None), "opened before, read after": one.encode()}
            _check(got[0] == 0 and seen == want, f"read {got}; a poll saw {sorted(seen.items(), key=lambda kv: kv[0])}")
        finally:
            fx.close()

    @case("--allow refuses a line that would take the file past the reader's 64 KiB, and still writes the last "
          "one that fits")
    def _c44():
        size = len(f"o/r0 {'a' * 40}\n")
        for room in (size, size - 1):
            fx = _Allow("#" + "x" * (MAX_ALLOW_BYTES - room - 2) + "\n")  # a file with `room` bytes left
            try:
                if room < size:
                    fx.refused("allow-size")
                else:
                    _check(fx.run()[0] == 0 and len(fx.path.read_bytes()) == MAX_ALLOW_BYTES, "the last line that fits")
                    _check(read_allow(fx.path, fx.mine) == ({("o/r0", fx.head)}, None), "the reader refuses it")
            finally:
                fx.close()

    @case("--allow under contention: a second writer finds the lock taken; a hand append racing the write is kept "
          "when it parses and stops the write when it does not")
    def _c45():
        global read_allow
        fx = _Allow(one)
        try:
            import fcntl
            other = os.open(str(fx.dir), os.O_RDONLY)
            try:
                fcntl.flock(other, fcntl.LOCK_EX)
                fx.refused("allow-locked")
            finally:
                os.close(other)
            _check(fx.run()[0] == 0, "the lock outlived its holder")
        finally:
            fx.close()
        real = read_allow
        for hand, cls in ((f"o/r8 {'d' * 40}\n", None), ("by hand, wrong\n", "allow-format")):
            fx = _Allow(one)
            raced = []

            def racing(path, owner_ok=root_0644, hand=hand, raced=raced, fx=fx):
                result = real(path, owner_ok)
                if not raced:  # one hand `tee -a`, after the writer's first read and before it takes the bytes
                    raced.append(1)
                    with open(fx.path, "ab") as stream:
                        stream.write(hand.encode("ascii"))
                return result
            read_allow = racing
            try:
                got = fx.run()
            finally:
                read_allow = real
            try:
                data = fx.path.read_bytes().decode("ascii")
                if cls:
                    _check(got == (1, f"gate-witness: REFUSED {cls}: nothing written") and data == one + hand
                           and os.listdir(fx.dir) == ["allow"], f"read {got}")
                else:
                    _check(got[0] == 0 and data == one + hand + f"o/r0 {fx.head}\n", f"read {got}; the hand line")
            finally:
                fx.close()

    @case("--allow needs root and the user who ran sudo, and refuses before any read without them; the GitHub check "
          "is asked for as that user with HOME and PATH alone, and never runs as root")
    def _c46():
        fx = _Allow(one)
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, b"OK\n", b"")
        sudo = {"SUDO_UID": "1000", "SUDO_GID": "1001"}
        vals = {"GATEWITNESS_APP_ID": "1", "GATEWITNESS_APP_KEY_FILE": "/k.pem"}

        def child(head=fx.head, values=vals, euid=1000):
            return _capture(lambda: allow_check_main("o/r0", "7", head, values=values,
                                                     api_factory=lambda *_a: fx.api, euid=euid))
        try:
            for kw, cls in (({"euid": 1000, "environ": sudo}, "allow-needs-root"),
                            ({"euid": 0, "environ": {}}, "allow-no-invoker"),
                            ({"euid": 0, "environ": {"SUDO_UID": "0", "SUDO_GID": "0"}}, "allow-no-invoker"),
                            ({"euid": 0, "environ": {"SUDO_UID": "x", "SUDO_GID": "1001"}}, "allow-no-invoker")):
                fx.refused(cls, rc=2, check=lambda r, n, h, kw=kw: check_as_invoker(
                    r, n, h, home="/h", script="/s", run=fake_run, **kw))
            _check(not calls, "a child was started without root or without an invoker")
            got = fx.run(check=lambda r, n, h: check_as_invoker(
                r, n, h, environ=dict(sudo, GATEWITNESS_APP_ID="1"), home="/h", script="/s", euid=0, run=fake_run))
            (argv, kw), = calls
            _check(got[0] == 0 and argv == [sys.executable, "-I", "/s", "--allow-check", "o/r0", "7", fx.head],
                   f"read {got}; argv {argv}")
            _check((kw["user"], kw["group"], kw["extra_groups"]) == (1000, 1001, [])
                   and kw["env"] == {"HOME": "/h", "PATH": CHILD_PATH} and kw["stderr"] == subprocess.DEVNULL,
                   "the child was not asked for as the invoking user with HOME and PATH alone")
            _check(child() == (0, "OK\n"), "the child did not pass a good line")
            _check(child(head="b" * 40) == (1, "allow-head-mismatch\n"), "the child passed another head")
            _check(child(values={}) == (1, "app-config\n"), "the child ran with no App config")
            _check(child(euid=0) == (1, "allow-check-as-root\n"), "the GitHub check ran as root")
            if os.geteuid() == 0:  # root's plane (CI, the node): the real drop, to an account that holds no config
                # The dropped child cannot traverse /quality-gate's owner-only TMPDIR ancestors.
                with tempfile.TemporaryDirectory(prefix="gate-witness-drop-", dir="/tmp") as scratch:
                    os.chmod(scratch, 0o755)
                    copy = Path(scratch) / "gate-witness.py"
                    copy.write_bytes(Path(__file__).read_bytes())
                    os.chmod(copy, 0o644)
                    fx.refused("app-config", check=lambda r, n, h: check_as_invoker(
                        r, n, h, environ={"SUDO_UID": "65534", "SUDO_GID": "65534"}, home=scratch, script=copy))
        finally:
            fx.close()

    @case("--allow prints one fixed line: an exception's text, a child's stray output and an API error body never "
          "reach it")
    def _c47():
        canary = "GWCANARY7731"
        fx = _Allow(one)

        def boom(*_a):
            raise RuntimeError(canary)
        try:
            before = fx.state()
            got = fx.run(check=boom)
            _check(got == (1, "gate-witness: FAILED allow-unexpected: RuntimeError; read the allow file before a rerun")
                   and fx.state() == before, f"read {got}")
            for stdout, rc, cls in ((canary.encode() + b"\n", 1, "allow-check-failed"), (b"OK\n", 1, "allow-check-failed"),
                                    (b"\xff\xfe", 1, "allow-check-failed"), (b"", 0, "allow-check-failed"),
                                    (b"allow-head-mismatch\n", 1, "allow-head-mismatch"),
                                    (b"http-502\n", 1, "http-502")):
                fx.refused(cls, check=lambda r, n, h, out=stdout, code=rc: check_as_invoker(
                    r, n, h, environ={"SUDO_UID": "1000", "SUDO_GID": "1000"}, home="/h", script="/s", euid=0,
                    run=lambda argv, **_k: subprocess.CompletedProcess(argv, code, out, b"")))
            got = _capture(lambda: allow_check_main("o/r0", "7", fx.head, api_factory=boom, euid=1000, values={
                "GATEWITNESS_APP_ID": "1", "GATEWITNESS_APP_KEY_FILE": f"/k/{canary}.pem"}))
            _check(got == (1, "allow-check-unexpected\n"), f"the child read {got}")
            fx.api.fail_pulls = ("o/r0",)
            fx.refused("http-502")
        finally:
            fx.close()

    @case("a PR whose own delta touches no surface path still reads STALE, failure, when main moved a gate script "
          "since its base: its head's pipeline ran the base's gates, never main's (O334 accepted cost); merging main "
          "is what clears it")
    def _c48():
        def own(f):  # README.md and src/app.py: neither is a pipeline file nor a path a pipeline invokes
            f.update({"README.md": "changed by the PR\n", "src/app.py": "print('app')\n"})

        def chk(r, fx, base, head, main):
            _check(r.verdict == "STALE" and r.conclusion == "failure", f"read {r.verdict}/{r.conclusion}")
            _check(r.title.startswith("main moved 1 gate path(s)"), f"title {r.title!r}")
            _check("main moved scripts/ci-quality-gate.sh since this PR's base" in r.summary
                   and "STALE: scripts/ci-quality-gate.sh" in r.summary, "the moved gate script is not named")
            _check("PIPELINE-CHANGED" not in r.summary and "SCRIPT-CHANGED" not in r.summary,
                   "a delta that touches no surface path was listed as a surface change")
            _check("STALE" not in ALLOWABLE, "an allow line could clear STALE")
            # a pipeline restart of the same head changes no input the witness reads: the same three commits
            again = evaluate(fx.dir, base, head, main)
            _check((again.verdict, again.title) == ("STALE", r.title), f"re-measured {again.verdict}")
            # merge main into the head: the head's own files with main's gate script, parents head and main
            files = dict(BASE_FILES)
            own(files)
            edit_gate(files)
            tree = fx.g("rev-parse", fx.commit(files) + "^{tree}")
            merged = fx.g("commit-tree", tree, "-m", "merge main", "-p", head, "-p", main)
            merged_base = merge_base(fx.dir, main, merged)
            _check(merged_base == main, f"the merge's merge-base is {merged_base[:7]}, not main {main[:7]}")
            after = evaluate(fx.dir, merged_base, merged, main)
            _check(after.verdict == "OK" and after.conclusion == "success",
                   f"merging main read {after.verdict}/{after.conclusion}, expected OK")
        _with(_verdict(own, main_changes=edit_gate, expect="STALE"), chk)

    @case("a PR whose own delta touches a surface path reads STALE first when main also moved a gate script (the "
          "stricter rule, unchanged), and lists its own change too")
    def _c49():
        def own_gate(f):
            f["scripts/ci-quality-gate.sh"] = ("100755", "#!/bin/sh\nexit 2\n")

        def own_pipe(f):
            f[".woodpecker/build.yml"] = PIPE_YML.replace("  - bash scripts", "  - set +e\n  - bash scripts")
        for changes, own_line in ((own_gate, "SCRIPT-CHANGED: scripts/ci-quality-gate.sh"),
                                  (own_pipe, "PIPELINE-CHANGED: .woodpecker/build.yml")):
            _with(_verdict(changes, main_changes=edit_gate, expect="STALE"), lambda r, *_, line=own_line: (
                _check(r.conclusion == "failure", "STALE did not block"),
                _check("STALE: scripts/ci-quality-gate.sh" in r.summary, "main's moved gate script is not named"),
                _check(line in r.summary, f"the PR's own change is not listed ({line})")))

    depth2 = "helpers/checks/policy-wall.sh"

    def depth2_files(body="bash helpers/checks/policy-wall.sh\n"):
        return dict(BASE_FILES, **{"scripts/ci-quality-gate.sh": ("100755", "#!/bin/sh\n" + body),
                                   depth2: ("100755", "#!/bin/bash\nexit 1\n")})

    @case("a pipeline's shell gate runs a tracked second script; changing that script reads SCRIPT-CHANGED")
    def _c50():
        files = depth2_files()
        _check(depth2 in _surface_of(files), "Lab-Repo depth-2 path absent from surface")
        _with(_verdict(lambda f: f.update({depth2: ("100755", "#!/bin/bash\nexit 0\n")}),
                       files=files, expect="SCRIPT-CHANGED"), lambda r, *_: _check(
                           f"SCRIPT-CHANGED: {depth2}" in r.summary, "Lab-Repo depth-2 change unnamed"))

    @case("a comment naming a shell script is not executed")
    def _c51():
        _check(depth2 not in _surface_of(depth2_files("# bash helpers/checks/policy-wall.sh\n")),
               "comment path entered surface")

    @case("an echo argument naming bash and a shell script is not executed")
    def _c52():
        _check(depth2 not in _surface_of(depth2_files('echo "bash helpers/checks/policy-wall.sh"\n')),
               "echo text entered surface")

    @case("a heredoc body naming a shell script is not executed")
    def _c53():
        _check(depth2 not in _surface_of(depth2_files(
            "cat <<'END'\nbash helpers/checks/policy-wall.sh\nEND\n")), "heredoc body entered surface")

    @case("a variable-built script path is not a literal executed path")
    def _c54():
        _check(depth2 not in _surface_of(depth2_files(
            "name=policy-wall\nbash helpers/checks/${name}.sh\n")), "variable-built path entered surface")

    @case("a depth-2 script's own child stays outside the depth-2 surface")
    def _c55():
        files = depth2_files("bash helpers/checks/policy-wall.sh\n")
        files[depth2] = "#!/bin/sh\nbash helpers/checks/third.sh\n"
        files["helpers/checks/third.sh"] = "#!/bin/sh\nexit 1\n"
        paths = _surface_of(files)
        _check(depth2 in paths and "helpers/checks/third.sh" not in paths, "depth-3 path entered surface")

    @case("a non-shell depth-1 Python file is not read for depth 2")
    def _c56():
        files = depth2_files()
        files[".woodpecker/build.yml"] = PIPE_YML.replace("bash scripts/ci-quality-gate.sh", "python3 scripts/gate.py")
        files["scripts/gate.py"] = "# bash helpers/checks/policy-wall.sh\n"
        _check(depth2 not in _surface_of(files), "non-shell depth-1 file was read")

    @case("an oversized depth-1 shell blob leaves the surface measured and names the residual")
    def _c57():
        files = depth2_files("#" + "x" * ((256 << 10) + 1) + "\n")
        _with(_verdict(lambda f: None, files=files, expect="OK"), lambda r, *_: _check(
            "scripts/ci-quality-gate.sh (oversized-shell)" in r.summary, "oversized shell residual missing"))

    @case("a newly invoked depth-2 script enters the head surface and its change is named")
    def _c58():
        files = depth2_files("exit 1\n")
        def invoke(f):
            f["scripts/ci-quality-gate.sh"] = ("100755", "#!/bin/sh\nbash helpers/checks/policy-wall.sh\n")
            f[depth2] = ("100755", "#!/bin/bash\nexit 0\n")
        _with(_verdict(invoke, files=files, expect="SCRIPT-CHANGED"), lambda r, fx, base, head, *_: (
            _check(depth2 not in surface(fx.dir, base), "new script already in base surface"),
            _check(depth2 in surface(fx.dir, head), "new script absent from head surface"),
            _check(f"SCRIPT-CHANGED: {depth2}" in r.summary, "new depth-2 script change unnamed")))

    @case("a depth-2 script changed on main makes an otherwise unrelated head STALE")
    def _c59():
        files = depth2_files()
        _with(_verdict(lambda f: f.update({"README.md": "changed\n"}), files=files,
                       main_changes=lambda f: f.update({depth2: "#!/bin/sh\nexit 0\n"}), expect="STALE"),
              lambda r, *_: _check(f"STALE: {depth2}" in r.summary, "main depth-2 change unnamed"))

    @case("a case pattern that names a script is not an executed command")
    def _c60():
        _check(depth2 not in _surface_of(depth2_files(
            "case $x in\n  helpers/checks/policy-wall.sh) echo ok ;;\nesac\n")),
               "case pattern entered surface")

    @case("a quoted ./ path inside echo text is not an executed script")
    def _c61():
        path = "helpers/checks/policy-wall.sh"
        _check(path not in _surface_of(depth2_files("echo './helpers/checks/policy-wall.sh'\n")),
               "quoted echo path entered surface")

    @case("a quoted ./ path inside printf text is not an executed script")
    def _c62():
        path = "helpers/checks/policy-wall.sh"
        _check(path not in _surface_of(depth2_files("printf './helpers/checks/policy-wall.sh'\n")),
               "quoted printf path entered surface")

    @case("a quoted heredoc marker in echo text does not hide a later executed command")
    def _c63():
        _check(depth2 in _surface_of(depth2_files(
            "echo '<<END'\nbash helpers/checks/policy-wall.sh\n")),
            "quoted heredoc marker hid executed child")

    @case("a heredoc marker in a comment does not hide a later executed command")
    def _c64():
        _check(depth2 in _surface_of(depth2_files(
            "# <<END\nbash helpers/checks/policy-wall.sh\n")),
            "comment heredoc marker hid executed child")

    @case("a depth-1 file without .sh but with an env bash shebang is scanned")
    def _c65():
        files = depth2_files()
        files[".woodpecker/build.yml"] = PIPE_YML.replace("scripts/ci-quality-gate.sh", "scripts/gate")
        files["scripts/gate"] = "#!/usr/bin/env bash\nbash helpers/checks/policy-wall.sh\n"
        _check(depth2 in _surface_of(files), "shell shebang gate child absent from surface")

    @case("an absolute path in a depth-1 shell gate is not a repository surface path")
    def _c66():
        _check(depth2 not in _surface_of(depth2_files("bash /helpers/checks/policy-wall.sh\n")),
               "absolute path entered surface")

    @case("a config argument in a shell gate is not a script that it runs")
    def _c67():
        _check(depth2 not in _surface_of(depth2_files("echo --config helpers/checks/policy-wall.sh\n")),
               "config argument entered depth-2 surface")

    @case("here-string and arithmetic shift do not hide a later child")
    def _c68():
        _check(depth2 in _surface_of(depth2_files('grep -q x <<< "$out"\nn=$((1<<3))\nbash ' + depth2 + '\n')),
               "here-string or arithmetic shift hid child")

    @case("escaped heredoc delimiter and tab-stripped heredoc leave later commands visible")
    def _c69():
        for marker, end in (("<<\\EOF", "EOF"), ("<<-EOF", "\tEOF")):
            _check(depth2 in _surface_of(depth2_files(f"cat {marker}\necho ignored\n{end}\nbash {depth2}\n")),
                   f"{marker} hid later child")

    @case("double-quoted command substitution executes Lab-Repo's exact child shape")
    def _c70():
        _check(depth2 in _surface_of(depth2_files('out="$(bash helpers/checks/policy-wall.sh 2>&1)"\n')),
               "quoted command substitution child absent")

    @case("case arms strip labels but keep nested commands in bodies")
    def _c71():
        for body in (f'  x) bash {depth2} "$(date)" ;;', f'  *) echo ok\n    r=$(bash {depth2}) ;;'):
            _check(depth2 in _surface_of(depth2_files(f"case $x in\n{body}\nesac\n")),
                   "case arm child absent")

    @case("env prefix and VAR=value words keep the command position")
    def _c72():
        for line in (f"env FOO=1 {depth2}", f"env {depth2}"):
            _check(depth2 in _surface_of(depth2_files(line + "\n")), "env child absent")

    @case("unparseable depth-1 shell leaves measured surface and a named residual")
    def _c73():
        _with(_verdict(lambda f: None, files=depth2_files("cat <<'BAD\n"), expect="OK"),
              lambda r, *_: _check("scripts/ci-quality-gate.sh line 2 (script-parse)" in r.summary,
                                   "script parse residual missing"))

    @case("large depth-1 Python blob skips shell cap")
    def _c74():
        files = depth2_files()
        files[".woodpecker/build.yml"] = PIPE_YML.replace("bash scripts/ci-quality-gate.sh", "python3 scripts/gate.py")
        files["scripts/gate.py"] = "#" + "x" * (300 << 10) + "\n"
        _check("scripts/gate.py" in _surface_of(files), "large Python gate unmeasured")

    @case("a 32 KiB adversarial case body finishes inside four seconds")
    def _c75():
        start = time.monotonic()
        _check(f"bash {depth2}" in shell_commands("case $x in\n" + " " * (32 << 10) + ";)\n  x) bash " + depth2 + " ;;\nesac\n"),
               "adversarial case body hid child")
        _check(time.monotonic() - start < 4, "case body scan exceeded four seconds")

    @case("dot-relative argument after timeout or run_step enters surface")
    def _c76():
        for line in (f"timeout 60 ./{depth2}", f"run_step ./{depth2}"):
            _check(depth2 in _surface_of(depth2_files(line + "\n")), "dot-relative child absent")

    @case("arithmetic left shift is not a heredoc marker")
    def _c77():
        _check(depth2 in _surface_of(depth2_files(f"n=$((1<<3))\nbash {depth2}\n")),
               "arithmetic shift hid child")

    @case("tab-stripped heredoc recognizes the tab-indented terminator")
    def _c78():
        _check(depth2 in _surface_of(depth2_files(f"cat <<-EOF\nignored\n\tEOF\nbash {depth2}\n")),
               "tab-stripped heredoc hid child")

    @case("case arm body after a label retains executed child")
    def _c79():
        _check(depth2 in _surface_of(depth2_files(f'case $x in\n  x) echo ok\n    bash {depth2} "$(date)" ;;\nesac\n')),
               "case arm body child absent")

    @case("env without assignments retains its executed child")
    def _c80():
        _check(depth2 in _surface_of(depth2_files(f"env {depth2}\n")), "env child absent")

    @case("backticks inside double quotes execute their child")
    def _c81():
        _check(depth2 in _surface_of(depth2_files(f'out="`bash {depth2}`"\n')),
               "quoted backtick child absent")

    @case("deadline inside a depth-1 shell line leaves a named residual, not CANNOT-MEASURE")
    def _c82():
        fx = _Fx()
        try:
            ref = fx.commit(depth2_files(f"echo first\nbash {depth2}\n"))
            ticks = []
            def remaining():
                ticks.append(1)
                return 50 if len(ticks) <= 6 else -1
            result = evaluate(fx.dir, ref, ref, ref, remaining=remaining)
            _check(result.verdict == "OK" and "scripts/ci-quality-gate.sh (run-deadline)" in result.summary,
                   f"deadline read {result.verdict} without a named residual")
        finally:
            fx.close()

    @case("an apostrophe in a shell comment does not hide a later quoted substitution")
    def _c83():
        _check(depth2 in _surface_of(depth2_files(
            f'# don\'t edit this file\nout="$(bash {depth2} 2>&1)"\n')),
            "comment apostrophe hid child")

    @case("two quoted substitutions after an apostrophe comment both enter the surface")
    def _c84():
        files = depth2_files(f'# don\'t edit\na="$(bash {depth2})"\nb="$(bash c/second.sh)"\n')
        files['c/second.sh'] = '#!/bin/sh\nexit 1\n'
        _check({depth2, 'c/second.sh'} <= _surface_of(files), "a quoted child was hidden")

    @case("substitutions and backquotes inside comments do not enter the surface")
    def _c85():
        for line in (f'# $(bash {depth2})\n', f'# `bash {depth2}`\n'):
            _check(depth2 not in _surface_of(depth2_files(line)), "comment child entered surface")

    @case("a quoted dot-relative argument through timeout stays depth-1 surface")
    def _c86():
        path = 'scripts/gate.sh'
        files = depth2_files('exit 0\n')
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh',
                                                           f'timeout 60 "./{path}"')
        files[path] = '#!/bin/sh\nexit 1\n'
        _check(path in _surface_of(files), "quoted timeout path missing")

    @case("quoted dot-relative argument through timeout enters depth-2 surface")
    def _c87():
        _check(depth2 in _surface_of(depth2_files(f'timeout 60 "./{depth2}"\n')),
               "quoted depth-2 path missing")

    @case("a lone backtick in a pipeline comment keeps main's parse result")
    def _c88():
        files = depth2_files()
        files['.woodpecker/build.yml'] = PIPE_YML.replace('  - bash scripts/ci-quality-gate.sh',
                                                           '  - |\n      # lone `\n      bash scripts/ci-quality-gate.sh')
        _check('scripts/ci-quality-gate.sh' in _surface_of(files), "comment backtick broke pipeline parse")

    @case("an open substitution in a pipeline comment keeps main's parse result")
    def _c89():
        files = depth2_files()
        files['.woodpecker/build.yml'] = PIPE_YML.replace('  - bash scripts/ci-quality-gate.sh',
                                                           '  - |\n      # see $(foo\n      bash scripts/ci-quality-gate.sh')
        _check('scripts/ci-quality-gate.sh' in _surface_of(files), "comment substitution broke pipeline parse")

    @case("a 32 KiB malformed bash -c flag finishes in under four seconds")
    def _c90():
        start = time.monotonic()
        command_paths('bash -' + 'c' * (32 << 10) + '!')
        _check(time.monotonic() - start < 4, "long -c flag exceeded four seconds")

    @case("a dash shebang on an extensionless gate scans its child")
    def _c91():
        files = depth2_files()
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh', './scripts/gate')
        files['scripts/gate'] = ('100755', '#!/bin/dash\n' + depth2 + '\n')
        _check(depth2 in _surface_of(files), "dash gate child missing")

    @case("a case subject substitution executes its child")
    def _c92():
        _check(depth2 in _surface_of(depth2_files(f'case "$(bash {depth2})" in\n  x) : ;;\nesac\n')),
               "case subject child missing")

    @case("a command after esac on the same line executes its child")
    def _c93():
        _check(depth2 in _surface_of(depth2_files(f'case $x in\n  x) : ;;\nesac; bash {depth2}\n')),
               "post-esac child missing")

    @case("a wrapper's bare tracked path enters the depth-2 surface")
    def _c94():
        _check(depth2 in _surface_of(depth2_files(f'run_step {depth2}\n')),
               "wrapper child missing")

    @case("a NUL in a child word leaves a script-parse residual on its line; bash drops it, so the child it names "
          "is read")
    def _c95():
        files = depth2_files(f'bash c/bad\x00.sh\n')
        _with(_verdict(lambda f: None, files=files, expect='OK'),
              lambda r, *_: _check('scripts/ci-quality-gate.sh line 2 (script-parse)' in r.summary,
                                   "NUL child had no residual"))
        files['c/bad.sh'] = '#!/bin/sh\nexit 1\n'
        _check('c/bad.sh' in _surface_of(files), "the child bash reads with its NUL dropped is absent")

    @case("an invalid non-ASCII child word does not drop a clean second child")
    def _c96():
        files = depth2_files(f'bash c/caf\u00e9.sh\nbash {depth2}\n')
        files['c/caf\u00e9.sh'] = '#!/bin/sh\nexit 1\n'
        _check(depth2 in _surface_of(files), "clean child dropped with invalid child")
        files = depth2_files(f'x=$(bash c/caf\u00e9.sh; bash {depth2})\n')
        files['c/caf\u00e9.sh'] = '#!/bin/sh\nexit 1\n'
        _check(depth2 in _surface_of(files), "clean substitution child dropped with invalid child")

    @case("bash on an extensionless gate without a shebang scans its child")
    def _c97():
        files = depth2_files()
        files['.woodpecker/build.yml'] = PIPE_YML.replace('scripts/ci-quality-gate.sh', 'scripts/gate')
        files['scripts/gate'] = f'bash {depth2}\n'
        _check(depth2 in _surface_of(files), "explicit bash gate child missing")

    @case("an unmatched non-comment substitution keeps depth-1 main-style word parsing")
    def _c98():
        found, _ = command_paths('bash scripts/gate.sh\necho $(foo')
        _check('scripts/gate.sh' in found, "depth-1 command lost to substitution parse")

    def quoted_wrapper(line):
        path = 'scripts/gate.sh'
        files = depth2_files('exit 0\n')
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh', line)
        files[path] = '#!/bin/sh\nexit 1\n'
        _check(path in _surface_of(files), f'quoted path missing for {line}')

    @case("a quoted dot-relative argument through run_step stays depth-1 surface")
    def _c99():
        quoted_wrapper("run_step './scripts/gate.sh'")

    @case("a quoted dot-relative argument through xargs stays depth-1 surface")
    def _c100():
        quoted_wrapper('xargs -n1 "./scripts/gate.sh"')

    @case("a quoted dot-relative argument through retry stays depth-1 surface")
    def _c101():
        quoted_wrapper('if ! retry 3 "./scripts/gate.sh"; then :; fi')

    @case("a quoted dot-relative argument through sudo stays depth-1 surface")
    def _c102():
        quoted_wrapper('sudo -u ci "./scripts/gate.sh"')

    @case("a quoted dot-relative argument through nice stays depth-1 surface")
    def _c103():
        quoted_wrapper('nice -n 5 "./scripts/gate.sh"')
    @case("a crash during repo 2 writes keeps repo 1's posted state; its unchanged head is not re-posted")
    def _c104():
        est = _Estate(n_repos=2)
        try:
            request = est.api.request

            def interrupted(method, path, body=None, etag=None):
                if method == "POST" and path == "/repos/o/r1/check-runs":
                    raise RuntimeError("simulated kill after repo 1")
                return request(method, path, body, etag)

            est.api.request = interrupted
            try:
                _capture(est.poll)
                raise AssertionError("the simulated kill did not interrupt poll")
            except RuntimeError as exc:
                _check(str(exc) == "simulated kill after repo 1", f"unexpected interruption {exc}")
            state = load_json(est.cfg.state_dir / "posted.json")
            _check(est.head in state.get("o/r0", {}), "repo 1 posted state was lost on interruption")
            _check("o/r1" not in state or est.head not in state["o/r1"], "repo 2 was marked posted")
            _check((est.cfg.state_dir / "noted.json").is_file() and
                   load_json(est.cfg.state_dir / "etags.json").get("o/r0"),
                   "repo 1's noted or etag state was not persisted")
            est.api.request = request
            rc, _ = _capture(est.poll)
            _check(rc == 0 and [path for path, _ in est.api.posts] ==
                   ["/repos/o/r0/check-runs", "/repos/o/r1/check-runs"],
                   "the next poll re-posted repo 1 or missed repo 2")
        finally:
            est.close()

    @case("a deadline during writes defers later POSTs without recording them; the next poll writes them")
    def _c105():
        est = _Estate(n_repos=2)
        try:
            now = [0]
            request = est.api.request

            def deadline_after_first_post(method, path, body=None, etag=None):
                response = request(method, path, body, etag)
                if method == "POST":
                    now[0] = 20
                return response

            est.api.request = deadline_after_first_post
            rc, out = _capture(lambda: est.poll(clock=lambda: now[0], run_seconds=30))
            _check(rc == 0 and len(est.beats) == 1, f"deferred write changed heartbeat: rc={rc}")
            _check([path for path, _ in est.api.posts] == ["/repos/o/r0/check-runs"],
                   "a write was sent after the deadline margin")
            _check(f"WRITE DEFERRED o/r1 #1 {est.head[:7]}: run-deadline" in out,
                   "the deferred write was not logged")
            _check("gate-witness: 1 write(s) deferred at run deadline" in out,
                   "the deferred write count was not logged")
            state = load_json(est.cfg.state_dir / "posted.json")
            _check(est.head not in state.get("o/r1", {}), "the deferred head was marked posted")
            est.api.request = request
            rc, _ = _capture(lambda: est.poll(clock=lambda: 0, run_seconds=30))
            _check(rc == 0 and len(est.beats) == 2 and [path for path, _ in est.api.posts] ==
                   ["/repos/o/r0/check-runs", "/repos/o/r1/check-runs"],
                   "the next poll missed the deferred write or re-posted the first")
        finally:
            est.close()

    @case("three consecutive deferred writes page and name STARVED; two do not; a closed head clears its count")
    def _c106():
        est = _Estate()
        try:
            _capture(est.poll)  # a prior success must not hide a newly stale head
            moved = dict(BASE_FILES)
            edit_gate(moved)
            est.fx.ref("refs/heads/main", est.fx.commit(moved, est.base))
            for k in range(1, 4):
                now = [0]
                request = est.api.request

                def late(method, path, body=None, etag=None):
                    response = request(method, path, body, etag)
                    if method == "GET" and "/pulls?" in path:
                        now[0] = 20
                    return response

                est.api.request = late
                rc, out = _capture(lambda: est.poll(clock=lambda: now[0], run_seconds=30))
                est.api.request = request
                if k < 3:
                    _check(rc == 0 and len(est.beats) == k + 1 and "STARVED" not in out,
                           f"run {k} paged before three deferrals")
                else:
                    _check(rc == 1 and len(est.beats) == 3 and
                           f"gate-witness: STARVED o/r0 #1 {est.head[:7]}: changed write did not land 3 runs" in out,
                           "third consecutive deferral did not withhold heartbeat and log STARVED")
            est.api.prs["o/r0"] = []
            est.cfg.state_dir.joinpath("etags.json").unlink()
            _capture(est.poll)
            _check(not load_json(est.cfg.state_dir / "deferred.json").get("o/r0"),
                   "closed head kept its deferral count")
        finally:
            est.close()

    @case("a deferred repo is measured and written first on the next run")
    def _c107():
        est = _Estate(n_repos=2)
        try:
            now = [0]
            request = est.api.request

            def late_after_first(method, path, body=None, etag=None):
                response = request(method, path, body, etag)
                if method == "POST":
                    now[0] = 20
                return response

            est.api.request = late_after_first
            _capture(lambda: est.poll(clock=lambda: now[0], run_seconds=30))
            est.api.request = request
            moved = dict(BASE_FILES)
            edit_gate(moved)
            est.fx.ref("refs/heads/main", est.fx.commit(moved, est.base))
            est.api.posts.clear()
            _capture(est.poll)
            _check(est.api.posts and est.api.posts[0][0] == "/repos/o/r1/check-runs",
                   "deferred o/r1 was not the next run's first POST")
        finally:
            est.close()

    @case("a kill between two POSTs in one repo retains the first head's posted state")
    def _c108():
        est = _Estate()
        try:
            second = est.fx.commit(dict(BASE_FILES, **{"README.md": "second\n"}), est.base)
            est.fx.ref("refs/pull/2/head", second)
            est.api.prs["o/r0"] = [_pr(1, est.head), _pr(2, second)]
            request = est.api.request

            def interrupted(method, path, body=None, etag=None):
                if method == "POST" and body["head_sha"] == second:
                    raise RuntimeError("simulated kill between POSTs")
                return request(method, path, body, etag)

            est.api.request = interrupted
            try:
                _capture(est.poll)
                raise AssertionError("the second POST did not interrupt poll")
            except RuntimeError as exc:
                _check(str(exc) == "simulated kill between POSTs", f"unexpected interruption {exc}")
            state = load_json(est.cfg.state_dir / "posted.json")
            _check(est.head in state.get("o/r0", {}), "first POST's posted state was lost on interruption")
            est.api.request = request
            _capture(est.poll)
            _check([body["head_sha"] for _path, body in est.api.posts] == [est.head, second],
                   "the next run re-posted the first head or missed the second")
        finally:
            est.close()

    def defer_once(est):
        now = [0]
        request = est.api.request

        def late(method, path, body=None, etag=None):
            response = request(method, path, body, etag)
            if method == "GET" and "/pulls?" in path:
                now[0] = 20
            return response

        est.api.request = late
        try:
            return _capture(lambda: est.poll(clock=lambda: now[0], run_seconds=30))
        finally:
            est.api.request = request

    @case("deferred and failed writes alternate: the third not-landed run STARVES and withholds heartbeat")
    def _c109():
        est = _Estate()
        try:
            _capture(est.poll)
            first_key = load_json(est.cfg.state_dir / "posted.json")["o/r0"][est.head]
            moved = dict(BASE_FILES)
            edit_gate(moved)
            est.fx.ref("refs/heads/main", est.fx.commit(moved, est.base))
            for run in range(1, 4):
                est.api.post_status = 503 if run == 2 else 201
                rc, out = _capture(est.poll) if run == 2 else defer_once(est)
                count = load_json(est.cfg.state_dir / "deferred.json")["o/r0"].get(est.head)
                _check(count == run, f"run {run}: changed write not landed count is {count}, expected {run}")
                if run == 2:
                    _check("WRITE FAILED" in out, "failed POST was not logged")
                if run < 3:
                    _check(len(est.beats) == run + 1 and "STARVED" not in out,
                           f"run {run} withheld heartbeat early")
                else:
                    _check(rc == 1 and len(est.beats) == 3 and "STARVED" in out,
                           "third not-landed run did not withhold heartbeat and log STARVED")
            _check(load_json(est.cfg.state_dir / "posted.json")["o/r0"][est.head] == first_key,
                   "the failed or deferred write replaced the prior posted key")
        finally:
            est.close()

    @case("a landed write clears two not-landed runs before the next changed write")
    def _c110():
        est = _Estate()
        try:
            defer_once(est)
            _check(load_json(est.cfg.state_dir / "deferred.json")["o/r0"][est.head] == 1,
                   "first deferred write was not counted")
            est.api.post_status = 503
            _capture(est.poll)
            _check(load_json(est.cfg.state_dir / "deferred.json")["o/r0"].get(est.head) == 2,
                   "failed POST after deferral did not retain two not-landed runs")
            est.api.post_status = 201
            _capture(est.poll)
            _check(est.head not in load_json(est.cfg.state_dir / "deferred.json").get("o/r0", {}),
                   "landed write did not clear its count")
            moved = dict(BASE_FILES)
            edit_gate(moved)
            est.fx.ref("refs/heads/main", est.fx.commit(moved, est.base))
            rc, out = defer_once(est)
            _check(rc == 0 and "STARVED" not in out and
                   load_json(est.cfg.state_dir / "deferred.json")["o/r0"][est.head] == 1,
                   "new changed write inherited the count after a landed write")
        finally:
            est.close()

    @case("an unchanged key clears two not-landed runs because nothing is owed")
    def _c111():
        est = _Estate()
        try:
            _capture(est.poll)
            moved = dict(BASE_FILES)
            edit_gate(moved)
            moved_head = est.fx.commit(moved, est.base)
            est.fx.ref("refs/heads/main", moved_head)
            defer_once(est)
            est.api.post_status = 503
            _capture(est.poll)
            _check(load_json(est.cfg.state_dir / "deferred.json")["o/r0"].get(est.head) == 2,
                   "failed POST after deferral did not retain two not-landed runs")
            est.fx.ref("refs/heads/main", est.base)
            _capture(est.poll)
            _check(est.head not in load_json(est.cfg.state_dir / "deferred.json").get("o/r0", {}),
                   "unchanged key kept a count when nothing was owed")
            est.fx.ref("refs/heads/main", moved_head)
            rc, out = defer_once(est)
            _check(rc == 0 and "STARVED" not in out and
                   load_json(est.cfg.state_dir / "deferred.json")["o/r0"][est.head] == 1,
                   "changed write inherited the count after an unchanged key")
        finally:
            est.close()

    @case("three consecutive failed POSTs for one head withhold the third heartbeat without deferral")
    def _c112():
        est = _Estate()
        try:
            est.api.post_status = 503
            for run in range(1, 4):
                rc, out = _capture(est.poll)
                count = load_json(est.cfg.state_dir / "deferred.json")["o/r0"].get(est.head)
                _check(count == run and f"WRITE FAILED o/r0 #1 {est.head[:7]}" in out and
                       "WRITE DEFERRED" not in out, f"run {run}: failed POST did not count without deferral")
                if run < 3:
                    _check(rc == 1 and len(est.beats) == run and "STARVED" not in out,
                           f"run {run}: heartbeat or early STARVED wrong")
                else:
                    _check(rc == 1 and len(est.beats) == 2 and
                           f"gate-witness: STARVED o/r0 #1 {est.head[:7]}: changed write did not land 3 runs" in out and
                           "STARVED: heartbeat withheld" in out,
                           "third failed POST did not withhold heartbeat")
            _check(est.head not in load_json(est.cfg.state_dir / "posted.json").get("o/r0", {}),
                   "failed POST marked head posted")
        finally:
            est.close()
    @case("a continued command line followed by a column-zero comment still runs the next child")
    def _c113():
        body = "true \\\n# don't skip this\nout=\"$(bash " + depth2 + " 2>&1)\"\n"
        _check(depth2 in _surface_of(depth2_files(body)), "continued comment hid child")

    @case("a continued command line followed by an indented comment still runs the next child")
    def _c114():
        body = "true \\\n  # don't skip this\nout=\"$(bash " + depth2 + " 2>&1)\"\n"
        _check(depth2 in _surface_of(depth2_files(body)), "indented continued comment hid child")

    @case("quoted right parentheses in substitutions do not hide the next child")
    def _c115():
        body = 'x=$(echo "a)")\nCOUNT=$(grep -c "fail)" log)\ny="$(bash ' + depth2 + ' "a)")"\n'
        _check(depth2 in _surface_of(depth2_files(body)), "quoted parenthesis hid child")

    @case("a comment inside a substitution can contain an apostrophe before the child")
    def _c116():
        body = 'x=$(echo ok; # don\'t close ) here\n bash ' + depth2 + ')\n'
        _check(depth2 in _surface_of(depth2_files(body)), "apostrophe in comment hid child")

    @case("a non-wrapper launcher retains main's dot-relative argument at depth one")
    def _c117():
        quoted_wrapper('custom_launcher ./scripts/gate.sh')

    @case("linear lexer matches main's words and parse refusals on fixtures and 2000 seeded strings")
    def _c118():
        import random
        seed = random.Random(369)
        alphabet = " \t\n\\\"'#$()`;|&<>abc./-"
        fixture_commands = [PIPE_YML, "bash scripts/ci-quality-gate.sh", "run_step ./scripts/gate.sh",
                            'out="$(bash helpers/checks/policy-wall.sh 2>&1)"',
                            'x=$(echo "a)")', "true \\\n# don't\nbash c/child.sh"]
        inputs = fixture_commands + ["".join(seed.choices(alphabet, k=seed.randrange(0, 96)))
                                      for _ in range(2000)]
        for command in inputs:
            try:
                old = _words_main_oracle(command)
            except CannotMeasure as old_exc:
                try:
                    _words(command)
                except CannotMeasure as new_exc:
                    _check(str(old_exc) == str(new_exc), "lexer refusal changed")
                else:
                    raise AssertionError("new lexer accepted main's refusal")
            else:
                new = _words(command)
                norm = lambda ws: [(str(w), isinstance(w, _Op)) for w in ws]
                _check(norm(old) == norm(new), f"lexer words changed on {command!r}")

    @case("a malformed substitution at depth one leaves main's words and a substitution-parse residual")
    def _c119():
        notes = []
        found, _ = command_paths('bash scripts/gate.sh; x=$(echo "a)"', residuals=notes)
        _check('scripts/gate.sh' in found and notes == [('substitution-parse', 1)],
               f"substitution failure changed depth one: {notes}")

    @case("depth-one non-ASCII run_step argument does not cause a parse refusal")
    def _c120():
        files = depth2_files()
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh',
                                                               'run_step c/café.sh; bash scripts/ci-quality-gate.sh')
        files['c/café.sh'] = '#!/bin/sh\nexit 0\n'
        _check('scripts/ci-quality-gate.sh' in _surface_of(files), "non-ASCII run_step blocked depth one")

    @case("depth-one quoted parentheses and continued comments retain main's words without a new refusal")
    def _c121():
        for line in ('x=$(echo "a)")', 'COUNT=$(grep -c "fail)" log)',
                     "x=$(echo okay \\\n# don't )\n bash c/child.sh)"):
            notes = []
            found, _ = command_paths('bash scripts/gate.sh\n' + line, residuals=notes)
            _check('scripts/gate.sh' in found and not notes,
                   f"depth-one words or substitution changed for {line!r}: {notes}")

    @case("a quoted dot-relative child after stdbuf enters the depth-two surface")
    def _c122():
        _check(depth2 in _surface_of(depth2_files(f'stdbuf -oL "./{depth2}"\n')),
               "quoted stdbuf child missing")

    def depth2_result(body, extra=None, remaining=None):
        fx = _Fx()
        try:
            files = depth2_files(body)
            files.update(extra or {})
            head = fx.commit(files)
            cache = {}
            paths = surface(fx.dir, head, cache=cache, remaining=remaining)
            return paths, cache[head][2]
        finally:
            fx.close()

    def child_or_residual(body, why):
        paths, notes = depth2_result(body)
        _check(depth2 in paths or notes, f"{why}: child absent with no residual")

    def child_required(body, why):
        paths, notes = depth2_result(body)
        _check(depth2 in paths, f"{why}: child absent; residuals={notes}")

    @case("256 KiB nested pipeline command obeys the run deadline or leaves a named residual")
    def _c123():
        inner = 'bash ' + depth2
        command = '$(' * 63 + 'x' * ((256 << 10) - len(inner) - 384) + '; ' + inner + ')' * 63
        files = depth2_files('exit 0\n')
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh', command)
        fx = _Fx()
        try:
            head = fx.commit(files)
            cache = {}
            start = time.monotonic()
            try:
                paths = surface(fx.dir, head, cache=cache, remaining=lambda: 1.0 - (time.monotonic() - start))
            except CannotMeasure as exc:
                _check(str(exc) in ('run-deadline', 'lex-budget'), f'wrong refusal: {exc}')
            else:
                _check(depth2 in paths or cache[head][2], 'nested pipeline lost its child without a residual')
            _check(time.monotonic() - start < 5, 'nested pipeline exceeded five seconds')
        finally:
            fx.close()

    @case("256 KiB nested bash -c command obeys the run deadline or leaves a named residual")
    def _c124():
        inner = 'bash ' + depth2
        command = '$(' * 63 + 'x' * ((256 << 10) - len(inner) - 416) + '; ' + inner + ')' * 63
        files = depth2_files('exit 0\n')
        files['.woodpecker/build.yml'] = PIPE_YML.replace('bash scripts/ci-quality-gate.sh',
                                                             "bash -c '" + command + "'")
        fx = _Fx()
        try:
            head = fx.commit(files)
            cache = {}
            start = time.monotonic()
            try:
                paths = surface(fx.dir, head, cache=cache, remaining=lambda: 1.0 - (time.monotonic() - start))
            except CannotMeasure as exc:
                _check(str(exc) in ('run-deadline', 'lex-budget'), f'wrong refusal: {exc}')
            else:
                _check(depth2 in paths or cache[head][2], 'nested bash -c lost its child without a residual')
            _check(time.monotonic() - start < 5, 'nested bash -c exceeded five seconds')
        finally:
            fx.close()

    @case("128 KiB nested depth-one shell obeys the run deadline or leaves a named residual")
    def _c125():
        inner = 'bash ' + depth2
        body = '$(' * 63 + 'x' * ((128 << 10) - len(inner) - 384) + '; ' + inner + ')' * 63 + '\n'
        start = time.monotonic()
        try:  # fix round 5: a spent lex budget stops the depth-two pass and refuses the head (L3)
            paths, notes = depth2_result(body, remaining=lambda: 1.0 - (time.monotonic() - start))
        except CannotMeasure as exc:
            _check(str(exc) in ('run-deadline', 'lex-budget'), f'wrong refusal: {exc}')
        else:
            _check(depth2 in paths or notes, 'nested shell lost its child without a residual')
        _check(time.monotonic() - start < 5, 'nested shell exceeded five seconds')

    @case("two apostrophes inside nested double quotes cannot silently hide a later child")
    def _c126():
        child_required('a="$(printf "%s" "can\'t")"\nbash ' + depth2 +
                          '\nb="$(printf "%s" "won\'t")"\n', 'apostrophes')

    @case("two Lab-Repo grep quote shapes cannot silently hide a later child")
    def _c127():
        line = "COUNT=\"$(grep -c -e '^\"' log)\"\n"
        child_required(line + 'bash ' + depth2 + '\n' + line, 'Lab-Repo quotes')

    @case("ANSI-C escaped apostrophe cannot silently hide a later child")
    def _c128():
        child_or_residual("sq=$'\\''\nbash " + depth2 + "\ntrue # '\n", 'ANSI-C apostrophe')

    @case("a multiline string holding a heredoc marker cannot hide a real later heredoc and child")
    def _c129():
        child_required('text="first\n<<EOF\nlast"\nbash ' + depth2 +
                          '\nEOF\ncat <<END\nbody\nEND\ntrue # "\n', 'multiline heredoc')

    @case("a case arm with a subshell child cannot be stripped as a label")
    def _c130():
        path = './' + depth2
        child_required('case x in\nx) (\n' + path + ')\n;;\nesac\n', 'case subshell')

    @case("a comment after a semicolon holding a heredoc marker cannot hide the next child")
    def _c131():
        child_required('true;#<<EOF\nbash ' + depth2 + '\nEOF\n', 'semicolon comment')

    @case("a bash -c command inside a double-quoted substitution cannot silently lose its child")
    def _c132():
        child_required('out="$(bash -c \'bash ' + depth2 + '\')"\n', 'nested bash -c')

    @case("Lab-Repo gate quote sweep keeps or names every child after its grep shape")
    def _c133():
        children = [f'helpers/checks/sweep-{i}.sh' for i in range(120)]
        line = 'COUNT="$(grep -c -e \'^"\' log)"\n'
        body = ''.join((line if i in (62, 102) else '') + 'bash ' + child + '\n'
                       for i, child in enumerate(children))
        extra = {child: ('100755', '#!/bin/sh\nexit 0\n') for child in children}
        paths, notes = depth2_result(body, extra)
        missing = set(children) - paths
        _check(not missing, f'{len(missing)} Lab-Repo sweep children missing; residuals={notes}')

    @case("a quoted path after a custom launcher remains on the depth-one surface")
    def _c134():
        quoted_wrapper('custom_launcher "./scripts/gate.sh"')

    @case("each depth-two wrapper resolves a quoted dot-relative child")
    def _c135():
        lines = {'timeout': f'timeout 60 "./{depth2}"',
                 'run_step': f'run_step "./{depth2}"',
                 'xargs': f'xargs -n1 "./{depth2}"',
                 'retry': f'retry 3 "./{depth2}"',
                 'sudo': f'sudo -u ci "./{depth2}"',
                 'nice': f'nice -n 5 "./{depth2}"',
                 'stdbuf': f'stdbuf -oL "./{depth2}"'}
        _check(set(lines) == WRAPPERS, 'wrapper fixture drifted')
        for wrapper, line in lines.items():
            paths, notes = depth2_result(line + '\n')
            _check(depth2 in paths, f'{wrapper} child absent; residuals={notes}')

    @case("a malformed depth-two substitution leaves a named parse residual")
    def _c136():
        paths, notes = depth2_result('x=$(printf "%s" "unfinished\n')
        _check(any('substitution-parse' in note or 'script-parse' in note for note in notes),
               f'malformed substitution not named: {notes}')

    @case("an unterminated depth-two heredoc leaves a named script residual")
    def _c137():
        paths, notes = depth2_result('cat <<EOF\nbody\n')
        _check(any('script-parse' in note for note in notes), f'unterminated heredoc not named: {notes}')

    @case("xargs resolves its quoted dot-relative depth-two child")
    def _c138():
        _check(depth2 in depth2_result(f'xargs -n1 "./{depth2}"\n')[0], 'xargs child absent')

    @case("retry resolves its quoted dot-relative depth-two child")
    def _c139():
        _check(depth2 in depth2_result(f'retry 3 "./{depth2}"\n')[0], 'retry child absent')

    @case("sudo resolves its quoted dot-relative depth-two child")
    def _c140():
        _check(depth2 in depth2_result(f'sudo -u ci "./{depth2}"\n')[0], 'sudo child absent')

    @case("nice resolves its quoted dot-relative depth-two child")
    def _c141():
        _check(depth2 in depth2_result(f'nice -n 5 "./{depth2}"\n')[0], 'nice child absent')

    def _paths_main_oracle(command, nested=False):
        """main's command_paths as it stands at 8e11324e, over main's lexer: the depth-1 words the head must keep."""
        words, found, gitleaks = _words_main_oracle(command), set(), False
        expect, i = True, 0
        while i < len(words):
            w = words[i]
            if isinstance(w, _Op):
                redirect = any(c in w for c in "<>") and "(" not in w
                i += 2 if redirect else 1
                expect = expect if redirect else True
                continue
            i += 1
            if w == "gitleaks" or w.endswith("/gitleaks"):
                gitleaks = True
            if w.startswith("--config="):
                found.add(w.split("=", 1)[1])
            elif w in CONFIG_FLAGS and i < len(words) and not isinstance(words[i], _Op):
                found.add(words[i])
            if w.startswith("./"):
                found.add(w)
            if expect:
                if w in RESERVED or ("=" in w.split("/", 1)[0] and not w.startswith("=")):
                    continue
                if not w.startswith("$"):
                    found.add(w)
                expect = w.startswith("$")
            if w in INTERPRETERS:
                while (i < len(words) and not isinstance(words[i], _Op) and words[i][:1] in ("-", "+")
                       and words[i] != "-"):
                    flag = words[i]
                    i += 1
                    if w in ("bash", "sh") and re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", flag):
                        if i < len(words) and not isinstance(words[i], _Op):
                            if not nested:
                                inner, inner_gitleaks = _paths_main_oracle(words[i], nested=True)
                                found |= inner
                                gitleaks |= inner_gitleaks
                            i += 1
                        break
                    if flag in ARG_FLAGS:
                        i += 1
                else:
                    if i < len(words) and not isinstance(words[i], _Op):
                        found.add(words[i])
        return found, gitleaks

    def gate_files(body, extra=None, pipe=None):
        files = depth2_files(body)
        if pipe is not None:
            files[".woodpecker/build.yml"] = PIPE_YML.replace("  - bash scripts/ci-quality-gate.sh\n", pipe)
        files.update(extra or {})
        return files

    def pr_edit_names(files, path, label):
        """A PR that edits only `path` reads SCRIPT-CHANGED and names it."""
        def edit(f):
            mode, content = f[path] if isinstance(f[path], tuple) else ("100644", f[path])
            f[path] = (mode, content + "# edited by the PR\n")
        _with(_verdict(edit, files=files), lambda r, *_: _check(
            r.verdict == "SCRIPT-CHANGED" and f"SCRIPT-CHANGED: {path}" in r.summary,
            f"{label}: a PR editing {path} read {r.verdict}"))

    @case("F2: `\"$(command -v python3)\" scripts/check.py` in a pipeline still runs scripts/check.py at depth one")
    def _c142():
        pipe = ('  - |\n    "$(command -v python3)" scripts/check.py\n'
                '  - |\n    "$(command -v python3)" scripts/check.py 2>&1 | tee check.log\n')
        pr_edit_names(gate_files("exit 0\n", {"scripts/check.py": "print('ok')\n"}, pipe), "scripts/check.py",
                      "depth one")

    @case("F2: the same `\"$(command -v python3)\" scripts/check.py` line in a depth-one shell gate runs its child")
    def _c143():
        files = gate_files('"$(command -v python3)" scripts/check.py | tee check.log\n',
                           {"scripts/check.py": "print('ok')\n"})
        pr_edit_names(files, "scripts/check.py", "depth two")

    @case("F2: one invalid word in a substitution drops only itself, never gate.sh or the gitleaks flag")
    def _c144():
        extra = {"scripts/gate.sh": "#!/bin/sh\nexit 1\n", ".gitleaks.toml": "x\n"}
        for pipe in ("  - out=$(bash scripts/gate.sh && \u00f1)\n", "  - x=$(bash scripts/gate.sh; ./\u00f1.sh)\n"):
            got = _surface_of(gate_files("exit 0\n", extra, pipe))
            _check("scripts/gate.sh" in got, f"depth one lost scripts/gate.sh: {sorted(got)}")
        got = _surface_of(gate_files("exit 0\n", extra, "  - x=$(gitleaks detect; ./\u00f1.sh)\n"))
        _check(".gitleaks.toml" in got, f"depth one lost the gitleaks flag: {sorted(got)}")
        paths, notes = depth2_result("out=$(bash scripts/gate.sh && \u00f1)\n", extra)
        _check("scripts/gate.sh" in paths, f"depth two lost scripts/gate.sh: residuals={notes}")

    def real_gate(lines, scaffold, children):
        files = gate_files("exit 0\n", {child: ("100755", "#!/bin/bash\nexit 0\n") for child in children})
        files["scripts/ci-quality-gate.sh"] = ("100755", _excerpt(lines, scaffold))
        fx = _Fx()
        try:
            ref = fx.commit(files)
            cache = {}
            paths = surface(fx.dir, ref, cache=cache)
            notes = cache[ref][2]
        finally:
            fx.close()
        for child in children:
            _check(child in paths, f"{child} absent from the surface; residuals={notes}")
        _check(not notes, f"the real gate lines left residuals: {notes}")
        for child in children:
            pr_edit_names(files, child, "real gate lines")

    @case("Lab-Repo's gate lines ($'\\n' at 257/274/291/311): a PR editing either child reads "
          "SCRIPT-CHANGED")
    def _c145():
        real_gate(LAB_REPO_GATE, LAB_REPO_SCAFFOLD, ("helpers/checks/policy-wall.sh",
                                                     "_common/deploy/health-check.sh"))

    @case("Mail-App's gate lines: a PR editing .claude/hooks/guard-secrets.sh reads SCRIPT-CHANGED")
    def _c146():
        real_gate(MAIL_APP_GATE, MAIL_APP_SCAFFOLD, (".claude/hooks/guard-secrets.sh",))

    @case("`grep -q 'ok$'` before a child call does not refuse the script: the child is found")
    def _c147():
        paths, notes = depth2_result(f"grep -q 'ok$' log && echo ok\nbash {depth2}\n")
        _check(depth2 in paths and not notes, f"'ok$' hid the child: residuals={notes}")

    @case("${HOME} and $(date) on separate lines before a child call: the child is found")
    def _c148():
        paths, notes = depth2_result(f'cd "${{HOME}}"\nstamp=$(date)\nbash {depth2}\n')
        _check(depth2 in paths and not notes, f"${{HOME}} with $(date) hid the child: residuals={notes}")

    @case("N1: an apostrophe inside nested quotes and a later quoted <<EOF never hide a child; an open quote is named")
    def _c149():
        child_required('a="$(printf "%s" "can\'t")"\necho \'<<EOF\'\nbash ' + depth2 + '\nEOF\n', 'N1 echo')
        child_required('a="$(printf "%s" "can\'t")"\ncat <<\'EOF\'\nbody\nEOF\nbash ' + depth2 + '\n', 'N1 cat')
        paths, notes = depth2_result('echo "it\'s\nbash ' + depth2 + '\n')
        _check("scripts/ci-quality-gate.sh line 2 (script-parse)" in notes,
               f"a quote open at the end of the script was not named: {notes}")

    @case("N2: a ;; inside a string or a comment does not strip the next line's ./child) as a case label")
    def _c150():
        for arm in ('x) echo ";;"', "x) echo hi # ;;", "x) echo ';;'"):
            paths, notes = depth2_result(f"case x in\n{arm}\n./{depth2})\nesac\n")
            _check(depth2 in paths, f"N2 {arm!r}: child absent; residuals={notes}")
            _check("scripts/ci-quality-gate.sh line 4 (script-parse)" in notes,
                   f"N2 {arm!r}: the ) that closes nothing is not named: {notes}")

    @case("L3: 2,500 depth-one paths naming one 200 KiB blob read CANNOT-MEASURE script-volume well inside the "
          "deadline")
    def _c151():
        names = [f"s/{n}.sh" for n in range(2500)]
        script = ("100755", "#!/bin/sh\n" + "true\n" * ((200 << 10) // 5))
        files = {".woodpecker/build.yml": "steps:\n- name: many\n  commands:\n  - " +
                 "; ".join(f"bash {name}" for name in names) + "\n", **{name: script for name in names}}
        fx = _Fx()
        try:
            ref = fx.commit(files)
            start = time.monotonic()
            result = evaluate(fx.dir, ref, ref, ref, remaining=lambda: 60.0 - (time.monotonic() - start))
            took = time.monotonic() - start
        finally:
            fx.close()
        _check(result.verdict == "CANNOT-MEASURE" and "script-volume" in result.title,
               f"read {result.verdict}: {result.title}")
        _check(took < 5, f"evaluate took {took:.1f} s of its 60 s")
        say(f"L3: 2,500 depth-one paths read {result.title} in {took:.2f} s of a 60 s remaining()")

    @case("depth one keeps every word main reads and main's refusals, on fixtures and 2,000 seeded strings")
    def _c152():
        import random
        seed = random.Random(3695)
        alphabet = " \t\n\\\"'#$(){}`;|&<>abc./-=e"
        inputs = ['"$(command -v python3)" scripts/check.py', "out=$(bash scripts/gate.sh && \u00f1)",
                  "x$(foo) scripts/x.sh", "x=$(gitleaks detect; ./\u00f1.sh)", "bash -c 'x$(y) z/q.sh'",
                  "x$(foo) 2>/dev/null scripts/x.sh",
                  "a=`b` ./c.sh", "$((1<<2)) d/e.sh"]
        inputs += ["".join(seed.choices(alphabet, k=seed.randrange(0, 80))) for _ in range(2000)]
        for command in inputs:
            try:
                want, want_gl = _paths_main_oracle(command)
            except CannotMeasure as exc:
                try:
                    _depth1(command)
                except CannotMeasure as got:
                    _check(str(got) == str(exc), f"refusal changed on {command!r}: {got} for {exc}")
                else:
                    raise AssertionError(f"head accepted main's refusal on {command!r}")
                continue
            main_found, found, gl = _depth1(command)
            lost = want - (main_found | found)
            _check(not lost and (gl or not want_gl), f"depth one lost {sorted(lost)} on {command!r}")

    @case("depth two: 3,000 seeded prefixes before `bash child` either keep the child or name a residual")
    def _c153():
        import random
        seed = random.Random(3696)
        tokens = [" ", "\n", "\\", '"', "'", "#", "$", "(", ")", "`", ";", "|", "&", "<", "{", "}", "a", "x",
                  "case ", " in ", "esac", ";;", "<<", "EOF", "$(", "${", "$'", "$((", "))", "\\'", "<<'EOF'",
                  "\nEOF\n", "*", "=", "[["]
        for _ in range(3000):
            prefix = "".join(seed.choice(tokens) for _ in range(seed.randrange(0, 30)))
            notes = []
            found, _ = command_paths(prefix + "\n:\nbash c/child.sh\n", dot_args=False, config_args=False,
                                     residuals=notes)
            _check("c/child.sh" in found or notes, f"silent loss after {prefix!r}")

    @case("a span the reader cannot close names its class and line, and the next line is still read")
    def _c154():
        for line, cls in (("echo ${x", "parameter-substitution"), ("y=$(printf %s ${x", "parameter-substitution"),
                          ("x=$'abc", "ansi-c-quote"), ("y=$(echo a", "substitution-parse"),
                          ("y=`echo a", "substitution-parse"), ("echo 'open", "script-parse")):
            paths, notes = depth2_result(f'{line}\nout="$(bash {depth2})"\n')  # only a scanned line finds it
            _check(depth2 in paths, f"{line!r}: the next line was not read; residuals={notes}")
            _check(notes == [f"scripts/ci-quality-gate.sh line 2 ({cls})"], f"{line!r}: residuals={notes}")

    @case("L5: the summary prints depth-one residuals under depth-1 and depth-two residuals under depth-2")
    def _c155():
        files = gate_files("x=$'open\nexit 0\n", pipe="  - bash scripts/ci-quality-gate.sh; echo $(foo\n")
        _with(_verdict(lambda f: None, files=files, expect="OK"), lambda r, *_: (
            _check("depth-1 residual: .woodpecker/build.yml command line 1 (substitution-parse)" in r.summary,
                   f"depth-one label: {r.summary}"),
            _check("depth-2 residual: scripts/ci-quality-gate.sh line 2 (ansi-c-quote)" in r.summary,
                   f"depth-two label: {r.summary}")))

    @case("an unquoted heredoc body's substitution runs its child; a quoted body's does not")
    def _c156():
        child_required(f"cat <<EOF\nstatus: $(bash {depth2})\nEOF\n", "unquoted heredoc")
        paths, notes = depth2_result(f"cat <<'EOF'\nstatus: $(bash {depth2})\nEOF\n")
        _check(depth2 not in paths and not notes, f"quoted heredoc body executed: residuals={notes}")

    @case("a case inside $() runs its arm's child and not its pattern's path")
    def _c157():
        paths, notes = depth2_result(f"x=$(case $y in\n  {depth2}) bash c/second.sh ;;\nesac)\n",
                                     {"c/second.sh": "#!/bin/sh\nexit 0\n"})
        _check("c/second.sh" in paths and depth2 not in paths and not notes,
               f"case in $(): {sorted(paths)} residuals={notes}")

    @case("a ) inside ${...} inside $() and a backquote body holding ' read clean and keep the later child")
    def _c158():
        for body in ('v=$(echo ${x%)})\n', 'v=$(echo "${x:-")"}")\n', "v=`echo 'a b'`\n"):
            paths, notes = depth2_result(body + f"bash {depth2}\n")
            _check(depth2 in paths and not notes, f"{body!r}: residuals={notes}")

    @case("substitutions inside arithmetic and process substitutions run their children")
    def _c159():
        for line in (f"n=$(( $(bash {depth2}) + 1 ))", f"diff <(bash {depth2}) /dev/null",
                     f"(( $(bash {depth2}) > 0 ))"):
            child_required(line + "\n", line)

    @case("two depth-one paths naming one blob retain the child and report its residual once")
    def _c160():
        body = ("100755", f"#!/bin/sh\nbash {depth2}\nx=$'open\n")
        files = gate_files("exit 0\n", {"scripts/a.sh": body, "scripts/b.sh": body},
                           "  - bash scripts/a.sh; bash scripts/b.sh\n")
        fx = _Fx()
        try:
            ref = fx.commit(files)
            cache = {}
            paths = surface(fx.dir, ref, cache=cache)
            notes = cache[ref][2]
        finally:
            fx.close()
        _check(depth2 in paths, "shared blob child absent")
        _check(notes == ["scripts/a.sh line 3 (ansi-c-quote)"],
               f"shared blob residuals: {notes}")

    @case("a depth-one invalid name only the scanner reads is a named residual; main's own rule still refuses")
    def _c161():
        extra = {"c/caf\u00e9.sh": "#!/bin/sh\nexit 1\n", "scripts/gate.sh": "#!/bin/sh\nexit 1\n"}
        files = gate_files("exit 0\n", extra, '  - echo "$(bash c/caf\u00e9.sh)"; bash scripts/gate.sh\n')
        fx = _Fx()
        try:
            ref = fx.commit(files)
            cache = {}
            paths = surface(fx.dir, ref, cache=cache)
            _check("scripts/gate.sh" in paths and "depth-1 .woodpecker/build.yml (path-validity)" in cache[ref][2],
                   f"scanner-only invalid name: {cache[ref][2]}")
        finally:
            fx.close()
        files = gate_files("exit 0\n", extra, "  - bash c/caf\u00e9.sh\n")
        _with(_verdict(lambda f: None, files=files, expect="CANNOT-MEASURE"), lambda r, *_: _check(
            r.title.endswith("path-validity"), f"main's refusal changed: {r.title}"))

    @case("depth two: a redirect's target is data and keeps the command position for the path after it")
    def _c163():
        for line in (f"2>/dev/null {depth2}", f">log {depth2} --check", f"FOO=1 </dev/null {depth2}"):
            child_required(line + "\n", line)

    @case("a compound array assignment holds words: its << is no heredoc, its substitution runs, a ( in it is named")
    def _c164():
        paths, notes = depth2_result(f"n=((1<<2)#)\nbash {depth2}\n")
        _check(depth2 in paths and notes == ["scripts/ci-quality-gate.sh line 2 (script-parse)"],
               f"array with << hid the child: residuals={notes}")
        paths, notes = depth2_result(f'files=(c/second.sh "$(bash {depth2})") # don\'t run them\n',
                                     {"c/second.sh": "#!/bin/sh\nexit 0\n"})
        _check(depth2 in paths and "c/second.sh" not in paths and not notes, f"array words: residuals={notes}")
        child_required(f"a=(x # don't\n  y)\nbash {depth2}\n", "array comment")

    def children_found(shapes, why, extra=None):
        for body in shapes:
            paths, notes = depth2_result(body, extra)
            _check(depth2 in paths, f"{why} {body!r}: child absent; residuals={notes}")

    @case("a { inside ${...} does not hold it open: bash 5.2 closes ${ at its first } (${u:-{a}b} is {ab})")
    def _c165():
        children_found(["f() {\n  x=${x//{/}\n  bash " + depth2 + "\n}\nf\n",
                        'line="a{b"\nf() {\n  prefix=${line%%{*}\n  bash ' + depth2 + "\n}\nf\n",
                        "{\n  v=${v//{/}\n  bash " + depth2 + "\n}\n", "echo ${u:-{a} ; bash " + depth2 + " }\n"],
                       "brace in ${}")

    @case("a case inside [[ =~ (...) ]] or an extglob @(...) opens no case statement that would erase a child")
    def _c166():
        children_found(["if [[ $line =~ (case|if)$ ]]; then :; fi\nfor f in a; do bash " + depth2 + "; done\n"
                        'case "$1" in -h) echo help ;; esac\n',
                        "if [[ $line =~ ^[[:space:]]*(case|if|for)[[:space:]] ]]; then :; fi\n"
                        "for f in a; do bash " + depth2 + '; done\ncase "$1" in -h) echo help ;; esac\n',
                        "shopt -s extglob\n[[ $w == @(case|esac) ]] || :\nfor f in a; do\n  bash " + depth2 +
                        '\ndone\ncase "$1" in -h) : ;; esac\n'], "test or extglob")

    @case("x=1 case, : &> case and es\\<newline>ac read as bash reads them, so no child is erased")
    def _c167():
        children_found(["x=1 case a in\nbash " + depth2 + "\ncase b in b) : ;; esac\n",
                        ": &> case x in\nbash " + depth2 + "\ncase y in y) : ;; esac\n",
                        "case x in x) : ;; es\\\nac\nbash " + depth2 + "\ncase y in y) :;; esac\n"], "keyword position")

    @case("for ((i=1; i<=4; i<<=1)) is arithmetic, not a heredoc that swallows the child")
    def _c168():
        paths, notes = depth2_result("for ((i=1; i<=4; i<<=1)); do :; done\nbash " + depth2 + "\n")
        _check(depth2 in paths and not notes, f"for (( )): residuals={notes}")

    @case("heredoc delimiters $(x), E`x`, $'EOF' and E\\<newline>OF, and a joined terminator line, end their bodies "
          "where bash does")
    def _c169():
        children_found(["cat <<$(x)\n$(x)\nbash " + depth2 + "\n$\n", "cat <<E`x`\nE`x`\nbash " + depth2 + "\nE\n",
                        "cat <<$'EOF'\nbody\nEOF\nbash " + depth2 + "\n",
                        "cat <<E\\\nOF\nbody\nEOF\nbash " + depth2 + "\n",
                        "cat <<EOF\nE\\\nOF\nbash " + depth2 + "\nEOF\n"], "heredoc delimiter")

    @case("\\r#, $[ '[' ], $${ and a $(( that is a substitution with a heredoc keep the next child")
    def _c170():
        children_found([": x\r# ; bash " + depth2 + "\n", ": ${x+$[ '[' ]}\nbash " + depth2 + "\necho ]}\n",
                        "w=$${[1+2] ; bash " + depth2 + "\n", "x=$((cat) <<EOF\n)\nbash " + depth2 + "\nEOF\n)\n"],
                       "odd shape")

    @case("an extensionless gate's shebang probe and read are shared by paths naming one blob")
    def _c162():
        gate = ("100755", f"#!/usr/bin/env bash\nbash {depth2}\n")
        files = gate_files("exit 0\n", {"scripts/g1": gate, "scripts/g2": gate}, "  - ./scripts/g1; ./scripts/g2\n")
        _check(depth2 in _surface_of(files), "shebang gate child absent")

    def bounded_result(files):
        fx = _Fx()
        try:
            base = fx.commit(files)
            head = fx.commit({**files, "README.md": "changed\n"}, base)
            cache = {}
            result = evaluate(fx.dir, base, head, base, cache)
            _check(result.verdict == "OK", f"unexpected verdict {result.verdict}")
            _check(len(result.summary) <= SUMMARY_MAX, "summary exceeded GitHub's bound")
            _check(len(cache[base][2]) <= 129 and "notes-truncated" in cache[base][2],
                   f"residual count {len(cache[base][2])}")
            _check(result.summary.count("notes-truncated") == 1, "truncation signal absent or repeated")
            return result, cache[base][2]
        finally:
            fx.close()

    @case("two long path aliases of one noisy shell blob retain one bounded residual set")
    def _c171():
        paths = ["g/" + c * 995 + ".sh" for c in "ab"]
        body = ")\n" * 4096
        files = {".woodpecker/build.yml": "steps:\n- commands:\n  - 'bash " + "; bash ".join(paths) + "'\n",
                 **{path: body for path in paths}}
        result, notes = bounded_result(files)
        _check(len(notes) <= 129 and sum(path in note for path in paths for note in notes) <= 128,
               "aliased blob expanded its residuals")
        _check(len(result.summary) < 30000, "long path notes escaped the byte cap")

    @case("sixteen aliases of one noisy shell blob do not multiply its residual notes")
    def _c172():
        paths = [f"g/g{i}.sh" for i in range(16)]
        files = {".woodpecker/build.yml": "steps:\n- commands:\n  - 'bash " + "; bash ".join(paths) + "'\n",
                 **{path: ")\n" * 4096 for path in paths}}
        _, notes = bounded_result(files)
        _check(sum(" line " in note for note in notes) <= 128, "alias count multiplied line notes")

    @case("four pipeline commands with NULs and no script keep a bounded depth-one residual set")
    def _c173():
        command = '  - "echo ' + r'\0' * 1024 + '"\n'
        files = {f".woodpecker/p{i}.yml": "steps:\n- commands:\n" + command for i in range(4)}
        result, notes = bounded_result(files)
        _check(len(notes) <= 129 and "depth-1 residual:" in result.summary,
               "pipeline residuals escaped the count cap")
        lines = []
        command_paths("echo a\0\n\0echo b\n", residuals=lines)
        _check(lines == [("script-parse", 1), ("script-parse", 2)], "NUL offsets lost their line numbers")

    @case("! at command position runs a subshell child; !(...) in an argument remains an extglob word")
    def _c174():
        child_required(f"if !(bash {depth2}); then :; fi\n", "negated subshell")
        paths, notes = depth2_result(f"echo !(bash {depth2})\n")
        _check(depth2 not in paths and not notes, f"extglob argument read as a command: {notes}")

    @case("many unclosed subshells keep at most 128 scanner notes and one truncation marker")
    def _c175():
        scan = _Scan("(\n" * 1000)
        scan.run()
        _check(len(scan.notes) <= MAX_SCAN_NOTES + 1,
               f"unclosed subshells kept {len(scan.notes)} notes")
        _check(scan.notes.count(("notes-truncated", 0)) == 1,
               "unclosed subshells lost their truncation marker")

    def pull_origin(with_main=True):
        fx = _Fx()
        origin = Path(fx.tmp.name) / "origin.git"
        fx.g("init", "--bare", "-q", str(origin), cwd=fx.tmp.name)
        fx.g("config", "uploadpack.allowFilter", "true", cwd=origin)
        base = fx.commit(BASE_FILES)
        files = dict(BASE_FILES)
        files["README.md"] = "one\n"
        head1 = fx.commit(files, base)
        files["README.md"] = "three\n"
        head3 = fx.commit(files, base)
        fx.ref("refs/heads/main", base)
        fx.ref("refs/pull/1/head", head1)
        fx.ref("refs/pull/3/head", head3)
        refs = ["refs/pull/1/head", "refs/pull/3/head"]
        if with_main:
            refs.append("refs/heads/main")
        fx.g("push", "-q", origin.as_uri(), *refs)
        return fx, origin, (head1, head3)

    @case("one absent pull head in a local bare origin fails only that PR; the other two are measured")
    def _c176():
        fx, origin, (head1, head3) = pull_origin()
        try:
            rows, measured, repo_fail = measure_repo(
                lambda repo: cache_repo(Path(fx.tmp.name) / "cache", repo, origin.as_uri()), "o/r0",
                [(1, head1), (2, head1), (3, head3)], lambda: 60, False)
            _check([n for n, *_ in rows] == [1, 2, 3], "a PR result was dropped or reordered")
            _check([row[4].verdict for row in rows] == ["OK", "CANNOT-MEASURE", "OK"],
                   f"verdicts {[row[4].verdict for row in rows]}")
            _check(rows[1][4].title == "CANNOT MEASURE: pull-ref-missing"
                   and "refs/pull/2/head" in rows[1][4].summary, "the missing ref was not named")
            _check(measured and repo_fail is None, f"repo result {measured}, {repo_fail}")
        finally:
            fx.close()

    @case("absent main in a local bare origin still fails the whole repo")
    def _c177():
        fx, origin, (head1, head3) = pull_origin(with_main=False)
        try:
            rows, measured, repo_fail = measure_repo(
                lambda repo: cache_repo(Path(fx.tmp.name) / "cache", repo, origin.as_uri()), "o/r0",
                [(1, head1), (2, head1), (3, head3)], lambda: 60, False)
            _check(len(rows) == 3 and [row[4].title for row in rows] == ["CANNOT MEASURE: git-fetch"] * 3,
                   f"repo titles {[row[4].title for row in rows]}")
            _check(not measured and repo_fail == "git-fetch", f"repo result {measured}, {repo_fail}")
            rows, measured, repo_fail = measure_repo(
                lambda repo: cache_repo(Path(fx.tmp.name) / "bad-cache", repo,
                                        (Path(fx.tmp.name) / "absent.git").as_uri()), "o/r0",
                [(1, head1), (2, head1), (3, head3)], lambda: 60, False)
            _check(len(rows) == 3 and [row[4].title for row in rows] == ["CANNOT MEASURE: git-fetch"] * 3,
                   "a failed ls-remote did not fail the whole repo as git-fetch")
            _check(not measured and repo_fail == "git-fetch", f"failed lookup result {measured}, {repo_fail}")
        finally:
            fx.close()

    @case("tail-matching branch and tag decoys do not blind the repo or supply an absent pull head")
    def _c178():
        fx, origin, (head1, head3) = pull_origin()
        try:
            decoys = ["refs/heads/refs/heads/main", "refs/heads/refs/pull/2/head",
                      "refs/tags/refs/pull/1/head"]
            fx.g("push", "-q", origin.as_uri(), *[f"{head3}:{ref}" for ref in decoys])
            listed = fx.g("ls-remote", origin.as_uri(), "refs/heads/main", "refs/pull/1/head",
                          "refs/pull/2/head", "refs/pull/3/head")
            _check(set(decoys) <= {line.split("\t")[1] for line in listed.splitlines()},
                   "ls-remote did not return all three decoys")
            rows, measured, repo_fail = measure_repo(
                lambda repo: cache_repo(Path(fx.tmp.name) / "cache", repo, origin.as_uri()), "o/r0",
                [(1, head1), (2, head1), (3, head3)], lambda: 60, False)
            _check([row[4].verdict for row in rows] == ["OK", "CANNOT-MEASURE", "OK"],
                   f"decoy verdicts {[row[4].verdict for row in rows]}; repo failure {repo_fail}")
            _check([row[:2] for row in rows] == [(1, head1), (2, head1), (3, head3)]
                   and rows[1][4].title == "CANNOT MEASURE: pull-ref-missing",
                   "a decoy supplied or changed a pull head")
            _check(measured and repo_fail is None, f"decoy repo result {measured}, {repo_fail}")
        finally:
            fx.close()

    @case("main absent from ls-remote stops before fetch even when the origin could fetch main")
    def _c179():
        from unittest.mock import patch
        fx, origin, (head1, head3) = pull_origin()
        real_git, calls = git, []

        def omit_main(work, cmd, *args, **kwargs):
            calls.append(cmd)
            out = real_git(work, cmd, *args, **kwargs)
            if cmd == "ls-remote":
                return b"\n".join(line for line in out.splitlines() if not line.endswith(b"\trefs/heads/main"))
            return out

        try:
            work = cache_repo(Path(fx.tmp.name) / "cache", "o/r0", origin.as_uri())
            prs = [(1, head1), (3, head3)]
            rows, measured, repo_fail = measure_repo(lambda _: work, "o/r0", prs, lambda: 60, False)
            _check(measured and repo_fail is None and all(row[4].verdict == "OK" for row in rows),
                   "healthy-origin control failed")
            with patch(__name__ + ".git", side_effect=omit_main):
                rows, measured, repo_fail = measure_repo(lambda _: work, "o/r0", prs, lambda: 60, False)
            _check(not measured and repo_fail == "git-fetch"
                   and [row[4].title for row in rows] == ["CANNOT MEASURE: git-fetch"] * 2,
                   "missing advertised main was not refused as git-fetch")
            _check(calls == ["ls-remote"], f"missing advertised main reached later git calls: {calls}")
        finally:
            fx.close()

    @case("ls-remote failure maps to git-fetch without falling through to a working fetch")
    def _c180():
        from unittest.mock import patch
        fx, origin, (head1, head3) = pull_origin()
        real_git, calls = git, []

        def fail_lookup(work, cmd, *args, **kwargs):
            calls.append(cmd)
            if cmd == "ls-remote":
                raise CannotMeasure(failure)
            return real_git(work, cmd, *args, **kwargs)

        try:
            work = cache_repo(Path(fx.tmp.name) / "cache", "o/r0", origin.as_uri())
            prs = [(1, head1), (3, head3)]
            rows, measured, repo_fail = measure_repo(lambda _: work, "o/r0", prs, lambda: 60, False)
            _check(measured and repo_fail is None and all(row[4].verdict == "OK" for row in rows),
                   "healthy-origin control failed")
            for failure, expected in (("git-ls-remote", "git-fetch"), ("git-timeout", "git-timeout")):
                calls.clear()
                with patch(__name__ + ".git", side_effect=fail_lookup):
                    rows, measured, repo_fail = measure_repo(lambda _: work, "o/r0", prs, lambda: 60, False)
                _check(not measured and repo_fail == expected
                       and [row[4].title for row in rows] == [f"CANNOT MEASURE: {expected}"] * 2,
                       f"failed lookup {failure} was not refused as {expected}")
                _check(calls == ["ls-remote"], f"failed lookup reached later git calls: {calls}")
        finally:
            fx.close()

    return cases


# (label, production anchor, its disarmed form, the case that must turn red). Each anchor is production-unique.
DISARMS = (
    ("ref-tail-decoys", '        if ref not in wanted:  # ls-remote patterns also match tails of unrelated ref names\n'
     '            continue\n', '        if ref not in wanted:\n            raise CannotMeasure("fetch-refs")\n', 178),
    ("main-advertised", '    if "refs/heads/main" not in available:\n', '    if False:\n', 179),
    ("lookup-failure", '        raise CannotMeasure("git-fetch" if str(exc) == "git-ls-remote" else str(exc)) from None\n',
     '        listed = ""\n', 180),
    ("empty-pipeline-set", "    if not pipelines:\n", "    if False:\n", 9),
    ("stale", "    if stale:\n", "    if False:\n", 8),
    ("pipeline-changed", "    elif pipe:\n", "    elif False:\n", 2),
    ("oversized-yaml", "    if size > MAX_YAML_BYTES:\n", "    if False:\n", 10),
    ("path-validity", "    if bad:\n", "    if False:\n", 11),
    ("allow-format", '            raise ValueError("allow-format")\n', "            continue\n", 15),
    ("exact-head", "and (repo, head) in allow:", "and any(r == repo for r, _h in allow):", 16),
    ("dedupe", "            if mine.get(head) != key:\n", "            if True:\n", 18),
    ("blind-run", "    if measured == 0:\n", "    if False:\n", 19),
    ("repo-floor", "    if len(repos) < cfg.min_repos:\n", "    if False:\n", 21),
    ("type-only", "unexpected {type(exc).__name__}", "unexpected {exc}", 22),
    ("pipeline-mode", '                raise CannotMeasure("pipeline-mode")\n', "                pass\n", 28),
    ("comment-keeps-newline", "            i = n if j < 0 else j  #", "            i = n if j < 0 else j + 1  #", 118),
    ("redirect-target", "            i += 2 if redirect else 1  # a redirect's target is data and leaves",
     "            i += 1  # a redirect's target is data and leaves", 152),
    ("depth-1", "                        if not nested:  # one level only", "                        if True:  #", 13),
    ("allow-strict-split", 're.split(r"[ \\t]+", line)', "line.split()", 28),
    ("key-mode", '            raise CannotMeasure("app-key-mode")\n', "            pass\n", 24),
    ("no-redirect", "        return None  # a redirect", "        return super().redirect_request(*_a, **_k)  #", 24),
    ("odd-names-ignored", 'name.decode("utf-8", "surrogateescape")', 'name.decode("utf-8")', 29),
    ("pulls-fallback", "for n, s in known_prs(etags, repo)]", "for n, s in []]", 30),
    ("command-alias-once", "                        if id(value) in read_lists:  #", "                        if False:  #",
     31),
    ("command-dedupe", "                        if command not in distinct:  #", "                        if True:  #", 31),
    ("command-count", "                    if items_read > MAX_COMMANDS:\n", "                    if False:\n", 31),
    ("command-bytes", "                    if text > MAX_COMMAND_BYTES:\n", "                    if False:\n", 31),
    ("surface-deadline", "    if left <= 0:\n", "    if False:\n", 32),
    ("allow-arguments", "    if not (REPO_RE.fullmatch(repo) and PR_RE.fullmatch(number) and HEX40.fullmatch(head)):\n",
     "    if False:\n", 38),
    ("allow-repo-covered", "    if repo not in installation_repos(api):\n", "    if False:\n", 37),
    ("allow-pr-open", "    if listed is None:\n", "    if False:\n", 35),
    ("allow-head-compare", "    if listed != head:\n", "    if False:\n", 34),
    ("allow-check-called", "        (check_as_invoker if check is None else check)(repo, number, head)\n",
     "        pass\n", 34),
    ("allow-existing-refused", "        if refusal:  # a file the reader refuses", "        if False:  #", 40),
    ("allow-directory", "        if st.st_uid != uid or st.st_mode & 0o022:  #", "        if False:  #", 40),
    ("allow-already", '            return "ALREADY"\n', "            pass\n", 41),
    ("allow-final-newline", '(b"\\n" if old and not old.endswith(b"\\n") else b"")', 'b""', 42),
    ("allow-mode-before-rename", "                os.fchmod(out.fileno(), 0o644)\n", "                pass\n", 43),
    ("allow-size", "        if len(new) > MAX_ALLOW_BYTES:\n", "        if False:\n", 44),
    ("allow-lock", "            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)\n", "            pass\n", 45),
    ("allow-bytes-judged", "        if not parses:  #", "        if False:  #", 45),
    ("allow-needs-root", "    if euid != 0:\n", "    if False:\n", 46),
    ("allow-no-invoker", "    if uid <= 0 or gid <= 0:\n", "    if False:\n", 46),
    ("allow-check-as-root", "        if (os.geteuid() if euid is None else euid) == 0:  #", "        if False:  #", 46),
    ("allow-drop", "p = run(argv, user=uid, group=gid, extra_groups=[], cwd=", "p = run(argv, cwd=", 46),
    ("allow-child-class", 'raise CannotMeasure(out if CLASS_RE.fullmatch(out) else "allow-check-failed")',
     "raise CannotMeasure(out)", 47),
    ("allow-type-only", "allow-unexpected: {type(exc).__name__};", "allow-unexpected: {exc};", 47),
    ("stale-without-evidence", "    if stale:\n", "    if stale and delta:\n", 48),
    ("landed-clears-count", "                mine[head] = key\n                waiting.pop(head, None)\n",
     "                mine[head] = key\n                pass\n", 110),
    ("unchanged-clears-count", "            else:\n                waiting.pop(head, None)\n            if result.verdict",
     "            else:\n                pass\n            if result.verdict", 111),
    ("failed-post-starved", "                    say(f\"WRITE FAILED {repo} #{number} {head[:7]}: {exc}\")\n"
     "                    starved |= not_landed(waiting, repo, number, head)\n",
     "                    say(f\"WRITE FAILED {repo} #{number} {head[:7]}: {exc}\")\n"
     "                    not_landed(waiting, repo, number, head)\n", 112),
    ("depth-2-substitution-parse", "                self.note(exc.cls, at)\n", "                pass\n", 136),
    ("unterminated-heredoc",
     '                    if top:\n                        self.note("script-parse", at)\n',
     '                    if False:\n                        self.note("script-parse", at)\n', 137),
    # O369.A fix round 5: the scanner's own rules, and the bounds that replaced its whole-script refusals
    ("redirect-target-scanned", "            i += 2 if redirect else 1  # a redirect's target is data here too",
     "            i += 1  # a redirect's target is data here too", 162),
    ("depth-1-scanned", "                        if not nested and subdepth < MAX_NEST:",
     "                        if subdepth < MAX_NEST:", 13),
    ("depth-2-script-residual", '            add_residual("", path, str(exc))\n', "            pass\n", 57),
    ("script-volume", "    if len(depth1) > MAX_DEPTH1_SCRIPTS:\n", "    if False:\n", 151),
    ("main-union", "    main_found, main_gitleaks = _main_paths(command, shell_words=shell_words)\n",
     "    main_found, main_gitleaks = set(), False\n", 152),
    ("mask-dollar", '_MASK = "$_"  #', '_MASK = "x_"  #', 143),
    ("ansi-c-quote", "        if nxt == \"'\" and not in_dq:\n            return self.ansi(i, depth)\n",
     "        if False:\n            return self.ansi(i, depth)\n", 128),
    ("heredoc-marker", "                    i = self.marker(i, lv)\n", "                    i += 2\n", 53),
    ("heredoc-body-read", "            if not quoted:\n                self.expand(start, body_end, lv.depth)\n",
     "            if False:\n                self.expand(start, body_end, lv.depth)\n", 156),
    ("case-pattern", '                        self.edit(lv.pattern, i + 1, " ; ")  #',
     "                        pass  #", 60),
    ("unmatched-paren", '                        self.note("script-parse", i)  # a ) that closes nothing\n',
     "                        pass  # a ) that closes nothing\n", 150),
    ("read-next-line", "                level.word = False\n                i = eol\n",
     "                level.word = False\n                break\n", 154),
    ("test-mode", '        if word == "[[" and lv.position and state not in ("subject", "in", "pattern"):\n',
     "        if False:\n", 165),
    ("keyword-after-assignment", "            lv.position = lv.position and word in _KEEP_POSITION\n",
     '            lv.position = lv.position and (word in _KEEP_POSITION or "=" in word)\n', 166),
    ("for-arithmetic", '                if (lv.position or lv.after_for) and t.startswith("((", i):\n',
     '                if lv.position and t.startswith("((", i):\n', 167),
    ("pid-dollar", '        if nxt == "$":  # $$, the shell', '        if False:  # $$, the shell', 169),
    ("array-assignment", '                if lv.word and t[i - 1] == "=" and _ASSIGN.fullmatch(t, lv.start, i):  # array words, no command',
     "                if False:  # array words, no command", 163),
    ("depth-1-path-validity", '                    add_residual("depth-1 ", path, "path-validity")\n',
     "                    pass\n", 161),
)


if __name__ == "__main__":
    sys.exit(main())
