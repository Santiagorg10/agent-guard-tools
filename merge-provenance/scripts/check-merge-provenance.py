#!/usr/bin/env python3
"""check-merge-provenance.py - did every required check of a pull request RUN in the trusted tier? (CI-Stack O114)

THE GAP IT CLOSES. A merge here is gated on GitHub's required contexts (safety.md section 4, steps 1-2). A context only
says that something reported success under that name. Once a Woodpecker agent runs off the CI host, a
result can come from a less trusted host, and a Woodpecker commit status is posted with an account token, so it cannot be
pinned to the server that ran it: whatever holds that token can post `ci/woodpecker/pr/build: success` for any
commit. This check reads WHERE each required context ran, from the check system itself, never from the pull request
(a commit trailer or a PR body is author-controlled).

THE TRUSTED TIER (safety.md section 4, the block under step 2):
  * a GitHub Actions job (check-run app 15368, github-actions) on a GitHub-hosted runner (runner_group_id 0,
    runner_group_name "GitHub Actions"), or on the section-2i-fenced self-hosted runner `self-hosted-runner`;
  * a Woodpecker pipeline on the ci-host's server whose every workflow ran on one of the ci-host's agents: a row NAMED as a
    `WOODPECKER_HOSTNAME` of this repo's docker-compose.yml (derived, never retyped: agent-b, agent-a, agent-c)
    AND a SYSTEM row (owner_id -1 and org_id -1: it authenticated with the master agent secret, which stays on the
    ci-host). The name alone is not enough: a row's name comes from the agent's hostname while the row's name
    is empty (Woodpecker's server/grpc/rpc.go), and a per-agent-token row made by POST /api/agents carries owner_id
    = the admin (server/api/agent.go);
  * the gate witness's own check run (O276, policy 749), the one trusted check run that is not an Actions job: name
    `ci-stack/gate-witness` (WITNESS_CTX) from the GitHub App 1234567 (WITNESS_APP), its head_sha = the head,
    completed/success. It has no job and names no runner, so the check run itself is read. Another app under that
    name, or another name from that app, is not trusted.

WHAT IT READS, per required context (branch protection's checks plus every ruleset's required_status_checks; a check
pinned to an app counts only that app's check runs, an unpinned one counts check runs and commit statuses):
  * every check run of that name on the head, and for each its Actions job (`actions/jobs/<check-run id>`, the same
    id): app 15368, job head_sha = the head, completed/success, the runner in the tier (the gate witness's check run
    is judged on its own head_sha, status and conclusion: there is no job to read);
  * the newest commit status of that name. A `ci/woodpecker/pr/<workflow>` status is resolved on the server through
    its target_url (`<CI_URL>/repos/<repo_id>/pipeline/<number>[/<pid>]`, the form
    server/forge/common/status.go writes): the repo row must be this repository; the pipeline must
    exist, carry commit = the head and event pull_request, and hold the context's workflow; every workflow must be
    success on a trusted agent. A status that reads success over a pipeline that is not, or one that points at no
    pipeline, another commit, another event or another repository, is FORGED. A pipeline cancelled by a newer push
    can read `failure` (finding #89; the cancel shows only at the step, exit 126 with error Canceled): it is
    named as a cancel, and it is no verdict. Any other commit status is UNTRUSTED: a status names no runner.
  Every result present for a context must be trusted; a context with no result is UNTRUSTED.
  For `ci/woodpecker/pr/check` (O178): a check run bearing a Woodpecker context is FORGED, because a pull request's own
  job can take the context's name. Every job of ci.yml at the base ref, minus push-proof, must be a server step with
  state success and exit 0, and the server's stored config (`/pipelines/<n>/config`: the entry NAMED `check`, the
  workflow, never the file path; measured O178 PF-6) must hold no `$` and fit a closed grammar whose when:/clone:
  prefix equals the base's `.woodpecker/check.yml`.

OUTPUT. One line per result: `TRUSTED <context> <tier> <agent or runner>`, `UNTRUSTED <context> <why>` or
`FORGED <context> <why>`, then the counts and a PASS/FAIL line. Ids, names, states and booleans only (S7): never a
token, a header or a response body, and every printed name is cut to printable ASCII. GET /api/agents/<id> carries
the row's agent token, so a row is parsed in memory and only its name, owner_id and org_id are kept.

THE CLIENTS. GitHub: `gh api <path>` under the account's own login, GET only, every path built from validated parts.
Woodpecker: urllib GETs to CI_URL (https only, no path), carrying a read pair (a Cloudflare Access
service token and a Woodpecker personal token) read BY NAME from CI_CREDENTIALS (default
~/.ci/ci-credentials.env; exactly WOODPECKER_TOKEN, CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET), and only once a Woodpecker context needs it: a repository whose required checks are all Actions
reads no credential. A redirect is refused, never followed, because urllib would re-send the headers to the
redirect's host. Every Woodpecker request names itself with the User-Agent `ci-stack-check-merge-provenance/1`
(USER_AGENT; no host or user detail): Cloudflare's browser-signature check refuses urllib's default `Python-urllib/3.x`
with error 1010 (HTTP 403), so without it the script exits 2 on every Woodpecker context. Measured: the default UA read 403/1010, a named UA 204, with the same credentials.

EXIT. 0 every required context TRUSTED; 1 at least one UNTRUSTED or FORGED; 2 cannot measure (no required context,
a missing credential, an API error, a response without a field it needs, or an unexpected exception: its type only).

RESIDUALS (what a result cannot prove):
  * it trusts the agent_id the Woodpecker server records, so the server and every agent must run a release that
    does not let an authenticated agent spoof that id;
  * it trusts that the master agent secret stays on the CI host, and it trusts a self-hosted runner's registration
    name, which anyone allowed to register runners can reuse;
  * it trusts whoever holds the gate-witness App's private key: a check run from that app says only that a holder
    of that key wrote it;
  * it reads the checks as they are when it runs; a re-run after that read is not seen;
  * it shows where a check ran, never what the runner executed.

Usage:
  python3 -I scripts/check-merge-provenance.py <owner>/<repo> <pr-number> [--expect-head <40-hex>]
  python3 -I scripts/check-merge-provenance.py --audit <owner>/<repo> --state <file> [--pending-minutes N]
  python3 -I scripts/check-merge-provenance.py --self-test [--min-cases N]
"""
import argparse
import ast
import base64
import binascii
import datetime
import time
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve()
COMPOSE = HERE.parent.parent / "docker-compose.yml"
GH_ACTIONS_APP = 15368
WITNESS_APP = 1234567  # O276 (policy 749): the gate witness's GitHub App, the one non-Actions check-run writer trusted
WITNESS_CTX = "ci-stack/gate-witness"  # ... and only under this one name
TRUSTED_SELF_HOSTED = ("self-hosted-runner",)  # CLAUDE.md section 2i: the one self-hosted runner (Web-App-scoped)
CI_URL_DEFAULT = "https://ci.example.com"
SCAN_IMAGE = "ghcr.io/example-org/ci-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111"  # placeholder: your scan image's pinned digest
USER_AGENT = "ci-stack-check-merge-provenance/1"  # Cloudflare answers urllib's default UA with error 1010 (O139)
CRED_KEYS = ("WOODPECKER_TOKEN", "CF_ACCESS_CLIENT_ID", "CF_ACCESS_CLIENT_SECRET")
PER_PAGE = 100
MAX_PAGES = 10
MAX_BODY = 8 * 1024 * 1024
HEX40 = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
REF_RE = re.compile(r"[A-Za-z0-9._/-]{1,200}")
WP_CTX = re.compile(r"ci/woodpecker/pr/([A-Za-z0-9._-]+)(?:/[0-9]+)?")
WP_PATH = re.compile(r"/repos/([0-9]+)/pipeline/([0-9]+)(?:/([0-9]+))?/?")
HOSTNAME_LINE = re.compile(r"""^\s+WOODPECKER_HOSTNAME:\s*["']?([A-Za-z0-9._-]+)["']?\s*(?:#.*)?$""")
SKIP_JOBS = frozenset({"push-proof"})
RANK = {"TRUSTED": 0, "UNTRUSTED": 1, "FORGED": 2}


class CannotMeasure(Exception):
    """Exit 2."""


class NotFound(Exception):
    """An HTTP 404: the caller decides what an absent object means."""


def say(line):
    print(line, flush=True)


def clean(value, limit=80):
    """A name as it may be printed: printable ASCII, cut."""
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def field(obj, key, types, where):
    if not isinstance(obj, dict):
        raise CannotMeasure(f"{where}: not a JSON object")
    if key not in obj:
        raise CannotMeasure(f"{where}: field `{key}` is missing")
    value = obj[key]
    if (isinstance(value, bool) and bool not in types) or not isinstance(value, types):
        raise CannotMeasure(f"{where}: field `{key}` is a {type(value).__name__}")
    return value


def host_agents(path=COMPOSE):
    """The ci-host's agent names, from the live compose's WOODPECKER_HOSTNAME lines (R94: derived, never retyped)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise CannotMeasure(f"cannot read {Path(path).name} ({type(err).__name__})")
    names = {m.group(1) for m in map(HOSTNAME_LINE.match, text.splitlines()) if m}
    if not names:
        raise CannotMeasure(f"{Path(path).name} names no WOODPECKER_HOSTNAME: the ci-host's agents cannot be derived")
    return frozenset(names)


# ------------------------------------------------------------------------------------------------
# the clients
# ------------------------------------------------------------------------------------------------

def http_status(stderr):
    m = re.search(rb"HTTP ([1-5][0-9][0-9])", stderr or b"")
    return int(m.group(1)) if m else None


def gh_get(path, runner=None, which=None):
    """GET through `gh api`. Prints nothing; a failure carries gh's exit status and at most the HTTP code."""
    runner, which = runner or subprocess.run, which or shutil.which
    if which("gh") is None:
        raise CannotMeasure("gh is not on PATH")
    try:
        proc = runner(["gh", "api", path], capture_output=True, timeout=90, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as err:
        raise CannotMeasure(f"gh could not run ({type(err).__name__})")
    if proc.returncode != 0:
        code = http_status(proc.stderr)
        if code == 404:
            raise NotFound()
        raise CannotMeasure(f"gh api exited {proc.returncode}" + (f" (HTTP {code})" if code else ""))
    try:
        return json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise CannotMeasure("a GitHub response is not JSON")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise CannotMeasure(f"the CI host answered a redirect (HTTP {code}), not followed: it would re-send the "
                            "credentials (an Access login page means the service token was refused)")


def read_credentials(path):
    """Exactly the three named keys, by allowlist; a value never reaches a message."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise CannotMeasure(f"no readable credential file at CI_CREDENTIALS ({type(err).__name__})")
    got = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key in CRED_KEYS:
            got[key] = value.strip().strip('"').strip("'")
    missing = [k for k in CRED_KEYS if not got.get(k)]
    if missing:
        raise CannotMeasure("the credential file lacks " + ", ".join(missing))
    return got


class Woodpecker:
    """GETs to the ci-host's Woodpecker API through Cloudflare Access. The credentials are read at the first call."""

    def __init__(self, base, cred_path, opener=None):
        parts = urllib.parse.urlsplit(base)
        if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment:
            raise CannotMeasure("CI_URL must be https://<host> with no path")
        self.host = parts.netloc.lower()
        self.base = f"https://{parts.netloc}"
        self.cred_path = cred_path
        self.creds = None
        self.opener = opener or urllib.request.build_opener(NoRedirect)

    def get(self, path):
        if self.creds is None:
            self.creds = read_credentials(self.cred_path)
        c = self.creds
        req = urllib.request.Request(self.base + path, headers={
            "CF-Access-Client-Id": c["CF_ACCESS_CLIENT_ID"],
            "CF-Access-Client-Secret": c["CF_ACCESS_CLIENT_SECRET"],
            "Authorization": "Bearer " + c["WOODPECKER_TOKEN"],
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        })
        try:
            with self.opener.open(req, timeout=30) as resp:
                body = resp.read(MAX_BODY)
        except CannotMeasure:
            raise
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise NotFound()
            raise CannotMeasure(f"the CI host answered HTTP {err.code}")
        except Exception as err:  # its type only: a message could carry a request detail
            raise CannotMeasure(f"the CI host could not be read ({type(err).__name__})")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise CannotMeasure("a CI response is not JSON (an Access login page?)")


# ------------------------------------------------------------------------------------------------
# the reads
# ------------------------------------------------------------------------------------------------

def _app(value):
    return value if is_int(value) and value > 0 else None


def required_contexts(gh, repo, base):
    ref = urllib.parse.quote(base, safe="")
    found = set()
    try:
        prot = gh(f"repos/{repo}/branches/{ref}/protection/required_status_checks")
        for chk in field(prot, "checks", (list,), "required_status_checks"):
            found.add((field(chk, "context", (str,), "a required check"), _app(chk.get("app_id"))))
    except NotFound:
        pass  # no classic protection; a ruleset may still require checks
    try:
        rules = gh(f"repos/{repo}/rules/branches/{ref}")
    except NotFound:
        rules = []
    if not isinstance(rules, list):
        raise CannotMeasure("the branch rules are not a JSON list")
    for rule in rules:
        if isinstance(rule, dict) and rule.get("type") == "required_status_checks":
            params = field(rule, "parameters", (dict,), "a required_status_checks rule")
            for chk in field(params, "required_status_checks", (list,), "a ruleset's parameters"):
                found.add((field(chk, "context", (str,), "a ruleset check"), _app(chk.get("integration_id"))))
    if not found:
        raise CannotMeasure("the base branch requires no context: there is nothing to prove (R92)")
    return sorted(found, key=lambda t: (t[0], t[1] or 0))


def paged(gh, path, key=None):
    items = []
    sep = "&" if "?" in path else "?"
    for page in range(1, MAX_PAGES + 1):
        resp = gh(f"{path}{sep}per_page={PER_PAGE}&page={page}")
        batch = field(resp, key, (list,), path.split("?")[0]) if key else resp
        if not isinstance(batch, list):
            raise CannotMeasure(f"{path.split('?')[0]}: not a JSON list")
        items.extend(batch)
        if len(batch) < PER_PAGE:
            return items
    raise CannotMeasure(f"{path.split('?')[0]}: more than {MAX_PAGES} pages")


def judge_witness(head, run, cid):
    """The gate witness's App check run (O276): no Actions job, so its own head_sha, status and conclusion."""
    where = f"check run {cid}"
    if field(run, "head_sha", (str,), where) != head:
        return "FORGED", f"check run {cid} ran on another commit, not the head"
    status, concl = field(run, "status", (str,), where), run.get("conclusion")
    if status != "completed" or concl != "success":
        return "UNTRUSTED", f"check run {cid} reads {clean(status)}/{clean(concl)}"
    return "TRUSTED", f"gate-witness app {WITNESS_APP} (ci-host, check run {cid})"


def judge_check_run(gh, repo, head, run):
    cid = field(run, "id", (int,), "a check run")
    app_id = field(field(run, "app", (dict,), f"check run {cid}"), "id", (int,), f"check run {cid}'s app")
    if app_id == WITNESS_APP and run.get("name") == WITNESS_CTX:
        return judge_witness(head, run, cid)
    if app_id != GH_ACTIONS_APP:
        return "UNTRUSTED", f"check run {cid} is from app {app_id}, not GitHub Actions ({GH_ACTIONS_APP}): no runner to read"
    job = gh(f"repos/{repo}/actions/jobs/{cid}")
    where = f"job {cid}"
    if field(job, "head_sha", (str,), where) != head:
        return "FORGED", f"job {cid} ran on another commit, not the head"
    status, concl = field(job, "status", (str,), where), job.get("conclusion")
    if status != "completed" or concl != "success":
        return "UNTRUSTED", f"job {cid} reads {clean(status)}/{clean(concl)}"
    rname = field(job, "runner_name", (str,), where)
    gid = field(job, "runner_group_id", (int,), where)
    gname = field(job, "runner_group_name", (str,), where)
    labels = job.get("labels") if isinstance(job.get("labels"), list) else []
    if gid == 0 and gname == "GitHub Actions":
        return "TRUSTED", f"github-hosted {clean(rname)} (job {cid})"
    if rname in TRUSTED_SELF_HOSTED and "self-hosted" in labels:
        return "TRUSTED", f"self-hosted {clean(rname)} (job {cid})"
    return "UNTRUSTED", (f"job {cid} ran on runner '{clean(rname)}' (group {gid} '{clean(gname)}'), outside the "
                         "trusted tier")


def cancelled(workflows):
    for wf in workflows:
        if not isinstance(wf, dict):
            continue
        steps = wf.get("children") if isinstance(wf.get("children"), list) else []
        for item in [wf] + steps:
            if isinstance(item, dict) and str(item.get("error", "")).strip().lower() in ("canceled", "cancelled"):
                return True
    return False


def agent_row(wp, aid, cache):
    """(name, system) for an agent row. The row carries its agent token: only these two facts are kept."""
    if aid not in cache:
        try:
            row = wp.get(f"/api/agents/{aid}")
        except NotFound:
            cache[aid] = ("<no row>", False)
            return cache[aid]
        where = f"agent {aid}"
        name = field(row, "name", (str,), where)
        system = field(row, "owner_id", (int,), where) == -1 and field(row, "org_id", (int,), where) == -1
        cache[aid] = (name, system)
    return cache[aid]


def source_text(gh, repo, path, ref):
    row = gh(f"repos/{repo}/contents/{path}?ref={urllib.parse.quote(ref, safe='')}")
    if field(row, "encoding", (str,), "base source") != "base64":
        raise CannotMeasure("base source is not base64 encoded")
    return decode_source(field(row, "content", (str,), "base source"))


def decode_source(data):
    try:
        return base64.b64decode("".join(data.split()), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        raise CannotMeasure("pipeline source is not valid base64 UTF-8")


def base_jobs(text):
    inside, jobs = False, []
    for line in text.splitlines():
        if line == "jobs:":
            if inside:
                raise CannotMeasure("base workflow has duplicate jobs mappings")
            inside = True
        elif inside and line and not line[0].isspace() and not line.startswith("#"):
            break
        elif inside:
            match = re.fullmatch(r"  ([A-Za-z0-9_-]+):(?:\s*#.*)?", line)
            if match:
                jobs.append(match.group(1))
    if not jobs or len(jobs) != len(set(jobs)):
        raise CannotMeasure("base workflow has no jobs or duplicate job ids")
    result = set(jobs) - SKIP_JOBS
    if not result:
        raise CannotMeasure("base workflow has no runnable jobs")
    return result


# Every line break Python's splitlines() or a YAML reader knows, but LF. One inside a `#` line would end that comment
# for YAML and leave the rest live, so splitting on LF alone needs this refusal to stay honest.
OTHER_BREAKS = re.compile("[\r\x0b\x0c\x1c\x1d\x1e\x85  ]")


def pipeline_lines(text):
    """The lines the grammar judges. A blank is a space and a comment starts after spaces, as YAML's indentation reads
    them: Python's strip() and isspace() also take U+00A0 and its kind, which YAML folds into the command above, so
    `<NBSP># || true` read as a comment here and ran as `|| true` in sh (O178 fix round, M1). Anything else goes to the
    grammar, whose lines are exact and printable ASCII."""
    # Woodpecker fills variables across the raw text before it parses YAML, so a `$` in a comment may not stay a comment.
    if OTHER_BREAKS.search(text) or "$" in text:
        return None
    return [(n, line) for n, line in enumerate(text.split("\n"), 1)
            if line.strip(" ") and not line.lstrip(" ").startswith("#")]


def check_pipeline(config, base_config, jobs, children, event="pull_request"):
    """Closed grammar: no YAML aliases, tags, scalar tricks or unjudged commands."""
    lines, baseline = pipeline_lines(config), pipeline_lines(base_config)
    if lines is None or baseline is None:
        if "$" in config + base_config:
            return "UNTRUSTED", "check config or its base holds a `$`, which the engine fills before it parses YAML"
        return "UNTRUSTED", "check config contains a line break other than LF"
    def split(rows):
        for i, (_, line) in enumerate(rows):
            if line == "steps:":
                return rows[:i + 1], rows[i + 1:]
        return rows, []
    prefix, blocks = split(lines)
    base_prefix, _ = split(baseline)
    if [line for _, line in prefix] != [line for _, line in base_prefix] or not blocks:
        return "UNTRUSTED", "check config when/clone prefix differs from the base, or steps are absent"
    found, i = set(), 0
    while i < len(blocks):
        number, line = blocks[i]
        match = re.fullmatch(r"  - name: ([A-Za-z0-9_-]+)", line)
        if not match:
            return "UNTRUSTED", f"check config grammar refused at line {number}"
        name = match.group(1)
        length = 5 if name == "secret-scan" else 7
        block = [value for _, value in blocks[i:i + length]]
        expected = [line, None, "    commands:",
                    f"      - python3 -I scripts/run-ci-gates.py --job {name}", "    depends_on: []"]
        if name != "secret-scan":
            expected += ["    when:", "      event: pull_request"]
        image_ok = len(block) == length and (
            block[1] == f"    image: {SCAN_IMAGE}" if name == "secret-scan" else
            bool(re.fullmatch(r"    image: ghcr\.io/example-org/agent-ci@sha256:[0-9a-fA-F]{64}", block[1])))
        if (len(block) != length or name in found or not image_ok
                or any(want is not None and got != want for got, want in zip(block, expected))):
            return "UNTRUSTED", f"check config grammar refused at line {number}"
        found.add(name)
        i += length
    if jobs - found:
        return "UNTRUSTED", "check config missing base jobs: " + ",".join(sorted(jobs - found))
    if not isinstance(children, list):
        raise CannotMeasure("check workflow children is not a list")
    steps = {}
    for step in children:
        name = field(step, "name", (str,), "server step")
        if name in steps:
            return "UNTRUSTED", "server has duplicate step names"
        steps[name] = step
    required = found if event == "pull_request" else {"secret-scan"}
    if set(steps) - found - {"clone"}:
        return "UNTRUSTED", "server step is absent from the measured config"
    for name in sorted(required):
        step = steps.get(name)
        if step is None:
            return "UNTRUSTED", f"server missing step {name}"
        if step.get("state") != "success" or not is_int(step.get("exit_code")) or step["exit_code"] != 0:
            return "UNTRUSTED", f"server step {name} did not succeed with exit 0"
    added = sorted(found - jobs)
    return "TRUSTED", "; ".join(f"ADDED {name}" for name in added)


def judge_wp_status(wp, repo, head, wf_name, status, agents, cache, gh=None, base="main", expected_event="pull_request"):
    state = field(status, "state", (str,), "a commit status")
    url = status.get("target_url")
    if not isinstance(url, str) or not url:
        return "FORGED", "the status carries no target_url: it points at no pipeline"
    parts = urllib.parse.urlsplit(url)
    m = WP_PATH.fullmatch(parts.path or "")
    if parts.scheme != "https" or parts.netloc.lower() != wp.host or not m or parts.query or parts.fragment:
        return "FORGED", "the status's target_url is not a pipeline on the ci-host's CI host"
    rid, num = int(m.group(1)), int(m.group(2))
    pid = int(m.group(3)) if m.group(3) else None
    try:
        repo_row = wp.get(f"/api/repos/{rid}")
    except NotFound:
        return "FORGED", f"repo {rid} does not exist on the server"
    if field(repo_row, "full_name", (str,), f"repo {rid}").lower() != repo.lower():
        return "FORGED", f"pipeline {num} belongs to another repository on the server (repo {rid})"
    try:
        pipe = wp.get(f"/api/repos/{rid}/pipelines/{num}")
    except NotFound:
        return "FORGED", f"no pipeline {num} on the server: the status was posted without one"
    where = f"pipeline {num}"
    if field(pipe, "commit", (str,), where) != head:
        return "FORGED", f"pipeline {num} ran on another commit, not the head"
    event = field(pipe, "event", (str,), where)
    if event != expected_event:
        return "FORGED", f"pipeline {num} is a {clean(event)} pipeline, not {expected_event}"
    workflows = pipe.get("workflows") or []
    if not isinstance(workflows, list):
        raise CannotMeasure(f"{where}: workflows is not a list")
    if not any(isinstance(w, dict) and w.get("name") == wf_name for w in workflows):
        return "FORGED", f"pipeline {num} has no workflow '{clean(wf_name)}'"
    if pid is not None and not any(isinstance(w, dict) and w.get("pid") == pid and w.get("name") == wf_name
                                   for w in workflows):
        return "FORGED", f"the target_url's workflow {pid} is not '{clean(wf_name)}'"
    pstatus = field(pipe, "status", (str,), where)
    if state == "success" and pstatus != "success":
        return "FORGED", f"the status reads success, the server reads pipeline {num} {clean(pstatus)}"
    if pstatus != "success":
        if pstatus == "killed" or cancelled(workflows):
            return "UNTRUSTED", (f"pipeline {num} was cancelled (superseded by a newer push; Woodpecker reads it as "
                                 "failure, #89): no verdict")
        return "UNTRUSTED", f"pipeline {num} reads {clean(pstatus)}"
    if state != "success":
        return "UNTRUSTED", f"the status reads {clean(state)} over pipeline {num}"
    bad, ran = [], []
    for wf in workflows:
        wname = clean(field(wf, "name", (str,), f"a workflow of {where}"))
        wstate = field(wf, "state", (str,), f"workflow '{wname}'")
        if wstate != "success":
            bad.append(f"workflow '{wname}' reads {clean(wstate)}")
            continue
        aid = wf.get("agent_id")
        if not is_int(aid) or aid <= 0:
            bad.append(f"workflow '{wname}' names no agent")
            continue
        name, system = agent_row(wp, aid, cache)
        if name in agents and system:
            ran.append(name)
        else:
            bad.append(f"workflow '{wname}' ran on agent {aid} '{clean(name)}' (system row: {'yes' if system else 'no'})")
    if bad:
        return "UNTRUSTED", "; ".join(bad) + "; outside the ci-host's agents"
    extra = ""
    if wf_name == "check":
        jobs = base_jobs(source_text(gh, repo, ".github/workflows/ci.yml", base))
        baseline = source_text(gh, repo, ".woodpecker/check.yml", base)
        entries = wp.get(f"/api/repos/{rid}/pipelines/{num}/config")
        if not isinstance(entries, list):
            raise CannotMeasure("server config is not a list")
        # The server names an entry after the workflow, not the file (measured O178 PF-6: `check`, keys data, hash, name).
        configs = [e for e in entries if isinstance(e, dict) and e.get("name") == wf_name]
        if len(configs) != 1:
            raise CannotMeasure(f"server config does not hold exactly one entry named '{clean(wf_name)}'")
        config = decode_source(field(configs[0], "data", (str,), "server config"))
        matches = [w for w in workflows if w.get("name") == wf_name]
        if len(matches) != 1:
            return "UNTRUSTED", "server has duplicate check workflows"
        verdict, extra = check_pipeline(config, baseline, jobs, matches[0].get("children"), event)
        if verdict != "TRUSTED":
            return verdict, extra
    return "TRUSTED", f"ci-host {','.join(sorted(set(ran)))} (pipeline {num})" + (f"; {extra}" if extra else "")


def evaluate(repo, pr, gh, make_wp, agents_fn, out, expect_head=None, base_override=None):
    if not REPO_RE.fullmatch(repo):
        raise CannotMeasure("the repository must be <owner>/<name>")
    if not is_int(pr) or pr <= 0:
        raise CannotMeasure("the pull request must be a positive number")
    try:
        pull = gh(f"repos/{repo}/pulls/{pr}")
    except NotFound:
        raise CannotMeasure(f"no pull request {pr} in {repo}")
    head = field(field(pull, "head", (dict,), "the pull request"), "sha", (str,), "the pull request's head")
    base = field(field(pull, "base", (dict,), "the pull request"), "ref", (str,), "the pull request's base")
    if not HEX40.fullmatch(head):
        raise CannotMeasure("the pull request's head is not a 40-hex SHA")
    if not REF_RE.fullmatch(base) or ".." in base:
        raise CannotMeasure("the pull request's base is not a plain branch name")
    source_base = base_override or pull["base"].get("sha") or base
    required = required_contexts(gh, repo, base)
    runs = paged(gh, f"repos/{repo}/commits/{head}/check-runs?filter=latest", "check_runs")
    statuses = paged(gh, f"repos/{repo}/commits/{head}/statuses")
    out(f"check-merge-provenance: {repo}#{pr} head {head} ({clean(pull.get('state'))}), "
        f"{len(required)} required context(s)")
    wp, agents, cache = None, None, {}
    tally = {"TRUSTED": 0, "UNTRUSTED": 0, "FORGED": 0}
    for name, app in required:
        verdicts = []
        for run in runs:
            if isinstance(run, dict) and run.get("name") == name and (
                    WP_CTX.fullmatch(name) or app is None or (run.get("app") or {}).get("id") == app):
                verdicts.append(("FORGED", "a Woodpecker context carried by a check run is not a Woodpecker status")
                                if WP_CTX.fullmatch(name) else judge_check_run(gh, repo, head, run))
        mine = [s for s in statuses if isinstance(s, dict) and s.get("context") == name] if app is None else []
        if mine:
            newest = max(mine, key=lambda s: s.get("id") if is_int(s.get("id")) else -1)
            m = WP_CTX.fullmatch(name)
            if m:
                if wp is None:
                    wp, agents = make_wp(), agents_fn()
                verdicts.append(judge_wp_status(wp, repo, head, m.group(1), newest, agents, cache, gh, source_base))
            else:
                verdicts.append(("UNTRUSTED", "a commit status outside Woodpecker: a status is posted with an "
                                              "account token and names no runner"))
        if not verdicts:
            verdicts.append(("UNTRUSTED", "no result for this context on the head"
                             + (f" from app {app}" if app else "")))
        for verdict, why in verdicts:
            out(f"  {verdict:<9} {clean(name)}  {why}")
        tally[max((v for v, _ in verdicts), key=RANK.get)] += 1
    if expect_head is not None and head != expect_head:
        out("  UNTRUSTED head  the pull request head differs from --expect-head")
        tally["UNTRUSTED"] += 1
    out(f"check-merge-provenance: {tally['TRUSTED']} TRUSTED, {tally['UNTRUSTED']} UNTRUSTED, "
        f"{tally['FORGED']} FORGED")
    if tally["FORGED"]:
        out("check-merge-provenance: FAIL - a FORGED result means something posted a status no pipeline backs: "
            "stop and raise it with the lead")
        return 1
    if tally["UNTRUSTED"]:
        out("check-merge-provenance: FAIL - a required context did not run in the trusted tier on the head")
        return 1
    out("check-merge-provenance: PASS - every required context ran in the trusted tier on the head")
    return 0


def run_real(repo, pr, gh, make_wp, agents_fn, out, expect_head=None, base_override=None):
    try:
        return evaluate(repo, pr, gh, make_wp, agents_fn, out, expect_head, base_override)
    except CannotMeasure as err:
        out(f"check-merge-provenance: CANNOT MEASURE - {err}")
        return 2
    except NotFound:
        out("check-merge-provenance: CANNOT MEASURE - a GitHub object it needs answered 404")
        return 2
    except Exception as err:  # its type only, never its message
        out(f"check-merge-provenance: CANNOT MEASURE - unexpected {type(err).__name__}")
        return 2


def read_audit_state(path):
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
        state = {"sha": text, "seen": {}, "noted": []} if HEX40.fullmatch(text) else json.loads(text)
    except (OSError, ValueError):
        raise CannotMeasure("audit state is missing or unreadable; seed it with the reviewed main SHA")
    if (not isinstance(state, dict) or not HEX40.fullmatch(str(state.get("sha", "")))
            or not isinstance(state.get("seen"), dict) or not isinstance(state.get("noted"), list)
            or any(not HEX40.fullmatch(k) or not isinstance(v, (int, float)) or isinstance(v, bool)
                   or not math.isfinite(v) or v < 0 for k, v in state["seen"].items())
            or any(not isinstance(v, str) for v in state["noted"])):
        raise CannotMeasure("audit state has an invalid shape")
    return state


def audit(repo, state_path, pending_minutes, gh, make_wp, agents_fn, out, now=None):
    """The caller may stage state in a temporary file until its PR-text scans succeed."""
    if not REPO_RE.fullmatch(repo) or not is_int(pending_minutes) or pending_minutes <= 0:
        raise CannotMeasure("audit needs a repository and positive pending minutes")
    state = read_audit_state(state_path)
    now = time.time() if now is None else now
    seen, noted = dict(state["seen"]), set(state["noted"])
    alerts, calls, cache = [], [0, 0], {}
    class CountedWP:
        def __init__(self):
            self.client = make_wp()
            self.host = self.client.host

        def get(self, path):
            calls[1] += 1
            return self.client.get(path)

    def report_reads():
        out(f"AUDIT-READS {sum(calls)} REST GETs (GitHub {calls[0]}, Woodpecker {calls[1]})")
    def get(path):
        # A per-run cache also keeps repeated required-context reads out of the shared API budget.
        if path not in cache:
            calls[0] += 1
            cache[path] = gh(path)
        return cache[path]
    def alert(priority, key, message):
        if key not in noted:
            alerts.append((priority, message))
            noted.add(key)
    comparison = get(f"repos/{repo}/compare/{state['sha']}...main")
    status = field(comparison, "status", (str,), "compare")
    if status not in ("ahead", "identical"):
        out("AUDIT-ALERT max main history rewrite; inspect compare before reseeding the audit state")
        report_reads()
        return 1  # keep the old cursor: a rewrite needs an explicit review and reseed
    ahead = field(comparison, "ahead_by", (int,), "compare")
    if ahead < 0 or ahead > 250:
        raise CannotMeasure("audit compare exceeds the 250-commit bound")
    commits = field(comparison, "commits", (list,), "compare")
    head = field(get(f"repos/{repo}/commits/main"), "sha", (str,), "main commit")
    if not HEX40.fullmatch(head):
        raise CannotMeasure("main head is not a 40-hex SHA")
    if (status == "identical" and head != state["sha"]) or (commits and commits[-1].get("sha") != head):
        raise CannotMeasure("main moved during the audit compare; retry")
    by_sha = {field(c, "sha", (str,), "compared commit"): c for c in commits}
    chain, cursor = [], head
    while cursor != state["sha"]:
        if len(chain) >= 250 or not HEX40.fullmatch(cursor):
            raise CannotMeasure("first-parent audit walk exceeds its bound or has an invalid SHA")
        commit = by_sha.get(cursor) or get(f"repos/{repo}/commits/{cursor}")
        parents = field(commit, "parents", (list,), "compared commit")
        if not parents:
            raise CannotMeasure("audit state is not reachable along main's first parents")
        parent = field(parents[0], "sha", (str,), "first parent")
        if not HEX40.fullmatch(parent):
            raise CannotMeasure("first parent is not a 40-hex SHA")
        chain.append((cursor, parent))
        cursor = parent
    merged = []
    for sha, parent in reversed(chain):
        pulls = paged(get, f"repos/{repo}/commits/{sha}/pulls")
        pulls = [p for p in pulls if isinstance(p, dict) and p.get("merged_at")
                 and p.get("merge_commit_sha") == sha and (p.get("base") or {}).get("ref") == "main"]
        if not pulls:
            alert("max", f"{sha}:non-pr", f"main commit {sha} has no merged PR; inspect the commit and break-glass record")
        for pull in pulls:
            number = field(pull, "number", (int,), "merged PR")
            detail = get(f"repos/{repo}/pulls/{number}")
            expected = field(field(detail, "head", (dict,), "merged PR"), "sha", (str,), "merged PR head")
            lines = []
            result = evaluate(repo, number, get, CountedWP, agents_fn, lines.append,
                              expect_head=expected, base_override=parent)
            if result:
                alert("max", f"{sha}:provenance:{number}",
                      f"PR {number} merge provenance is FORGED or UNTRUSTED; run check-merge-provenance and inspect the server")
            merged.append(number)
    active = {head: "main"}
    for pull in paged(get, f"repos/{repo}/pulls?state=open&base=main"):
        if not isinstance(pull, dict) or pull.get("draft"):
            continue
        sha = field(field(pull, "head", (dict,), "open PR"), "sha", (str,), "open PR head")
        if not HEX40.fullmatch(sha):
            raise CannotMeasure("open PR has an invalid head SHA")
        active[sha] = "pr"
    required = required_contexts(get, repo, "main")
    wp = None
    for sha, kind in active.items():
        statuses = paged(get, f"repos/{repo}/commits/{sha}/statuses")
        latest = {}
        for row in statuses:
            context = field(row, "context", (str,), "commit status")
            sid = field(row, "id", (int,), "commit status")
            if context not in latest or latest[context]["id"] < sid:
                latest[context] = row
        wp_statuses = [row for context, row in latest.items() if context.startswith("ci/woodpecker/")]
        if not wp_statuses:
            try:
                source_text(get, repo, ".woodpecker/check.yml", sha)
            except NotFound:
                out(f"AUDIT-SKIP {sha} has no check.yml; branch predates the check")
                continue
            first = seen.setdefault(sha, now)
            if now - first >= pending_minutes * 60:
                alert("high", f"{sha}:absent", f"head {sha} has no Woodpecker status after grace; inspect webhook deliveries using the runbook allowlist")
        contexts = ["ci/woodpecker/push/check"] if kind == "main" else [name for name, _ in required]
        for context in contexts:
            row = latest.get(context)
            if row is None:
                continue
            state_word = field(row, "state", (str,), "commit status")
            if state_word == "pending":
                try:
                    stamp = datetime.datetime.fromisoformat(field(row, "created_at", (str,), "pending status").replace("Z", "+00:00"))
                    if stamp.tzinfo is None:
                        raise ValueError()
                except ValueError:
                    raise CannotMeasure("pending status has no valid timezone timestamp")
                if now - stamp.timestamp() >= pending_minutes * 60:
                    alert("high", f"{sha}:pending:{context}", f"head {sha} required check pending past grace; inspect the queue and pipeline")
                continue  # an in-flight run has no verdict yet: only its age can page
            if kind == "main" and context == "ci/woodpecker/push/check":
                if wp is None:
                    wp = CountedWP()
                verdict, _ = judge_wp_status(wp, repo, sha, "check", row, agents_fn(), {}, get, sha, "push")
                if verdict != "TRUSTED":
                    alert("max", f"{sha}:push-check", f"main head {sha} push/check is not trusted success; inspect the secret scan and server pipeline")
    # Keep observations only for current heads. The cursor owns historical merge de-duplication.
    next_state = {"sha": head, "seen": {sha: stamp for sha, stamp in seen.items() if sha in active},
                  "noted": sorted(key for key in noted if key.split(":", 1)[0] in active)}
    target = Path(state_path)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(json.dumps(next_state, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, target)
    except OSError:
        raise CannotMeasure("audit state could not be saved")
    for number in merged:
        out(f"AUDIT-MERGED {number}")
    for priority, message in alerts:
        out(f"AUDIT-ALERT {priority} {clean(message, 500)}")
    report_reads()
    return 1 if alerts else 0


def run_audit(repo, state_path, pending_minutes, gh, make_wp, agents_fn, out, now=None):
    try:
        return audit(repo, state_path, pending_minutes, gh, make_wp, agents_fn, out, now)
    except (CannotMeasure, NotFound) as err:
        message = str(err) if isinstance(err, CannotMeasure) else "an audit API object answered 404"
        out(f"check-merge-provenance: CANNOT MEASURE - {message}")
        return 2
    except Exception as err:
        out(f"check-merge-provenance: CANNOT MEASURE - unexpected {type(err).__name__}")
        return 2


# ------------------------------------------------------------------------------------------------
# the self-test: fixture JSON shaped on GitHub's and Woodpecker's own fields; no gh, no network
# ------------------------------------------------------------------------------------------------

FX_REPO = "o/r"
FX_HEAD = "a" * 40
FX_OTHER = "b" * 40
FX_HOST = "ci.example.test"
FX_AGENTS = frozenset({"agent-b", "agent-a"})
SENTINELS = ("SENTINEL-AGENT-TOKEN-1", "SENTINEL-CF-ID-2", "SENTINEL-CF-SECRET-3", "SENTINEL-WP-PAT-4")
CTX_WP, CTX_GH, CTX_SH = "ci/woodpecker/pr/build", "Lint everything", "runner gate"


def fx_world():
    gh_hosted = {"head_sha": FX_HEAD, "status": "completed", "conclusion": "success", "runner_name": "GitHub Actions 7",
                 "runner_group_id": 0, "runner_group_name": "GitHub Actions", "labels": ["ubuntu-latest"]}
    self_hosted = {"head_sha": FX_HEAD, "status": "completed", "conclusion": "success", "runner_name": "self-hosted-runner",
                   "runner_group_id": 1, "runner_group_name": "Default", "labels": ["self-hosted", "Linux", "X64"]}
    return {
        "gh": {
            f"repos/{FX_REPO}/pulls/7": {"number": 7, "state": "open", "head": {"sha": FX_HEAD}, "base": {"ref": "main"}},
            f"repos/{FX_REPO}/branches/main/protection/required_status_checks": {"strict": True, "checks": [
                {"context": CTX_WP, "app_id": None}, {"context": CTX_GH, "app_id": GH_ACTIONS_APP},
                {"context": CTX_SH, "app_id": GH_ACTIONS_APP}]},
            f"repos/{FX_REPO}/rules/branches/main": [],
            f"repos/{FX_REPO}/commits/{FX_HEAD}/check-runs": {"total_count": 2, "check_runs": [
                {"id": 101, "name": CTX_GH, "head_sha": FX_HEAD, "app": {"id": GH_ACTIONS_APP, "slug": "github-actions"}},
                {"id": 102, "name": CTX_SH, "head_sha": FX_HEAD, "app": {"id": GH_ACTIONS_APP, "slug": "github-actions"}}]},
            f"repos/{FX_REPO}/commits/{FX_HEAD}/statuses": [
                {"id": 900, "context": CTX_WP, "state": "success",
                 "target_url": f"https://{FX_HOST}/repos/3/pipeline/1234/1"},
                {"id": 899, "context": CTX_WP, "state": "pending",
                 "target_url": f"https://{FX_HOST}/repos/3/pipeline/1234/1"}],
            f"repos/{FX_REPO}/actions/jobs/101": gh_hosted,
            f"repos/{FX_REPO}/actions/jobs/102": self_hosted,
        },
        "wp": {
            "/api/repos/3": {"id": 3, "full_name": FX_REPO},
            "/api/repos/3/pipelines/1234": {
                "number": 1234, "event": "pull_request", "status": "success", "commit": FX_HEAD, "errors": [],
                "workflows": [{"id": 51, "pid": 1, "name": "build", "state": "success", "agent_id": 5, "children": [
                    {"name": "clone", "state": "success", "exit_code": 0},
                    {"name": "test", "state": "success", "exit_code": 0}]}]},
            "/api/agents/5": {"id": 5, "name": "agent-a", "owner_id": -1, "org_id": -1, "token": SENTINELS[0]},
        },
    }


def fx_check_world():
    world = fx_world()
    context = "ci/woodpecker/pr/check"
    world["gh"][f"repos/{FX_REPO}/branches/main/protection/required_status_checks"]["checks"] = [
        {"context": context, "app_id": None}]
    for status in world["gh"][f"repos/{FX_REPO}/commits/{FX_HEAD}/statuses"]:
        status["context"] = context
    workflow = world["wp"]["/api/repos/3/pipelines/1234"]["workflows"][0]
    workflow["name"] = "check"
    workflow["children"] = [{"name": name, "state": "success", "exit_code": 0}
                            for name in ("clone", "lint", "secret-scan")]
    config = "when:\n  - event: pull_request\n    branch: main\n  - event: push\n    branch: main\nclone:\n  - name: clone\nsteps:\n"
    for job in ("lint", "secret-scan"):
        image = SCAN_IMAGE if job == "secret-scan" else "ghcr.io/example-org/agent-ci@sha256:" + "a" * 64
        config += (f"  - name: {job}\n    image: {image}"
                   + f"\n    commands:\n      - python3 -I scripts/run-ci-gates.py --job {job}\n    depends_on: []\n")
        if job != "secret-scan":
            config += "    when:\n      event: pull_request\n"
    def encoded(text):
        return base64.b64encode(text.encode()).decode()
    for path, text in ((".github/workflows/ci.yml", "jobs:\n  push-proof:\n  lint:\n  secret-scan:\n"),
                       (".woodpecker/check.yml", config)):
        world["gh"][f"repos/{FX_REPO}/contents/{path}"] = {"encoding": "base64", "content": encoded(text)}
    world["wp"]["/api/repos/3/pipelines/1234/config"] = [
        {"name": "check", "hash": "c" * 64, "data": encoded(config)}]
    return world


class FakeGH:
    def __init__(self, table):
        self.table, self.calls = table, []

    def __call__(self, path):
        self.calls.append(path)
        base, _, query = path.partition("?")
        if "page=" in query and "page=1" not in query.split("&"):
            return {"check_runs": []} if base.endswith("/check-runs") else []
        if base not in self.table:
            raise NotFound()
        return json.loads(json.dumps(self.table[base]))


class FakeWP:
    def __init__(self, table):
        self.table, self.calls, self.host = table, [], FX_HOST

    def get(self, path):
        self.calls.append(path)
        if path not in self.table:
            raise NotFound()
        return json.loads(json.dumps(self.table[path]))


class SelfTest:
    def __init__(self):
        self.groups = {"F": 0, "R": 0, "G": 0}
        self.fails = 0
        self.texts = []

    def check(self, cid, desc, good, why=""):
        if good:
            self.groups[cid[0]] += 1
            say(f"  [PASS] {cid} {desc}")
        else:
            self.fails += 1
            say(f"  [FAIL] {cid} {desc}: {why}")

    def run_world(self, world, wp_made=None):
        lines, gh, made = [], FakeGH(world["gh"]), []

        def make_wp():
            made.append(1)
            return FakeWP(world["wp"])
        rc = run_real(FX_REPO, 7, gh, make_wp, lambda: FX_AGENTS, lines.append)
        text = "\n".join(lines)
        self.texts.append(text)
        if wp_made is not None:
            wp_made.append(len(made))
        return rc, text

    def red(self, cid, desc, mutate, context, verdict, needles):
        world = fx_world()
        mutate(world)
        rc, text = self.run_world(world)
        line = next((ln for ln in text.splitlines() if ln.startswith(f"  {verdict:<9} {context}  ")), None)
        miss = [n for n in needles if line is None or n not in line]
        self.check(cid, desc, rc == 1 and line is not None and not miss,
                   f"rc={rc} (want 1) line={line!r} missing={miss} :: {text[-600:]!r}")

    def run(self):
        H = FX_HEAD

        def wp_pipe(w):
            return w["wp"]["/api/repos/3/pipelines/1234"]

        def gh_status(w):
            return w["gh"][f"repos/{FX_REPO}/commits/{H}/statuses"][0]

        # ---- G1: the positive control (a check that always says FAIL fails here)
        rc, text = self.run_world(fx_world())
        need = (f"  TRUSTED   {CTX_WP}  ci-host agent-a (pipeline 1234)",
                f"  TRUSTED   {CTX_GH}  github-hosted GitHub Actions 7 (job 101)",
                f"  TRUSTED   {CTX_SH}  self-hosted self-hosted-runner (job 102)",
                "3 TRUSTED, 0 UNTRUSTED, 0 FORGED", "PASS - every required context")
        miss = [n for n in need if n not in text]
        self.check("G1", "the clean mix (a ci-host pipeline, a GitHub-hosted job, self-hosted-runner) reads PASS, exit 0",
                   rc == 0 and not miss, f"rc={rc} missing={miss} :: {text!r}")

        # ---- the five forgeries the WO names (the --min-cases floor counts these)
        def f1(w):
            gh_status(w)["target_url"] = f"https://{FX_HOST}/repos/3/pipeline/9999/1"
        self.red("F1", "(a) a forged status that points at no pipeline -> FORGED", f1, CTX_WP, "FORGED",
                 ("no pipeline 9999",))

        def f2(w):
            wp_pipe(w)["commit"] = FX_OTHER
        self.red("F2", "(b) a pipeline on another commit -> FORGED", f2, CTX_WP, "FORGED", ("another commit",))

        def f3(w):
            pipe = wp_pipe(w)
            pipe["workflows"] = [dict(pipe["workflows"][0], agent_id=7),
                                 {"id": 52, "pid": 2, "name": "extra", "state": "success", "agent_id": 8}]
            w["wp"]["/api/agents/7"] = {"id": 7, "name": "agent-b", "owner_id": 1, "org_id": -1,
                                        "token": SENTINELS[0]}
            w["wp"]["/api/agents/8"] = {"id": 8, "name": "agent-node", "owner_id": -1, "org_id": -1,
                                        "token": SENTINELS[0]}
        self.red("F3", "(c) workflows on unknown agents: a ci-host NAME on an individual-token row, and a system row "
                       "with a foreign name -> UNTRUSTED, both named", f3, CTX_WP, "UNTRUSTED",
                 ("agent 7 'agent-b' (system row: no)", "agent 8 'agent-node' (system row: yes)"))

        def f4(w):
            w["gh"][f"repos/{FX_REPO}/actions/jobs/102"]["runner_name"] = "node-runner"
        self.red("F4", "(d) an Actions job on a self-hosted runner outside the set -> UNTRUSTED", f4, CTX_SH,
                 "UNTRUSTED", ("runner 'node-runner' (group 1 'Default')", "outside the trusted tier"))

        def f5(w):
            gh_status(w)["state"] = "failure"
            pipe = wp_pipe(w)
            pipe["status"] = "failure"
            pipe["workflows"][0]["state"] = "failure"
            pipe["workflows"][0]["children"][1] = {"name": "test", "state": "failure", "exit_code": 126,
                                                   "error": "Canceled"}
        self.red("F5", "(e) a superseded pipeline that reads as failure (#89) -> UNTRUSTED, named a cancel", f5,
                 CTX_WP, "UNTRUSTED", ("cancelled", "#89", "no verdict"))

        # ---- the other refusals, one per branch of the judges
        def r1(w):
            wp_pipe(w)["status"] = "failure"
        self.red("R1", "a status that reads success over a failed pipeline -> FORGED", r1, CTX_WP, "FORGED",
                 ("the status reads success, the server reads pipeline 1234 failure",))

        def r2(w):
            gh_status(w)["target_url"] = "https://ci.attacker.test/repos/3/pipeline/1234/1"
        self.red("R2", "a target_url on another host -> FORGED", r2, CTX_WP, "FORGED", ("not a pipeline on the ci-host",))

        def r3(w):
            w["wp"]["/api/repos/3"]["full_name"] = "o/other"
        self.red("R3", "a pipeline of another repository -> FORGED", r3, CTX_WP, "FORGED", ("another repository",))

        def r4(w):
            wp_pipe(w)["event"] = "push"
        self.red("R4", "a push pipeline behind a pull-request context -> FORGED", r4, CTX_WP, "FORGED",
                 ("a push pipeline",))

        def r5(w):
            w["gh"][f"repos/{FX_REPO}/actions/jobs/101"]["head_sha"] = FX_OTHER
        self.red("R5", "an Actions job on another commit -> FORGED", r5, CTX_GH, "FORGED", ("another commit",))

        def r6(w):
            job = w["gh"][f"repos/{FX_REPO}/actions/jobs/101"]
            job["runner_group_id"], job["runner_group_name"] = 1, "Default"
        self.red("R6", "a GitHub-hosted-looking runner NAME in a self-hosted group -> UNTRUSTED (the group decides)",
                 r6, CTX_GH, "UNTRUSTED", ("group 1 'Default'",))

        def r7(w):
            w["gh"][f"repos/{FX_REPO}/commits/{H}/check-runs"]["check_runs"][0]["app"] = {"id": 999, "slug": "x"}
        self.red("R7", "a required name from another app than the pinned one -> UNTRUSTED, no result", r7, CTX_GH,
                 "UNTRUSTED", ("no result for this context on the head from app 15368",))

        def r8(w):
            w["gh"][f"repos/{FX_REPO}/branches/main/protection/required_status_checks"]["checks"].append(
                {"context": "deploy-preview", "app_id": None})
            w["gh"][f"repos/{FX_REPO}/commits/{H}/statuses"].append(
                {"id": 901, "context": "deploy-preview", "state": "success", "target_url": "https://x.test/"})
        self.red("R8", "a commit status outside Woodpecker -> UNTRUSTED (a status names no runner)", r8,
                 "deploy-preview", "UNTRUSTED", ("names no runner",))

        def r9(w):
            w["gh"][f"repos/{FX_REPO}/actions/jobs/101"]["conclusion"] = "failure"
        self.red("R9", "a failed Actions job -> UNTRUSTED", r9, CTX_GH, "UNTRUSTED", ("completed/failure",))

        def r10(w):
            w["gh"][f"repos/{FX_REPO}/commits/{H}/check-runs"]["check_runs"].append(
                {"id": 103, "name": CTX_GH, "head_sha": H, "app": {"id": GH_ACTIONS_APP}})
            w["gh"][f"repos/{FX_REPO}/actions/jobs/103"] = dict(w["gh"][f"repos/{FX_REPO}/actions/jobs/101"],
                                                                runner_name="laptop", runner_group_id=1,
                                                                runner_group_name="Default", labels=["self-hosted"])
        self.red("R10", "two results for one context, one off-tier -> UNTRUSTED (every result must be trusted)", r10,
                 CTX_GH, "UNTRUSTED", ("runner 'laptop'",))

        # ---- O276 (policy 749): the gate witness's App check run, beside the clean mix; no Actions job is served for it,
        # so a judge that reads one exits 2 and every case below fails
        def witness(w, name=WITNESS_CTX, pinned=WITNESS_APP, **run):
            w["gh"][f"repos/{FX_REPO}/branches/main/protection/required_status_checks"]["checks"].append(
                {"context": name, "app_id": pinned})
            w["gh"][f"repos/{FX_REPO}/commits/{H}/check-runs"]["check_runs"].append(dict(
                {"id": 104, "name": name, "head_sha": H, "status": "completed", "conclusion": "success",
                 "app": {"id": WITNESS_APP, "slug": "ci-stack-gate-witness"}}, **run))
        world = fx_world()
        witness(world)
        rc, text = self.run_world(world)
        need = (f"  TRUSTED   {WITNESS_CTX}  gate-witness app {WITNESS_APP} (ci-host, check run 104)",
                f"  TRUSTED   {CTX_GH}  github-hosted GitHub Actions 7 (job 101)",
                "4 TRUSTED, 0 UNTRUSTED, 0 FORGED", "PASS - every required context")
        miss = [n for n in need if n not in text]
        self.check("G25", "the App-pinned gate-witness check run (success, on the head) reads TRUSTED with no Actions "
                          "job, beside the clean mix, exit 0", rc == 0 and not miss, f"rc={rc} missing={miss} :: {text!r}")
        self.red("F46", "the witness's name from another app, the requirement unpinned so the run reaches the judge -> "
                        "UNTRUSTED", lambda w: witness(w, pinned=None, app={"id": 999, "slug": "x"}), WITNESS_CTX,
                 "UNTRUSTED", ("check run 104 is from app 999, not GitHub Actions",))
        self.red("F47", "another check name from the witness's app -> UNTRUSTED (the pin is one name)",
                 lambda w: witness(w, name="ci-stack/other"), "ci-stack/other", "UNTRUSTED",
                 (f"check run 104 is from app {WITNESS_APP}, not GitHub Actions",))
        self.red("F48", "the witness's check run on another commit -> FORGED", lambda w: witness(w, head_sha=FX_OTHER),
                 WITNESS_CTX, "FORGED", ("check run 104 ran on another commit",))
        self.red("F49", "a failed witness check run -> UNTRUSTED", lambda w: witness(w, conclusion="failure"),
                 WITNESS_CTX, "UNTRUSTED", ("check run 104 reads completed/failure",))

        # ---- the controls
        world = fx_world()
        world["gh"][f"repos/{FX_REPO}/branches/main/protection/required_status_checks"]["checks"] = []
        rc, text = self.run_world(world)
        self.check("G2", "a base branch that requires nothing -> exit 2 (R92: a check finding nothing fails)",
                   rc == 2 and "requires no context" in text, f"rc={rc} :: {text!r}")

        world = fx_world()
        del world["gh"][f"repos/{FX_REPO}/branches/main/protection/required_status_checks"]
        world["gh"][f"repos/{FX_REPO}/rules/branches/main"] = [
            {"type": "pull_request", "parameters": {}},
            {"type": "required_status_checks", "parameters": {"required_status_checks": [
                {"context": CTX_GH, "integration_id": GH_ACTIONS_APP}]}}]
        made = []
        rc, text = self.run_world(world, wp_made=made)
        self.check("G3", "a ruleset-only repository (no classic protection) reads its required check, and an "
                         "Actions-only one never opens the CI client (no credential read)",
                   rc == 0 and made == [0] and "1 required context(s)" in text and "1 TRUSTED" in text,
                   f"rc={rc} made={made} :: {text!r}")

        self.control_audit()
        self.control_check_pipeline()
        self.control_clients()
        self.control_derivation()

        leaked = [s for s in SENTINELS if any(s in t for t in self.texts)]
        self.check("G9", f"no token or credential value in any output of the {len(self.texts)} runs above",
                   not leaked and len(self.texts) >= 16, f"leaked={leaked} runs={len(self.texts)}")

    def control_audit(self):
        now = 2000000000
        prefix = f"repos/{FX_REPO}"
        def world():
            value = fx_check_world()
            value["gh"][f"{prefix}/compare/{FX_HEAD}...main"] = {"status": "identical", "ahead_by": 0, "commits": []}
            value["gh"][f"{prefix}/commits/main"] = {"sha": FX_HEAD}
            value["gh"][f"{prefix}/pulls"] = []
            pipe = json.loads(json.dumps(value["wp"]["/api/repos/3/pipelines/1234"]))
            pipe["event"] = "push"
            pipe["workflows"][0]["children"] = [{"name": "secret-scan", "state": "success", "exit_code": 0}]
            value["wp"]["/api/repos/3/pipelines/2234"] = pipe
            value["wp"]["/api/repos/3/pipelines/2234/config"] = value["wp"]["/api/repos/3/pipelines/1234/config"]
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"].append(
                {"id": 1000, "context": "ci/woodpecker/push/check", "state": "success",
                 "target_url": f"https://{FX_HOST}/repos/3/pipeline/2234/1"})
            return value
        with tempfile.TemporaryDirectory(prefix="cmp-audit-") as folder:
            path = Path(folder) / "state"
            def run(value, seed=FX_HEAD, at=now, client=None):
                if seed is not None:
                    path.write_text(seed if isinstance(seed, str) else json.dumps(seed), encoding="utf-8")
                lines = []
                gh = client or FakeGH(value["gh"])
                rc = run_audit(FX_REPO, str(path), 30, gh, lambda: FakeWP(value["wp"]), lambda: FX_AGENTS,
                               lines.append, at)
                text = "\n".join(lines)
                self.texts.append(text)
                return rc, text, gh
            rc, text, _ = run(world())
            reads = re.search(r"AUDIT-READS ([0-9]+)", text)
            count = int(reads.group(1)) if reads else -1  # a run that never reached the count stays a named red
            self.check("G14", f"idle successful audit counts both clients: {count} REST GETs, below 30",
                       rc == 0 and count == 12 and "GitHub 8, Woodpecker 4" in text, text)
            path.unlink()
            rc, text, _ = run(world(), None)
            self.check("F19", "absent audit state is cannot-measure", rc == 2 and "state is missing" in text, text)
            rc, text, _ = run(world(), "invalid")
            self.check("F20", "malformed state is cannot-measure", rc == 2, text)
            for case, stamp in (("F31", float("nan")), ("F32", float("inf")), ("F33", -1)):
                rc, text, _ = run(world(), {"sha": FX_HEAD, "seen": {FX_HEAD: stamp}, "noted": []})
                self.check(case, "nonfinite or negative observation timestamp is cannot-measure",
                           rc == 2 and "invalid shape" in text, text)
            value = world()
            value["gh"][f"{prefix}/compare/{FX_HEAD}...main"]["status"] = "diverged"
            rc, text, _ = run(value)
            self.check("F21", "history rewrite pages max without advancing state", rc == 1 and "AUDIT-ALERT max" in text and path.read_text() == FX_HEAD, text)
            value = world()
            value["gh"][f"{prefix}/compare/{FX_HEAD}...main"]["ahead_by"] = 251
            rc, text, _ = run(value)
            self.check("F22", "more than 250 commits is cannot-measure", rc == 2 and "250-commit" in text, text)
            value = world()
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"] = []
            rc, text, _ = run(value)
            self.check("G15", "absence starts from auditor observation, without a first-run page", rc == 0 and "AUDIT-ALERT" not in text, text)
            rc, text, _ = run(value, None, now + 1800)
            self.check("F23", "missing webhook/status past grace pages high", rc == 1 and "AUDIT-ALERT high" in text and "no Woodpecker status" in text, text)
            rc, text, _ = run(value, None, now + 2400)
            self.check("G16", "absence alert is once per head per cause", rc == 0 and "AUDIT-ALERT" not in text, text)
            value = world()
            value["gh"][f"{prefix}/pulls"] = [{"number": 8, "draft": False, "head": {"sha": FX_OTHER}}]
            value["gh"][f"{prefix}/commits/{FX_OTHER}/statuses"] = []
            rc, text, _ = run(value, {"sha": FX_HEAD, "seen": {FX_OTHER: now - 1900}, "noted": []})
            self.check("F24", "open non-draft PR with absent status also pages high", rc == 1 and "AUDIT-ALERT high" in text, text)
            value["gh"][f"{prefix}/pulls"][0]["draft"] = True
            rc, text, _ = run(value)
            self.check("G17", "draft PR is not watched", rc == 0 and "AUDIT-ALERT" not in text, text)
            value = world()
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"] = []
            del value["gh"][f"{prefix}/contents/.woodpecker/check.yml"]
            rc, text, _ = run(value, {"sha": FX_HEAD, "seen": {FX_HEAD: now - 1900}, "noted": []})
            self.check("G18", "pre-check branch is named and not paged for absence", rc == 0 and "AUDIT-SKIP" in text, text)
            value = world()
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"][-1].update(state="pending", created_at="2000-01-01T00:00:00Z")
            rc, text, _ = run(value)
            self.check("F25", "main pending past grace pages high, and never max: it has no verdict yet", rc == 1 and "AUDIT-ALERT high" in text and "AUDIT-ALERT max" not in text, text)
            value = world()
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"][-1].update(state="pending", created_at="2033-05-18T03:30:00Z")
            value["wp"]["/api/repos/3/pipelines/2234"]["status"] = "running"
            rc, text, _ = run(value)
            self.check("G20", "main's push scan still running inside the grace pages nothing", rc == 0 and "AUDIT-ALERT" not in text, text)
            value = world()
            value["wp"]["/api/repos/3/pipelines/2234"]["status"] = "failure"
            rc, text, _ = run(value)
            self.check("F26", "main forged success over failed push scan pages max", rc == 1 and "AUDIT-ALERT max" in text, text)
            value = world()
            value["gh"][f"{prefix}/commits/{FX_HEAD}/statuses"][-1]["state"] = "failure"
            value["wp"]["/api/repos/3/pipelines/2234"]["status"] = "failure"
            rc, text, _ = run(value)
            self.check("F35", "main push scan that finished failed pages max and names the secret scan", rc == 1 and "AUDIT-ALERT max" in text and "secret scan" in text, text)
            value = world()
            value["gh"][f"{prefix}/compare/{FX_OTHER}...main"] = {"status": "ahead", "ahead_by": 1,
                "commits": [{"sha": FX_HEAD, "parents": [{"sha": FX_OTHER}]}]}
            value["gh"][f"{prefix}/commits/{FX_HEAD}/pulls"] = []
            rc, text, _ = run(value, FX_OTHER)
            self.check("F27", "non-PR first-parent commit pages max", rc == 1 and "no merged PR" in text, text)
            value["gh"][f"{prefix}/commits/{FX_HEAD}/pulls"] = [{"number": 7, "merged_at": "today", "merge_commit_sha": FX_HEAD,
                                                                           "base": {"ref": "main"}}]
            rc, text, gh = run(value, FX_OTHER)
            self.check("G19", "clean merge emits scan work and derives base jobs from first parent", rc == 0 and "AUDIT-MERGED 7" in text
                       and f"{prefix}/contents/.github/workflows/ci.yml?ref={FX_OTHER}" in gh.calls, text)
            value["wp"]["/api/repos/3/pipelines/1234"]["status"] = "failure"
            rc, text, _ = run(value, FX_OTHER)
            self.check("F28", "forged merged PR is rejudged and pages max", rc == 1 and "merge provenance" in text, text)
            class Denied(FakeGH):
                def __call__(self, request):
                    self.calls.append(request)
                    raise CannotMeasure("gh api exited 1 (HTTP 403)")
            client = Denied({})
            rc, text, _ = run(world(), client=client)
            self.check("F29", "first 403 stops all reads and preserves the state", rc == 2 and len(client.calls) == 1 and path.read_text() == FX_HEAD, text)
            value = world()
            del value["wp"]["/api/repos/3/pipelines/2234/config"]
            rc, text, _ = run(value)
            self.check("F30", "unreadable server config withholds audit heartbeat", rc == 2, text)

    def control_check_pipeline(self):
        context = "ci/woodpecker/pr/check"
        path = "/api/repos/3/pipelines/1234/config"
        pipe = "/api/repos/3/pipelines/1234"
        def change(world, fn):
            entry = world["wp"][path][0]
            entry["data"] = base64.b64encode(fn(decode_source(entry["data"])).encode()).decode()
        rc, text = self.run_world(fx_check_world())
        self.check("G11", "exact check grammar and all base jobs are trusted", rc == 0, text)
        cases = [
            ("missing server step", lambda w: w["wp"][pipe]["workflows"][0]["children"].pop(), "UNTRUSTED"),
            ("commands true", lambda w: change(w, lambda t: t.replace("python3 -I scripts/run-ci-gates.py --job lint", "true")), "UNTRUSTED"),
            ("extra config line", lambda w: change(w, lambda t: t + "environment: {}\n"), "UNTRUSTED"),
            ("changed prefix", lambda w: change(w, lambda t: t.replace("branch: main", "branch: other")), "UNTRUSTED"),
            ("step not successful", lambda w: w["wp"][pipe]["workflows"][0]["children"][1].update(state="failure"), "UNTRUSTED"),
            ("nonzero exit", lambda w: w["wp"][pipe]["workflows"][0]["children"][1].update(exit_code=1), "UNTRUSTED"),
            ("removed base job", lambda w: change(w, lambda t: t[:t.index("  - name: secret-scan")]), "UNTRUSTED"),
            ("carriage return", lambda w: change(w, lambda t: t.replace("steps:", "steps:\r")), "UNTRUSTED"),
            ("duplicate job", lambda w: change(w, lambda t: t + t[t.index("  - name: secret-scan"):]), "UNTRUSTED"),
            ("missing PR-only when", lambda w: change(w, lambda t: t.replace("    when:\n      event: pull_request\n", "")), "UNTRUSTED"),
            ("secret-scan narrowed to PR", lambda w: change(w, lambda t: t + "    when:\n      event: pull_request\n"), "UNTRUSTED"),
        ]
        for index, (desc, mutate, verdict) in enumerate(cases, 6):
            world = fx_check_world()
            mutate(world)
            rc, text = self.run_world(world)
            self.check(f"F{index}", f"check grammar: {desc} is refused", rc == 1 and verdict in text, text)
        world = fx_check_world()
        world["gh"][f"repos/{FX_REPO}/commits/{FX_HEAD}/check-runs"]["check_runs"][0]["name"] = context
        world["gh"][f"repos/{FX_REPO}/commits/{FX_HEAD}/statuses"] = []
        rc, text = self.run_world(world)
        self.check("F17", "a GitHub-hosted job bearing the Woodpecker context is FORGED", rc == 1 and "FORGED" in text, text)
        world = fx_check_world()
        change(world, lambda t: t + t[t.index("  - name: lint"):t.index("  - name: secret-scan")].replace("lint", "added"))
        world["wp"][pipe]["workflows"][0]["children"].append({"name": "added", "state": "success", "exit_code": 0})
        rc, text = self.run_world(world)
        self.check("G12", "added job in exact grammar is explicitly ADDED and allowed", rc == 0 and "ADDED added" in text, text)
        lines = []
        world = fx_check_world()
        rc = run_real(FX_REPO, 7, FakeGH(world["gh"]), lambda: FakeWP(world["wp"]), lambda: FX_AGENTS,
                      lines.append, expect_head=FX_OTHER)
        text = "\n".join(lines)
        self.check("F18", "head mismatch refuses after showing all context verdicts",
                   rc == 1 and "TRUSTED   ci/woodpecker/pr/check" in text and "UNTRUSTED head" in text, text)
        world = fx_check_world()
        world["wp"][path][0]["name"] = ".woodpecker/check.yml"
        rc, text = self.run_world(world)
        self.check("F34", "a server config entry of another name reads CANNOT MEASURE, never a pass",
                   rc == 2 and "exactly one entry named 'check'" in text, text)
        # M1 (O178 fix round): every code point Python reads as a blank or a line break, derived here and never typed
        points = [chr(n) for n in range(sys.maxunicode + 1) if chr(n).isspace() or len(f"a{chr(n)}b".splitlines()) > 1]
        base = decode_source(fx_check_world()["wp"][path][0]["data"])
        kids = fx_check_world()["wp"][pipe]["workflows"][0]["children"]
        def trusted(text):
            return check_pipeline(text, base, {"lint", "secret-scan"}, kids)[0] == "TRUSTED"
        def escapes(points_, make):
            return [f"U+{ord(c):04X}" for c in points_ if trusted(make(c))]
        job = "--job lint"
        self.check("G22", "whitespace controls: the fixture is TRUSTED, 29-odd code points are derived, and a real comment "
                          "or blank line, or a non-breaking space inside a comment, stays TRUSTED",
                   trusted(base) and len(points) > 20 and "\xa0" in points and " " in points
                   and trusted(base.replace(job + "\n", job + "\n        # || true\n\n", 1))
                   and trusted(base.replace(job + "\n", job + "\n        # a\xa0comment\n", 1)), f"{len(points)} point(s)")
        left = escapes([c for c in points if c not in " \n"], lambda c: base.replace(job + "\n", f"{job}\n        {c}# || true\n", 1))
        self.check("F36", f"a comment-looking line led by any of the {len(points) - 2} other blanks is refused", not left, str(left))
        left = escapes(points, lambda c: base.replace(job + "\n", f"--job {c}lint\n", 1))
        self.check("F37", f"any of the {len(points)} inside the command is refused", not left, str(left))
        left = escapes([c for c in points if c != "\n"], lambda c: base.replace(job + "\n", f"{job}{c}\n", 1))
        self.check("F38", f"any of the {len(points) - 1} other blanks closing the command line is refused", not left, str(left))
        breaks = [c for c in points if len(f"a{c}b".splitlines()) > 1]
        left = escapes(breaks, lambda c: base.replace(job + "\n", f"{job}\n        # x{c}      - true\n", 1))
        self.check("F39", f"any of the {len(breaks)} line breaks inside a comment, which would leave its tail live for YAML, "
                          "is refused", not left and "\x85" in breaks, str(left))
        world = fx_check_world()
        change(world, lambda t: re.sub(r"(--job [a-z-]+)\n", lambda m: m.group(1) + "\n        \xa0# || true\n", t))
        rc, text = self.run_world(world)
        self.check("F40", "the whole path: a step whose failure is hidden by <NBSP># || true ends UNTRUSTED, rc 1, never PASS",
                   rc == 1 and "UNTRUSTED" in text and "PASS" not in text, text)
        # N1 (O178 second fix round): each form the engine's substitution reads, in a comment and on a live line
        for cid, desc, plant in (("F41", "a comment holding ${CI_COMMIT_MESSAGE}", f"{job}\n        # ${{CI_COMMIT_MESSAGE}}\n"),
                                 ("F42", "a comment holding a bare $X", f"{job}\n        # $X\n"),
                                 ("F43", "a comment holding $$", f"{job}\n        # $$\n"),
                                 ("F44", "a $ on a live line", "--job l$X\n")):
            world = fx_check_world()
            change(world, lambda t: t.replace(job + "\n", plant, 1))
            rc, text = self.run_world(world)
            self.check(cid, f"{desc} is refused by name, rc 1, never PASS",
                       rc == 1 and "holds a `$`" in text and "PASS" not in text, text)
        verdict = check_pipeline(base, base.replace(job + "\n", f"{job}\n        # $X\n", 1), {"lint", "secret-scan"}, kids)
        self.check("F45", "a $ in the base's copy alone is refused too: until it leaves main, every merge is his hands",
                   verdict[0] == "UNTRUSTED" and "holds a `$`" in verdict[1], str(verdict))
        check_yml, ci_yml = HERE.parents[1] / ".woodpecker" / "check.yml", HERE.parents[1] / ".github" / "workflows" / "ci.yml"
        if check_yml.is_file() and ci_yml.is_file():
            real, real_jobs = check_yml.read_text(encoding="utf-8"), base_jobs(ci_yml.read_text(encoding="utf-8"))
            names = [{"name": n, "state": "success", "exit_code": 0} for n in real_jobs | {"clone"}]
            verdict = check_pipeline(real, real, real_jobs, names)
            bad_image = check_pipeline(real.replace(SCAN_IMAGE, SCAN_IMAGE[:-1] + "0"), real, real_jobs, names)
        else:
            verdict = ("TRUSTED", "")                  # standalone fixture copies carry no repo beside them
            bad_image = ("UNTRUSTED", "")
        self.check("G23", "the real .woodpecker/check.yml stays TRUSTED and a changed scan digest is refused",
                   verdict[0] == "TRUSTED" and bad_image[0] == "UNTRUSTED", str((verdict, bad_image)))
        runner = HERE.with_name("run-ci-gates.py")
        if runner.is_file():
            tree = ast.parse(runner.read_text(encoding="utf-8"))
            nodes = [node.value for node in tree.body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "SKIP_JOBS" for target in node.targets)]
            same = len(nodes) == 1 and isinstance(nodes[0], ast.Call) and ast.literal_eval(nodes[0].args[0]) == SKIP_JOBS
        else:
            same = True  # standalone fixture copies have no sibling runner
        self.check("G13", "SKIP_JOBS matches the runner's constant when beside it", same)

    def control_clients(self):
        tmp = tempfile.mkdtemp(prefix="cmp-st-")
        try:
            cred = Path(tmp) / "creds.env"
            cred.write_text(f"WOODPECKER_TOKEN={SENTINELS[3]}\nCF_ACCESS_CLIENT_ID={SENTINELS[1]}\n"
                            f"CF_ACCESS_CLIENT_SECRET='{SENTINELS[2]}'\nOTHER_KEY=SENTINEL-NOT-READ\n",
                            encoding="utf-8")
            got = read_credentials(cred)
            short = Path(tmp) / "short.env"
            short.write_text(f"CF_ACCESS_CLIENT_ID={SENTINELS[1]}\n", encoding="utf-8")
            try:
                read_credentials(short)
                msg = "no error"
            except CannotMeasure as err:
                msg = str(err)
            self.check("G4", "the credential reader takes exactly the three named keys, and a missing one is named "
                             "by NAME, never a value",
                       sorted(got) == sorted(CRED_KEYS) and got["CF_ACCESS_CLIENT_SECRET"] == SENTINELS[2]
                       and "WOODPECKER_TOKEN" in msg and "CF_ACCESS_CLIENT_SECRET" in msg
                       and not any(s in msg for s in SENTINELS), f"keys={sorted(got)} msg={msg!r}")
            world, lines = fx_check_world(), []
            rc = run_real(FX_REPO, 7, FakeGH(world["gh"]), lambda: Woodpecker(f"https://{FX_HOST}", Path(tmp) / "absent.env"),
                          lambda: FX_AGENTS, lines.append)
            self.check("G21", "no credential file on a Woodpecker context reads CANNOT MEASURE (exit 2), before any request",
                       rc == 2 and any("no readable credential file" in line for line in lines), f"rc={rc} {lines!r}")

            class Opener:
                def __init__(self, exc):
                    self.exc, self.headers = exc, None

                def open(self, req, timeout=None):
                    self.headers = dict(req.header_items())
                    raise self.exc
            boom = Opener(RuntimeError(f"echo {SENTINELS[2]} {SENTINELS[3]}"))
            msgs = []
            for opener in (boom, Opener(urllib.error.HTTPError("u", 403, SENTINELS[2], {}, None)),
                           Opener(urllib.error.HTTPError("u", 404, SENTINELS[2], {}, None))):
                try:
                    Woodpecker(f"https://{FX_HOST}", cred, opener=opener).get("/api/repos/3")
                    msgs.append("no error")
                except CannotMeasure as err:
                    msgs.append(f"CannotMeasure: {err}")
                except NotFound:
                    msgs.append("NotFound")
            sent = boom.headers or {}
            ua = {k.lower(): v for k, v in sent.items()}.get("user-agent")  # urllib stores it as "User-agent"
            self.check("G5", "the CI client sends the three credentials and its named User-Agent as headers, and its "
                             "error paths print none (an exception echoing them, an HTTP 403, a 404 read as absent)",
                       sent.get("Cf-access-client-secret") == SENTINELS[2]
                       and sent.get("Authorization") == "Bearer " + SENTINELS[3] and ua == USER_AGENT
                       and msgs[1] == "CannotMeasure: the CI host answered HTTP 403" and msgs[2] == "NotFound"
                       and msgs[0] == "CannotMeasure: the CI host could not be read (RuntimeError)"
                       and not any(s in m for m in msgs for s in SENTINELS), f"msgs={msgs} headers={sorted(sent)}")

            class Proc:
                def __init__(self, rc, err):
                    self.returncode, self.stdout, self.stderr = rc, b"", err
            gh_msgs = []
            for proc in (Proc(1, b"gh: Not Found (HTTP 404)"),
                         Proc(1, f"gh: Bad credentials {SENTINELS[1]} (HTTP 401)".encode())):
                try:
                    gh_get("repos/o/r/pulls/7", runner=lambda *a, **k: proc, which=lambda n: "gh")
                    gh_msgs.append("no error")
                except NotFound:
                    gh_msgs.append("NotFound")
                except CannotMeasure as err:
                    gh_msgs.append(str(err))
            limited = Proc(1, b"gh: API rate limit exceeded (HTTP 403)")
            world, lines = fx_check_world(), []
            rc = run_real(FX_REPO, 7, lambda p: gh_get(p, runner=lambda *a, **k: limited, which=lambda n: "gh"),
                          lambda: FakeWP(world["wp"]), lambda: FX_AGENTS, lines.append)
            self.check("G24", "a rate-limited GitHub read (HTTP 403 from gh) reads CANNOT MEASURE, exit 2, never absent or a pass",
                       rc == 2 and any("HTTP 403" in line for line in lines), f"rc={rc} {lines!r}")
            redirect, plain = "no error", "no error"
            try:
                NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://login.example.test/")
            except CannotMeasure as err:
                redirect = str(err)
            try:
                Woodpecker(f"http://{FX_HOST}", cred)
            except CannotMeasure as err:
                plain = str(err)
            self.check("G6", "gh's error paths print gh's status only (a 404 read as absent), a redirect is refused, "
                             "and an http:// CI URL is refused",
                       gh_msgs == ["NotFound", "gh api exited 1 (HTTP 401)"] and "not followed" in redirect
                       and "https://" in plain, f"gh={gh_msgs} redirect={redirect!r} plain={plain!r}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def control_derivation(self):
        try:
            real = host_agents()
        except CannotMeasure as err:
            real = f"CannotMeasure: {err}"
        tmp = tempfile.mkdtemp(prefix="cmp-st-")
        try:
            bare = Path(tmp) / "docker-compose.yml"
            bare.write_text("services:\n  x:\n    environment:\n      OTHER: 1\n", encoding="utf-8")
            try:
                host_agents(bare)
                none = "no error"
            except CannotMeasure as err:
                none = str(err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.check("G7", "the ci-host's agents are derived from the real docker-compose.yml (exactly agent-a, "
                         "agent-b and agent-c), and a compose naming none is refused",
                   real == frozenset({"agent-b", "agent-a", "agent-c"}) and "names no WOODPECKER_HOSTNAME" in none,
                   f"real={real!r} none={none!r}")
        argv_bad = []
        for args in ([FX_REPO, "0"], ["not a repo", "7"]):
            lines = []
            rc = run_real(args[0], int(args[1]), FakeGH({}), lambda: None, lambda: FX_AGENTS, lines.append)
            argv_bad.append(rc)
        self.check("G8", "an unvalidated repository or pull-request number exits 2 before any request",
                   argv_bad == [2, 2], f"rcs={argv_bad}")


def self_test(min_cases):
    tripped = []

    def tripwire(*_a, **_k):
        tripped.append(1)
        raise RuntimeError("self-test tripwire: a real process or network call")
    saved = (subprocess.run, subprocess.Popen, urllib.request.urlopen, urllib.request.OpenerDirector.open)
    subprocess.run = subprocess.Popen = urllib.request.urlopen = tripwire
    urllib.request.OpenerDirector.open = tripwire
    try:
        st = SelfTest()
        st.run()
    finally:
        subprocess.run, subprocess.Popen, urllib.request.urlopen, urllib.request.OpenerDirector.open = saved
    st.check("G10", "no real process and no network call ran during the self-test", not tripped,
             f"tripped={len(tripped)}")
    f, r, g = st.groups["F"], st.groups["R"], st.groups["G"]
    say(f"[check-merge-provenance] {f} forgery case(s) proven RED, {r} other refusal(s) RED, {g} control(s) held")
    if st.fails:
        say(f"[check-merge-provenance] self-test FAIL - {st.fails} case(s) failed")
        return 1
    if min_cases is not None and f < min_cases:
        say(f"[check-merge-provenance] self-test FAIL - {f} forgery case(s), below the floor of {min_cases}")
        return 1
    say(f"[check-merge-provenance] self-test PASS - {f} forgery case(s)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Did every required check of a pull request run in the trusted tier?")
    ap.add_argument("repo", nargs="?", help="<owner>/<name>")
    ap.add_argument("pr", nargs="?", type=int, help="the pull request number")
    ap.add_argument("--audit", metavar="REPO", help="judge new main commits and missing/stuck statuses")
    ap.add_argument("--state", help="seeded audit state file")
    ap.add_argument("--pending-minutes", type=int, default=30)
    ap.add_argument("--expect-head", help="require this exact 40-hex PR head")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--min-cases", type=int)
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test(args.min_cases)
    if not args.audit and (args.repo is None or args.pr is None):
        ap.error("give <owner>/<repo> <pr-number>, --audit, or --self-test")
    if args.audit and (not args.state or args.repo or args.pr or args.expect_head):
        ap.error("--audit requires --state and no PR arguments")

    if args.expect_head is not None and not HEX40.fullmatch(args.expect_head):
        ap.error("--expect-head must be a 40-hex SHA")

    def make_wp():
        cred = os.environ.get("CI_CREDENTIALS") or str(Path.home() / ".ci" / "ci-credentials.env")
        return Woodpecker(os.environ.get("CI_URL") or CI_URL_DEFAULT, cred)
    if args.audit:
        return run_audit(args.audit, args.state, args.pending_minutes, gh_get, make_wp, host_agents, say)
    return run_real(args.repo, args.pr, gh_get, make_wp, host_agents, say, args.expect_head)


if __name__ == "__main__":
    sys.exit(main())
