"""Phase DOC-FRESH-REF-1 - `doc-freshness.cjs --ref <rev>` enumerates the governed corpus from <rev>, not from the
working tree.

THE DEFECT (found by an independent verifier, 2026-10-16). `governedDocs()` walked the WORKING TREE with
`fs.readdirSync`. Run from a checkout that lacks a doc existing at <rev>, `--ref <rev>` never evaluated that doc and
printed PASS (rc 0) for a known-stale commit. A verdict about <rev> was a function of the machine it ran on.

THE INSTRUMENT. A throwaway repo: commit A holds a governed doc pinned at the seed, whose verified path then moves
(so at A the doc is REVIEW_REQUIRED); commit B deletes the doc, so HEAD's working tree no longer has it.
  * control 1: `--ref A` run from a tree that HAS the doc reports REVIEW_REQUIRED (the instrument can see the defect);
  * control 2: plain `--check` at B is rc 0 (the working-tree path is unchanged without --ref);
  * the RED arm: `--ref A` from B's tree must still report REVIEW_REQUIRED and exit non-zero.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

_REPO = pathlib.Path(__file__).resolve().parents[1]
_DOC = "docs/02-Domains/Feature-RefOneSynth.md"
_FILES = ("scripts/doc-freshness.cjs", "scripts/lib/doc-corpus.cjs", "scripts/lib/main-ref.cjs")

pytestmark = pytest.mark.skipif(shutil.which("node") is None or shutil.which("git") is None,
                                reason="needs node and git")


def _git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.email=t@test", "-c", "user.name=t", "-c", "core.autocrlf=false", *args],
                          cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          check=True).stdout.strip()


def _pin(repo: pathlib.Path, doc: str, sha: str) -> None:
    (repo / doc).write_text(
        "---\ntype: feature\ndomain: REF-1 Synthetic\naudience: admin-only\n"
        "verified-paths: [ scripts/watched.txt ]\nverification-mode: code\n---\n\n# synth\n",
        encoding="utf-8")
    record = repo / "docs/.pins" / pathlib.Path(doc).stem / "REF-1--0123456789ab.pin"
    record.parent.mkdir(parents=True)
    record.write_text(
        f"repository: Web-App\nsha: {sha}\nverified-at: 2026-10-16\nverified-diff: none\n",
        encoding="utf-8")


def _run(repo: pathlib.Path, *flags: str) -> subprocess.CompletedProcess:
    # core.quotepath=true is git's DEFAULT; force it so a machine whose global config turned it off cannot hide the
    # non-ASCII defect (the RED must not depend on the box).
    env = {**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.quotepath", "GIT_CONFIG_VALUE_0": "true"}
    return subprocess.run(["node", str(repo / "scripts/doc-freshness.cjs"), *flags, "--main", "main"],
                          cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=180, env=env)


@pytest.fixture()
def fx(tmp_path):
    r = tmp_path / "synth"
    (r / "scripts" / "lib").mkdir(parents=True)
    (r / "docs" / "02-Domains").mkdir(parents=True)
    for rel in _FILES:
        (r / rel).write_bytes((_REPO / rel).read_bytes())
    (r / "scripts/.doc-freshness-allowlist.json").write_text("{}", encoding="utf-8")
    (r / "scripts/watched.txt").write_text("v1\n", encoding="utf-8")
    _git(r, "init", "-q", "-b", "main")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "seed")
    seed = _git(r, "rev-parse", "HEAD")
    _pin(r, _DOC, seed)
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "pin the doc")
    (r / "scripts/watched.txt").write_text("v2 - the code the doc was verified against moved\n", encoding="utf-8")
    _git(r, "add", "-A")
    _git(r, "commit", "-q", "-m", "move the watched code")
    return r, _git(r, "rev-parse", "HEAD")


def test_control_stale_commit_is_review_required_when_the_tree_has_the_doc(fx):
    repo, stale = fx
    p = _run(repo, "--ref", stale)
    out = p.stdout + p.stderr
    assert p.returncode == 1 and f"REVIEW_REQUIRED  {_DOC}" in out, (p.returncode, out)


def test_control_without_ref_the_working_tree_path_is_unchanged(fx):
    repo, stale = fx
    _git(repo, "rm", "-q", _DOC)
    _git(repo, "commit", "-q", "-m", "delete the doc")
    p = _run(repo, "--check")
    assert p.returncode == 0, (p.returncode, p.stdout + p.stderr)


def test_ref_enumerates_the_corpus_from_the_rev_not_the_working_tree(fx):
    repo, stale = fx
    _git(repo, "rm", "-qr", _DOC, "docs/.pins")
    _git(repo, "commit", "-q", "-m", "delete the doc and its pin")
    assert not (repo / _DOC).exists()
    assert not (repo / "docs/.pins").exists()
    p = _run(repo, "--ref", stale)
    out = p.stdout + p.stderr
    assert f"REVIEW_REQUIRED  {_DOC}" in out, (
        f"--ref {stale[:12]} never evaluated a doc that exists at that rev (rc={p.returncode}):\n{out}")
    assert p.returncode == 1, out


def test_ref_with_a_non_ascii_governed_doc_name_is_still_evaluated(fx):
    """ls-tree C-quotes a non-ASCII path unless -z is used; the quoted name failed the family prefix test and the
    doc was dropped (false PASS)."""
    repo, _ = fx
    name = "docs/02-Domains/Feature-Résumé.md"
    _pin(repo, name, _git(repo, "rev-list", "--max-parents=0", "HEAD"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "a stale non-ASCII governed doc")
    plain = _run(repo, "--check")
    assert "Feature-Résumé.md" in plain.stdout + plain.stderr, "control: --check must name it"
    # The ASCII fixture doc is stale too, so rc and REVIEW_REQUIRED alone could come from IT. Only the name proves the
    # non-ASCII doc itself was evaluated.
    p = _run(repo, "--ref", "HEAD")
    out = p.stdout + p.stderr
    assert p.returncode == 1 and f"REVIEW_REQUIRED  {name}" in out and "verified-diff MISMATCH" in out, (
        f"--ref must evaluate the non-ASCII doc and its record (rc={p.returncode}):\n{out}")


def test_ref_with_a_bogus_rev_exits_2_never_an_empty_corpus(fx):
    repo, _ = fx
    p = _run(repo, "--ref", "no-such-rev-zzz")
    assert p.returncode == 2, (p.returncode, p.stdout + p.stderr)


def test_ref_reads_the_allowlist_from_the_rev_not_the_checkout(fx):
    """At the rev an UNPINNED doc is allowlisted; the checkout's allowlist is empty. The verdict on the rev must be
    its own (rc 0); the controls prove the doc is a hard finding when the allowlist lacks it."""
    import json
    repo, _ = fx
    other = "docs/02-Domains/Feature-RefOneUnpinned.md"
    (repo / other).write_text("---\ntype: feature\ndomain: x\naudience: admin-only\n---\n\n# x\n", encoding="utf-8")
    (repo / _DOC).unlink()
    allow = repo / "scripts/.doc-freshness-allowlist.json"
    entry = {other: {"owner": "test", "reason": "an exempt unpinned doc for the DOC-FRESH-REF-1 arm"},
             "_permanent": {"paths": [other]}}
    allow.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "allowlisted unpinned doc")
    rev = _git(repo, "rev-parse", "HEAD")
    assert _run(repo, "--check").returncode == 0, "control: allowlisted at HEAD is clean"
    allow.write_text("{}\n", encoding="utf-8")        # the checkout drifts from the rev, uncommitted
    assert _run(repo, "--check").returncode != 0, "control: the checkout's empty allowlist makes it a hard finding"
    p = _run(repo, "--ref", rev)
    assert p.returncode == 0, (p.returncode, p.stdout + p.stderr)
