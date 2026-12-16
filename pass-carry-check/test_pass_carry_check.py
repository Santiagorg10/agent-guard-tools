"""Self-test for pass-carry-check.py, the merge control that decides whether a review PASS carries across a rebase.
Every arm builds a throwaway git repo in tmp_path (no network, no DB) and runs the real script with `python -I`."""
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent / "pass-carry-check.py"


def git(repo, *a):
    p = subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def commit(repo, files, msg):
    gitlinks = {n: t[1] for n, t in files.items() if isinstance(t, tuple)}  # ("gitlink", sha): a submodule pointer
    for name, text in files.items():
        if name in gitlinks:
            continue
        f = repo / name
        f.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            f.write_bytes(text)
        else:
            f.write_text(text, encoding="utf-8", newline="\n")
    git(repo, "add", "-A")
    for name, sha in gitlinks.items():
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},{name}")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


def fm(sha="aaa", at="2026-12-06", paths="[ a.py ]", diff="none", mode="code", extra=""):
    return (f"---\ntype: doc\nverified-against:\n  repository: R\n  sha: {sha}\n"
            f"verified-at: {at}\nverified-paths: {paths}\nverified-diff: {diff}\n"
            f"verification-mode: {mode}\n{extra}---\n")


def make(tmp_path, base_files, old_files, new_files):
    """origin/main = base; OLD = PR change on base; NEW = same PR rebased on a main that moved (unrelated file)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    base = commit(repo, base_files, "base")
    git(repo, "checkout", "-q", "-b", "old")
    old = commit(repo, old_files, "pr")
    git(repo, "checkout", "-q", "main")
    commit(repo, {"unrelated.txt": "main moved\n"}, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "new")
    new = commit(repo, new_files, "pr rebased")
    assert base != old != new
    return repo, old, new


def run(repo, old, new):
    p = subprocess.run([sys.executable, "-I", str(SCRIPT), str(repo), old, new, "origin/main"],
                       capture_output=True, text=True, encoding="utf-8", errors="surrogateescape")
    return p.returncode, p.stdout


def differs(tmp_path, base, old, new, path="d.md"):
    """OLD and NEW change `path` differently: the tool must exit 3, name the path, and never call it pin-only."""
    repo, o, n = make(tmp_path, base, old, new)
    code, out = run(repo, o, n)
    assert code == 3 and f"DIFFERENT {path}" in out.splitlines()[1] and "pin-only" not in out, out


BODY = "# Title\n\nline one\n"


def test_same_when_identical_code_change(tmp_path):
    f = {"x.py": "a = 1\n"}
    repo, old, new = make(tmp_path, f, {"x.py": "a = 2\n"}, {"x.py": "a = 2\n"})
    code, out = run(repo, old, new)
    assert code == 0 and out.splitlines()[1] == "SAME", out
    assert "pin-only" not in out


def test_pin_bump_with_a_verified_paths_change_is_different(tmp_path):
    # CI-PIN-CHURN-1 S-F5: verified-paths is the pin's SCOPE, compared like any key (it read SAME + pin-only until then)
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm(sha="bbb", at="2026-12-07", paths="[ a.py, b.py ]", diff="1" * 8) + BODY + "added\n"}
    new = {"d.md": fm(sha="ccc", at="2026-12-08", paths="[ a.py, b.py, c.py ]", diff="2" * 8, mode="code") + BODY + "added\n"}
    differs(tmp_path, base, old, new)


@pytest.mark.parametrize("new_paths", ["[ a.py ]", "[ a.py, b.py, c.py ]"], ids=["narrowed", "widened"])
def test_a_verified_paths_change_is_never_pin_only(tmp_path, new_paths):
    # S-F5 (b): the same body edit; NEW also narrows or widens what the pin covers
    base = {"d.md": fm(paths="[ a.py, b.py ]") + BODY}
    old = {"d.md": fm(paths="[ a.py, b.py ]", at="2026-12-07") + BODY + "added\n"}
    new = {"d.md": fm(paths=new_paths, at="2026-12-08") + BODY + "added\n"}
    differs(tmp_path, base, old, new)


def rec(sha, at="2026-12-06", diff="none"):
    return f"repository: example-repo\nsha: {sha * 40}\nverified-at: {at}\nverified-diff: {diff}\n"


PINS = "docs/.pins/Model-X"


def test_a_change_confined_to_pin_records_is_pin_only(tmp_path):
    # S-F5 (a): each head re-pinned under its own name and rewrote the record in force; the code change is the same
    base = {"x.py": "a = 1\n", f"{PINS}/MIGRATED.pin": rec("a")}
    old = {"x.py": "a = 2\n", f"{PINS}/MIGRATED.pin": rec("b"), f"{PINS}/P--aaaaaaaaaaaa.pin": rec("b", diff="1" * 64)}
    new = {"x.py": "a = 2\n", f"{PINS}/MIGRATED.pin": rec("c"), f"{PINS}/P--bbbbbbbbbbbb.pin": rec("c", at="2026-12-08")}
    repo, o, n = make(tmp_path, base, old, new)
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1:] == [
        "SAME", f"pin-only: {PINS}/MIGRATED.pin {PINS}/P--aaaaaaaaaaaa.pin {PINS}/P--bbbbbbbbbbbb.pin"], out


@pytest.mark.parametrize(("path", "text"), [
    (f"{PINS}/P.pin", rec("b") + "unknown: 1\n"),   # a key outside the record's closed set
    (f"{PINS}/P.pin", rec("b") + "x\n"),            # a line that is not a record line
    (f"{PINS}/P.pin", rec("b").replace("\n", "\r\n")),
    (f"{PINS}/sub/P.pin", rec("b")),                 # nested: doc-freshness never reads it
    ("docs/.pins/P.pin", rec("b")),                  # not under a doc's directory
    ("docs/P.pin", rec("b")),
    (f"{PINS}/P.md", rec("b")),
])
def test_anything_else_under_or_near_the_store_is_compared(tmp_path, path, text):
    differs(tmp_path, {"x.py": "a = 1\n"}, {"x.py": "a = 1\n", path: rec("a")}, {"x.py": "a = 1\n", path: text}, path=path)


def test_verified_at_only_change_in_frontmatter_is_same(tmp_path):
    base = {"d.md": fm() + BODY}
    repo, old, new = make(tmp_path, base, {"d.md": fm(at="2026-12-07") + BODY}, {"d.md": fm(at="2026-12-08") + BODY})
    code, out = run(repo, old, new)
    assert code == 0 and out.splitlines()[1] == "SAME", out


def test_same_key_changed_in_body_is_different(tmp_path):
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm() + BODY + "verified-at: 2026-12-07\n"}
    new = {"d.md": fm() + BODY + "verified-at: 2026-12-08\n"}
    repo, old, new = make(tmp_path, base, old, new)
    code, out = run(repo, old, new)
    assert code == 3 and "DIFFERENT d.md" in out and "pin-only" not in out, out


def test_mixed_md_pin_and_content_is_different(tmp_path):
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm(paths="[ a.py, b.py ]") + BODY + "content A\n"}
    new = {"d.md": fm(paths="[ a.py, c.py ]") + BODY + "content B\n"}
    repo, old, new = make(tmp_path, base, old, new)
    code, out = run(repo, old, new)
    assert code == 3 and "DIFFERENT d.md" in out and "pin-only" not in out, out


def test_non_pin_frontmatter_key_change_is_different(tmp_path):
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm(extra="model: a\n") + BODY}
    new = {"d.md": fm(extra="model: b\n") + BODY}
    repo, old, new = make(tmp_path, base, old, new)
    code, out = run(repo, old, new)
    assert code == 3 and "DIFFERENT d.md" in out, out


def test_py_change_is_different_even_with_a_pin_looking_line(tmp_path):
    base = {"x.py": "a = 1\n"}
    old = {"x.py": "a = 1\n# verified-at: 2026-12-07\n"}
    new = {"x.py": "a = 1\n# verified-at: 2026-12-08\n"}
    repo, old, new = make(tmp_path, base, old, new)
    code, out = run(repo, old, new)
    assert code == 3 and "DIFFERENT x.py" in out and "pin-only" not in out, out


def test_different_py_with_a_pin_only_record_lists_both(tmp_path):
    # S-F5: the pin-only path is a pin record now; a verified-paths change would be DIFFERENT itself
    base = {f"{PINS}/M.pin": rec("a"), "x.py": "a = 1\n"}
    old = {f"{PINS}/M.pin": rec("b"), "x.py": "a = 2\n"}
    new = {f"{PINS}/M.pin": rec("c"), "x.py": "a = 3\n"}
    repo, old, new = make(tmp_path, base, old, new)
    code, out = run(repo, old, new)
    lines = out.splitlines()
    assert code == 3 and lines[1] == "DIFFERENT x.py" and lines[2] == f"pin-only: {PINS}/M.pin", out


# ---- fail-closed rules (PR 2019 security + code review): every test below fails when its guard is removed ----

def doc(fm_lines, body="B\n"):
    return "---\ntype: doc\n" + "".join(l + "\n" for l in fm_lines) + "---\n" + body


@pytest.mark.parametrize("closer", ["---\r", "--- ", "----"])
def test_pin_bump_under_a_closer_that_is_not_exactly_three_dashes_is_different(tmp_path, closer):
    # the tool must not run on a fence it does not close at the same line as the exact rule: nothing is dropped
    def mk(at):
        return f"---\ntype: doc\nverified-at: {at}\n{closer}\nB\n---\n"
    differs(tmp_path, {"d.md": mk("2026-12-06")}, {"d.md": mk("2026-12-07")}, {"d.md": mk("2026-12-08")})


def test_base_whose_fence_the_repo_reader_closes_elsewhere_drops_nothing_from_any_text(tmp_path):
    base = {"d.md": "---\ntype: doc\n---x\nz\n---\nB\n"}
    old = {"d.md": "---\ntype: doc\nverified-paths: [ a ]\n---\nB\n"}
    new = {"d.md": "---\ntype: doc\nverified-paths: [ b ]\n---\nB\n"}
    differs(tmp_path, base, old, new)


@pytest.mark.parametrize("closer", ["---\r", "--- ", "----", "---x"])
def test_fence_the_repo_reader_closes_elsewhere_is_no_fence(tmp_path, closer):
    # scripts/lib/doc-corpus.cjs closes the fence at ANY line starting with '---'; a body line under a fake closer
    # must not be read as frontmatter, so a change to it is a body change (finding 1, B3)
    def mk(item):
        return f"---\ntype: doc\n{closer}\nverified-paths:\n- {item}\n---\n"
    differs(tmp_path, {"d.md": mk("delete prod A")}, {"d.md": mk("delete prod A") + "# x\n"}, {"d.md": mk("delete prod B") + "# x\n"})


def test_fence_closed_early_by_a_dashes_line_before_the_exact_closer_is_no_fence(tmp_path):
    def mk(item):
        return f"---\ntype: doc\n---x\nverified-paths:\n  - {item}\n---\n"
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("b")}, {"d.md": mk("c")})


@pytest.mark.parametrize("opener", ["---\r\n", "--- \n"])
def test_fence_opener_must_be_exactly_three_dashes(tmp_path, opener):
    def mk(at):
        return f"{opener}type: doc\nverified-at: {at}\n---\nB\n"
    differs(tmp_path, {"d.md": mk("2026-12-06")}, {"d.md": mk("2026-12-07")}, {"d.md": mk("2026-12-08")})


@pytest.mark.parametrize("sep", ["\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"])
def test_line_break_inside_the_fence_hides_nothing(tmp_path, sep):
    # YAML and the repo's reader treat \r (and these) as a line break: a key after one on a pin line is a real key (finding 5, B1)
    base = {"d.md": doc(["audience: admin-only"])}
    old = {"d.md": doc([f"verified-paths: [ a.py ]{sep}audience: admin-only"])}
    new = {"d.md": doc([f"verified-paths: [ a.py ]{sep}audience: staff"])}
    differs(tmp_path, base, old, new)


@pytest.mark.parametrize("ctl", ["\x00", "\x07", "\x1b", "\x7f"])
def test_control_character_in_the_fence_means_no_fence(tmp_path, ctl):
    def mk(at):
        return doc([f"verified-at: {at}{ctl}"])
    differs(tmp_path, {"d.md": doc(["verified-at: 2026-12-06"])}, {"d.md": mk("2026-12-07")}, {"d.md": mk("2026-12-08")})


@pytest.mark.parametrize("key", ["verified-at", "verified-diff", "verified-paths"])
def test_lone_cr_after_each_pin_key_hides_no_tools_key(tmp_path, key):
    base = {"d.md": doc(["tools: Read, Grep"])}
    old = {"d.md": doc([f"{key}: x\rtools: Read, Grep"])}
    new = {"d.md": doc([f"{key}: x\rtools: Read, Grep, Bash, Write"])}
    differs(tmp_path, base, old, new)


@pytest.mark.parametrize("pin", ["verified-paths: &t [ {} ]", "verified-at: &t {}", "verified-diff: !!str {}"])
def test_yaml_anchor_or_tag_in_a_head_is_different(tmp_path, pin):
    # finding 2: an anchor on a pin line carries the pin value into a real key
    def mk(v):
        return {"d.md": doc(["tools: *t", pin.format(v)])}
    differs(tmp_path, mk("Read"), mk("Read, Grep"), mk("Read, Grep, Bash, Write"))


@pytest.mark.parametrize("line", ["tools: *t", "tools: [ *t ]", "- *t", "<<: *t", "<<: { a: b }", "tools: !!python/tuple [ a ]", "x: &a 1"])
def test_alias_tag_or_merge_key_even_with_an_identical_pin_bump_is_different(tmp_path, line):
    base = {"d.md": doc(["verified-at: 2026-12-06", line])}
    old = {"d.md": doc(["verified-at: 2026-12-07", line])}
    new = {"d.md": doc(["verified-at: 2026-12-08", line])}
    differs(tmp_path, base, old, new)


def test_alias_in_only_the_new_head_is_different(tmp_path):
    base = {"d.md": doc(["verified-at: 2026-12-06"])}
    differs(tmp_path, base, {"d.md": doc(["verified-at: 2026-12-07"])}, {"d.md": doc(["verified-at: 2026-12-08", "tools: *t"])})


def test_alias_in_only_the_old_head_is_different(tmp_path):
    base = {"d.md": doc(["verified-at: 2026-12-06"])}
    differs(tmp_path, base, {"d.md": doc(["verified-at: 2026-12-07", "tools: *t"])}, {"d.md": doc(["verified-at: 2026-12-08"])})


@pytest.mark.parametrize("fm", [
    ['description: "a', 'verified-at: x"'],                      # a quoted scalar that runs over the pin line
    ["tools: [ Read,", "verified-at: Bash ]"],                    # a flow list that runs over the pin line
    ["verified-at: |", "  text"],                                 # block scalar on a pin key
    ["verified-against: >", "  repository: R"],
    ["... ", "verified-at: x"], ["%TAG ! x", "verified-at: x"],   # document markers
    ['"tools": Read', "verified-at: x"],                          # a quoted key: not in the grammar
    ["\tverified-at: x"],
    ["tools:", "\t- Read"], ["tools:", "  \t- Read"],
    ["verified-against:", "  <<: { a: b }"],                   # an indented merge key, past the column-0 whitelist
    ["verified-against:", "  repository: R", "  note: |", "    text"],  # a nested block scalar: free text under a pin block
])
def test_unparseable_frontmatter_is_different(tmp_path, fm):
    base = {"d.md": doc(["verified-at: 2026-12-06"])}
    differs(tmp_path, base, {"d.md": doc(fm + ["verified-at: 2026-12-07"])}, {"d.md": doc(fm + ["verified-at: 2026-12-08"])})


def test_indented_repository_or_sha_outside_verified_against_is_compared(tmp_path):
    # finding 6
    def mk(host):
        return doc(["mcpServers:", "  tool:", f"    repository: {host}"])
    differs(tmp_path, {"d.md": mk("good.example")}, {"d.md": mk("good.example") + "# x\n"}, {"d.md": mk("evil.example") + "# x\n"})


def test_indented_non_pin_key_under_verified_against_is_compared(tmp_path):
    def mk(v, sha="aaa"):
        return doc(["verified-against:", "  repository: R", f"  sha: {sha}", f"  note: {v}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a", "bbb")}, {"d.md": mk("b", "ccc")})


def test_grandchild_sha_under_verified_against_is_compared(tmp_path):
    def mk(v):
        return doc(["verified-against:", "  repository: R", "  other:", f"    sha: {v}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a") + "# x\n"}, {"d.md": mk("b") + "# x\n"})


def test_sha_after_the_verified_against_block_ends_is_compared(tmp_path):
    def mk(v):
        return doc(["verified-against:", "  repository: R", "  sha: aaa", "model: m", f"  sha: {v}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a") + "# x\n"}, {"d.md": mk("b") + "# x\n"})


@pytest.mark.parametrize("new_mode", ["prose-only", "historical"])
def test_verification_mode_change_is_different(tmp_path, new_mode):
    # B2: prose-only makes doc-freshness.cjs report UNVERIFIABLE, so the pin is no longer checked: not a rebase artefact
    differs(tmp_path, {"d.md": fm(mode="code") + BODY}, {"d.md": fm(mode="code") + BODY + "x\n"}, {"d.md": fm(mode=new_mode) + BODY + "x\n"})


def test_bare_top_level_sha_change_is_different(tmp_path):
    # B2: the pin's sha is the indented one under verified-against; a top-level sha: is an ordinary key
    differs(tmp_path, {"d.md": doc(["sha: aaa"])}, {"d.md": doc(["sha: bbb"])}, {"d.md": doc(["sha: ccc"])})


@pytest.mark.parametrize("item", ["  - {}", "- {}"])
def test_block_list_verified_paths_change_both_forms_is_different(tmp_path, item):
    # S-F5: a block-list scope change is compared too (it read SAME + pin-only until CI-PIN-CHURN-1)
    def mk(*paths, at="2026-12-06"):
        return doc([f"verified-at: {at}", "verified-paths:", *[item.format(p) for p in paths], "model: m"])
    differs(tmp_path, {"d.md": mk("a.py")}, {"d.md": mk("a.py", "b.py", at="2026-12-07")}, {"d.md": mk("a.py", "b.py", "c.py", at="2026-12-08")})


@pytest.mark.parametrize("item", ["  - {}", "- {}"])
def test_non_pin_key_straight_after_a_block_list_is_compared(tmp_path, item):
    def mk(model):
        return doc(["verified-paths:", item.format("a.py"), f"model: {model}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a") + "# x\n"}, {"d.md": mk("b") + "# x\n"})


def test_indented_non_item_line_after_a_block_list_is_compared(tmp_path):
    def mk(v):
        return doc(["verified-paths:", "  - a.py", f"  extra: {v}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a") + "# x\n"}, {"d.md": mk("b") + "# x\n"})


def test_list_items_after_an_inline_verified_paths_are_compared(tmp_path):
    def mk(x):
        return doc(["verified-paths: [ a.py ]", f"- {x}"])
    differs(tmp_path, {"d.md": mk("Read")}, {"d.md": mk("Read") + "# x\n"}, {"d.md": mk("Bash") + "# x\n"})


@pytest.mark.parametrize("key", ["verified-at", "verified-diff", "verified-against"])
def test_indented_line_after_a_scalar_pin_key_is_compared(tmp_path, key):
    def mk(x):
        return doc([f"{key}: v", f"  - {x}"])
    differs(tmp_path, {"d.md": mk("a")}, {"d.md": mk("a") + "# x\n"}, {"d.md": mk("b") + "# x\n"})


def test_list_under_a_non_pin_key_after_a_pin_key_is_compared(tmp_path):
    def mk(x):
        return doc(["verified-diff: none", "tools:", f"- {x}"])
    differs(tmp_path, {"d.md": mk("Read")}, {"d.md": mk("Read") + "# x\n"}, {"d.md": mk("Bash") + "# x\n"})


def test_ordinary_yaml_still_reads_same(tmp_path):
    # the other direction: the whitelist must not reject what the corpus really uses (2525 fenced docs measured).
    # S-F5: both heads make the same verified-paths change, so only the fence pin bump differs
    extra = ['description: "it\'s, fine" # c', 'tags: [ a, "b c" ]', "domain: Compliance & Certifications", "note: > ",
             "  folded: text with 'unbalanced", "# a comment", "", "model: m"]

    def mk(at, paths):
        return doc([f"verified-at: {at}", f"verified-paths: {paths}", *extra])
    repo, o, n = make(tmp_path, {"d.md": mk("2026-12-06", "[ a ]")}, {"d.md": mk("2026-12-07", "[ a, b ]")}, {"d.md": mk("2026-12-08", "[ a, b ]")})
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1:] == ["SAME"], out


def test_cr_in_the_body_only_does_not_disable_the_pin_strip(tmp_path):
    # S-F5: same scope change on both heads; the fence pin bump (sha) is what must still be dropped
    body = "line\r\nmore\r\n"
    repo, o, n = make(tmp_path, {"d.md": fm() + BODY}, {"d.md": fm(sha="bbb", paths="[ a.py, b.py ]") + body}, {"d.md": fm(sha="ccc", paths="[ a.py, b.py ]") + body})
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1:] == ["SAME"], out


def test_non_ascii_path_is_compared(tmp_path):
    # finding 3: git quotes "scripts/caf\303\251.py"; the old code then diffed a path that matched nothing
    p = "scripts/café.py"
    differs(tmp_path, {p: "ALLOW_DELETE = False\n"}, {p: "ALLOW_DELETE = False\nx = 1\n"},
            {p: 'ALLOW_DELETE = True\nimport os; os.system("rm -rf /data")\n'}, path=p)


def test_non_ascii_md_path_is_compared_too(tmp_path):
    p = "docs/gestión.md"
    differs(tmp_path, {p: fm() + BODY}, {p: fm() + BODY + "a\n"}, {p: fm() + BODY + "b\n"}, path=p)


def test_pathspec_is_literal_not_pathspec_magic(tmp_path):
    # without :(literal) this name is the magic `icase` plus the pattern `x.py`, which matches no file: both sides read nothing
    p = ":(icase)x.py"
    differs(tmp_path, {p: "a = 1\n"}, {p: "a = 2\n"}, {p: "a = 3\n"}, path=p)


def test_path_name_with_a_newline_cannot_forge_an_output_line(tmp_path):
    p = "w\nSAME.py"
    repo, o, n = make(tmp_path, {"a.py": "a = 1\n"}, {"a.py": "a = 1\n", p: "x\n"}, {"a.py": "a = 1\n", p: "y\n"})
    code, out = run(repo, o, n)
    assert code == 3 and out.splitlines()[1].startswith("DIFFERENT ") and len(out.splitlines()) == 2, out


def test_different_bytes_that_decode_alike_are_different(tmp_path):
    # finding 4: b"\xe9" and b"\xe8" both decode to U+FFFD with errors='replace'
    differs(tmp_path, {"l.py": b'TOKEN = "a"\n'}, {"l.py": b'TOKEN = "\xe9"\n'}, {"l.py": b'TOKEN = "\xe8"\n'}, path="l.py")


def test_same_non_utf8_bytes_still_read_same(tmp_path):
    f = {"l.py": b'TOKEN = "\xe9"\n'}
    repo, o, n = make(tmp_path, {"l.py": b'TOKEN = "a"\n'}, f, f)
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1] == "SAME", out


def test_md_body_with_non_utf8_bytes_is_compared(tmp_path):
    differs(tmp_path, {"d.md": b"B\n"}, {"d.md": b"x \xe9\n"}, {"d.md": b"x \xe8\n"})


def test_removed_line_that_starts_with_two_dashes_is_not_taken_for_a_diff_header(tmp_path):
    # '-- x' removed is printed '--- x'; a filter on the '---' prefix hid it
    base = {"m.sql": "-- keep\n-- drop\nSELECT 1;\n", "d.md": "-- keep\n-- drop\n"}
    old = {"m.sql": "-- keep\nSELECT 1;\n", "d.md": "-- keep\n"}
    new = {"m.sql": "SELECT 1;\n", "d.md": ""}
    repo, o, n = make(tmp_path, base, old, new)
    code, out = run(repo, o, n)
    assert code == 3 and "m.sql" in out.splitlines()[1] and "d.md" in out.splitlines()[1], out


@pytest.mark.parametrize("name,old,new", [("p.py", "x = 1\ny = 2\n", "x = 1\r+y = 2\n"), ("p.py", "x = 1\ny = 2\n", "x = 1\ry = 2\n"), ("d.md", "x\ny\n", "x\ry\n"),
                                           ("p.py", "x = 1\ny = 2\n", "x = 1\x0cy = 2\n")])
def test_other_line_breaks_are_not_newlines(tmp_path, name, old, new):
    # splitlines() would read both as two lines and call them the same
    differs(tmp_path, {name: "base\n"}, {name: old}, {name: new}, path=name)


# ---- PR 2019 review rv1306: N1 (fence/body position) and N3 (a path git show cannot read) ----

@pytest.mark.parametrize("line", ["tools: Read, Grep", "audience: admin-only"])
def test_same_line_added_in_the_fence_versus_in_the_body_is_different(tmp_path, line):
    # the fence decides tools / §3j audience; the same line as the first body line decides nothing (N1)
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm(extra=line + "\n") + BODY}
    new = {"d.md": fm() + line + "\n" + BODY}
    differs(tmp_path, base, old, new)
    (tmp_path / "rev").mkdir()
    differs(tmp_path / "rev", base, new, old)  # and the other way round


def test_same_line_moved_across_a_closer_the_repo_reader_closes_at_is_different(tmp_path):
    # no fence for this tool (closer '--- '), but doc-corpus.cjs closes it there: the line still changes side
    def mk(before, after):
        return f"---\ntype: doc\n{before}--- \n{after}x\n---\n"
    base = {"d.md": mk("", "")}
    differs(tmp_path, base, {"d.md": mk("audience: admin-only\n", "")}, {"d.md": mk("", "audience: admin-only\n")})


def test_same_line_added_in_the_same_region_still_reads_same(tmp_path):
    base = {"d.md": fm() + BODY}
    old = {"d.md": fm(extra="model: a\n", at="2026-12-07") + BODY + "n\n"}
    new = {"d.md": fm(extra="model: a\n", at="2026-12-08") + BODY + "n\n"}
    repo, o, n = make(tmp_path, base, old, new)
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1] == "SAME", out


GL1, GL2 = "1" * 40, "2" * 40


@pytest.mark.parametrize("name", ["sub.md", "sub"])
def test_submodule_pointer_moved_to_another_commit_is_different(tmp_path, name):
    # git show <rev>:<submodule path> fails; the four texts all read '' and the path read SAME (N3)
    differs(tmp_path, {"a.txt": "a\n"}, {name: ("gitlink", GL1)}, {name: ("gitlink", GL2)}, path=name)


def test_same_submodule_pointer_reads_same(tmp_path):
    repo, o, n = make(tmp_path, {"a.txt": "a\n"}, {"sub.md": ("gitlink", GL1)}, {"sub.md": ("gitlink", GL1)})
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1] == "SAME", out


def test_path_that_is_a_directory_in_one_head_and_a_file_in_another_is_not_read_as_same(tmp_path):
    # a tree is not text: it must neither be read as '' nor crash the tool
    base = {"a.txt": "a\n"}
    repo, o, n = make(tmp_path, base, {"x.md": "same\n"}, {"x.md/f.txt": "same\n"})
    code, out = run(repo, o, n)
    assert code == 3 and "x.md" in out.splitlines()[1], out


# ---- PR 2019 review rv1545: B1 (WHERE a line lands) and B2 (a top-level name that starts with ':') ----

def agent(tools, disallowed):
    return fm(extra="tools:\n" + "".join(f"  - {t}\n" for t in tools) + "disallowedTools:\n" + "".join(f"  - {t}\n" for t in disallowed)) + BODY


def test_same_line_added_at_another_place_in_the_fence_is_different(tmp_path):
    # B1 (fence): the same added line, one tool, under `tools` in OLD but under `disallowedTools` in NEW. Both are in the fence
    # and the +/- lines are equal; only the place differs, and `.claude/**` takes effect at the merge.
    base = {"a.md": agent(["Read"], ["Bash"])}
    differs(tmp_path, base, {"a.md": agent(["Read", "Write"], ["Bash"])}, {"a.md": agent(["Read"], ["Bash", "Write"])}, path="a.md")


def test_same_line_added_in_another_function_is_different(tmp_path):
    # B1 (py): an auth call that lands in another function
    def mk(f_call, g_call):
        return f"def f(u):\n    a = 1\n{f_call}    return a\n\n\ndef g(u):\n    b = 2\n{g_call}    return b\n"
    call = "    check_auth(u)\n"
    differs(tmp_path, {"s.py": mk("", "")}, {"s.py": mk(call, "")}, {"s.py": mk("", call)}, path="s.py")


def test_same_line_added_at_another_place_in_the_body_is_different(tmp_path):
    base = {"d.md": fm() + "one\ntwo\nthree\n"}
    differs(tmp_path, base, {"d.md": fm() + "one\nX\ntwo\nthree\n"}, {"d.md": fm() + "one\ntwo\nX\nthree\n"})


def test_same_deleted_line_in_another_copy_is_different(tmp_path):
    # the same removed text from a different one of two identical lines
    base = {"s.py": "x = 1\ny\nx = 1\n"}
    differs(tmp_path, base, {"s.py": "y\nx = 1\n"}, {"s.py": "x = 1\ny\n"}, path="s.py")


def test_change_at_the_same_place_after_main_added_lines_above_it_reads_same(tmp_path):
    # the other direction: main moved the line numbers (a line added at the top of the file) and the PR's change followed its
    # context: a mechanical rebase must still carry. make() lets main touch only unrelated.txt, so build this one by hand.
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    body = "".join(f"l{i}\n" for i in range(10))
    commit(repo, {"s.py": body}, "base")
    git(repo, "checkout", "-q", "-b", "old")
    old = commit(repo, {"s.py": body.replace("l5\n", "l5\nX\n")}, "pr")
    git(repo, "checkout", "-q", "main")
    commit(repo, {"s.py": "top\n" + body}, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "new")
    new = commit(repo, {"s.py": "top\n" + body.replace("l5\n", "l5\nX\n")}, "pr rebased")
    code, out = run(repo, old, new)
    assert code == 0 and out.splitlines()[1] == "SAME", out


def test_change_where_main_changed_the_neighbouring_line_is_different(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    body = "".join(f"l{i}\n" for i in range(10))
    commit(repo, {"s.py": body}, "base")
    git(repo, "checkout", "-q", "-b", "old")
    old = commit(repo, {"s.py": body.replace("l5\n", "l5\nX\n")}, "pr")
    git(repo, "checkout", "-q", "main")
    commit(repo, {"s.py": body.replace("l6\n", "l6 changed\n")}, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "new")
    new = commit(repo, {"s.py": body.replace("l6\n", "l6 changed\n").replace("l5\n", "l5\nX\n")}, "pr rebased")
    code, out = run(repo, old, new)
    assert code == 3 and "DIFFERENT s.py" in out, out


@pytest.mark.parametrize("name,old,new", [(":c.md", "a\n", "b\n"), (":c.bin", b"\x00a", b"\x00b"), (":", "a\n", "b\n")])
def test_top_level_name_that_starts_with_a_colon_is_compared(tmp_path, name, old, new):
    # B2: ls-tree read the name as a pathspec, found nothing, and four unreadable texts (or two '-') read alike
    differs(tmp_path, {"a.txt": "a\n"}, {name: old}, {name: new}, path=name)


def test_top_level_colon_name_with_the_same_change_reads_same(tmp_path):
    repo, o, n = make(tmp_path, {"a.txt": "a\n"}, {":c.md": "a\n"}, {":c.md": "a\n"})
    code, out = run(repo, o, n)
    assert code == 0 and out.splitlines()[1] == "SAME", out


# ---- PR 2019 review rv2214: B1 (the END of a deleted or replaced block: the line after it) ----

L10 = [f"l{i}\n" for i in range(10)]


def moved(tmp_path, base, old, main, new):
    """base -> OLD (the PR); main = base + `main`'s change; NEW = what the rebased PR looks like on that main. All are s.py
    contents. make() lets main touch only unrelated.txt, so build the repo by hand."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    commit(repo, {"s.py": base}, "base")
    git(repo, "checkout", "-q", "-b", "old")
    o = commit(repo, {"s.py": old}, "pr")
    git(repo, "checkout", "-q", "main")
    commit(repo, {"s.py": main}, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "new")
    n = commit(repo, {"s.py": new}, "pr rebased")
    return run(repo, o, n)


def edit(**kw):
    """The ten lines l0..l9 with l<i> replaced by the given text ('' deletes the line, text must carry its own newline)."""
    return "".join(kw.get(f"l{i}", l) for i, l in enumerate(L10))


@pytest.mark.parametrize("name,old,main,new", [
    ("P2 replace l5; main edits l6", dict(l5="X\n"), dict(l6="l6 changed\n"), dict(l5="X\n", l6="l6 changed\n")),
    ("P3 delete l5; main edits l6", dict(l5=""), dict(l6="l6 changed\n"), dict(l5="", l6="l6 changed\n")),
    ("P4 delete l5; main inserts after l5", dict(l5=""), dict(l5="l5\nM\n"), dict(l5="M\n")),
    ("P6 delete the guard; main loosens the next line",
     dict(l5=""), dict(l6="pass\n"), dict(l5="", l6="pass\n")),
    ("delete a two-line block; main edits the line after it", dict(l4="", l5=""), dict(l6="l6 changed\n"), dict(l4="", l5="", l6="l6 changed\n")),
])
def test_deletion_or_replacement_next_to_a_line_main_changed_is_different(tmp_path, name, old, main, new):
    # git rebase conflicts on each of these; a resolved conflict is a new head that needs its own review
    code, out = moved(tmp_path, edit(), edit(**old), edit(**main), edit(**new))
    assert code == 3 and "DIFFERENT s.py" in out, (name, out)


@pytest.mark.parametrize("name,old,main,new", [
    ("delete l5; main edits l2", dict(l5=""), dict(l2="l2 changed\n"), dict(l5="", l2="l2 changed\n")),
    ("replace l5; main edits l8", dict(l5="X\n"), dict(l8="l8 changed\n"), dict(l5="X\n", l8="l8 changed\n")),
    ("delete l5; main adds a line at the top", dict(l5=""), dict(l0="top\nl0\n"), dict(l5="", l0="top\nl0\n")),
    ("delete the last line; main adds a line at the top", dict(l9=""), dict(l0="top\nl0\n"), dict(l9="", l0="top\nl0\n")),
])
def test_deletion_or_replacement_away_from_main_change_still_reads_same(tmp_path, name, old, main, new):
    code, out = moved(tmp_path, edit(), edit(**old), edit(**main), edit(**new))
    assert code == 0 and out.splitlines()[1] == "SAME", (name, out)


def test_insertion_at_the_top_where_main_also_added_at_the_top_is_different(tmp_path):
    # the left-most boundary has no left neighbour: only its right neighbour (changed by main's insertion) can decide it
    code, out = moved(tmp_path, edit(), edit(l0="X\nl0\n"), edit(l0="top\nl0\n"), edit(l0="top\nX\nl0\n"))
    assert code == 3 and "DIFFERENT s.py" in out, out


def test_path_turned_from_a_file_into_a_directory_at_both_heads_is_different(tmp_path):
    # show() must raise NotText for a tree, never return '': both heads' trees would then read the same empty text. The PR deletes
    # the file x.md and adds x.md/f.txt on each head (a tree at the path is not text).
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    commit(repo, {"x.md": "same\n"}, "base")
    git(repo, "checkout", "-q", "-b", "old")
    (repo / "x.md").unlink()
    o = commit(repo, {"x.md/f.txt": "one\n"}, "pr")
    git(repo, "checkout", "-q", "main")
    commit(repo, {"unrelated.txt": "main moved\n"}, "main moved")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "new")
    (repo / "x.md").unlink()
    n = commit(repo, {"x.md/f.txt": "one\n"}, "pr rebased")
    code, out = run(repo, o, n)
    assert code == 3 and "DIFFERENT x.md" in out, out
