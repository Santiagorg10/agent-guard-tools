# pass-carry

Answers one question byte-exactly: may a review PASS carry from an old head to a new head? It compares git
object ids and modes of every path either change touches, never a text diff, so whitespace, binary content,
modes and renames all count. The one exception is a Markdown file whose blobs differ only in front-matter
keys named by `--allow-frontmatter-keys`.

Run:

    python3 -I pass-carry.py <repo dir> <merge-base> <old head> <new head> [--new-base <rev>] [--allow-frontmatter-keys k1,k2]
    # exit 0 SAME, 1 DIFFERENT (first differing path named), 2 ERROR

Self-test (hermetic: repositories built from one `git fast-import` stream, plus code mutants that must turn
their case red):

    python3 -I pass-carry.py --self-test        # last line: pass-carry --self-test: 51 passed, 0 failed

Needs: Python 3 and git (the self-test passed on Python 3.12 and git 2.43).
