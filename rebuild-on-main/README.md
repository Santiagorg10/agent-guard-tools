# rebuild-on-main

For a repository whose append-only record files (logs, ledgers, phase tables) make pull requests conflict:
rebuilds a reviewed PR that conflicts only in those files as one commit on main, and proves that every other
file is byte-identical to the reviewed head (blob and mode identity, then `git patch-id --verbatim`).
It never pushes.

Run, from a clean checkout:

    REBUILD_COAUTHOR='Name <email>' bash rebuild-on-main.sh <pr> [--reviewed <40-char-sha>]
    bash rebuild-on-main.sh <original-pr> --verify <new-sha> --reviewed <40-char-sha>

Self-test (offline fixtures, a fake `gh`):

    bash rebuild-on-main.selftest.sh        # last line: rebuild-on-main selftest: 27/27 PASS

Needs: bash, Python 3 standard library, git 2.39 or later, and `gh` for live runs. The self-test runs on Linux
only and needs a git identity (`git config --global user.name/user.email`).
