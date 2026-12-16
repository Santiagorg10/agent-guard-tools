# pass-carry-check

Decides whether a review PASS given at an old pull-request head still holds at a new head after a rebase:
each head's change is diffed against its own merge-base with main, and the two changes must match line for
line and in place, ignoring only doc-pin records and doc-pin front-matter lines (see doc-freshness).

Run:

    python3 pass-carry-check.py <repo_dir> <old_head> <new_head> [<main_ref>]   # exit 0 SAME, 3 DIFFERENT, 2 error

Self-test (throwaway git repositories, no network):

    python3 -m pytest test_pass_carry_check.py

Needs: Python 3, git, and pytest for the tests. Run the tests on Linux or macOS: four of them use
file names that start with a colon, which Windows cannot create.
