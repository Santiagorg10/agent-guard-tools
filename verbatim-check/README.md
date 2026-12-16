# verbatim-check

Checks that every `«…»` span in a draft (a prompt, a message, a decision-log entry) is the exact bytes of a
source it names: a JSONL session ledger (`--ledger`), a decision log's `**Answer:**` lines (`--also`), a plain
words file (`--words`) or a card holding the question that was asked (`--card`). Guillemets are a claim of
exact words; this tool checks the claim. It reads the draft the way GitHub renders it (cmark-gfm), so markup
that hides or restyles text makes a quote "cannot verify" instead of passing.

Run:

    python3 verbatim-check.py --ledger session.jsonl draft.md [--also Owner-Decisions-Log.md] [--words words.txt] [--card card.txt] [--strict]

Self-test:

    python3 verbatim-check.py --self-test        # last line: [verbatim] self-test PASS

Needs: Python 3 (the self-test passed on 3.14) and `cmarkgfm` (`pip install -r requirements.txt`, which pins cmarkgfm, cffi and pycparser by version and
sha256). Without it the tool stops with
exit 2. If `cmarkgfm` is installed in your user site-packages, do not run with `python3 -I`, which hides them.

The formats it reads are fixed in the code: decision ids `DEC-NNNN` under `### DEC-NNNN` headings, a
`ledger line N` cite, and a card file whose name starts with `card`.
