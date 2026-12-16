# doc-freshness

A commit-pinned freshness gate for documentation. A document declares in its front matter the code paths it
describes (`verified-paths:`) and a mode (`code`, `prose-only` or `historical`); a pin record under
`docs/.pins/<DocName>/` names the commit it was verified against. The check reports each governed document as
CLEAN, REVIEW_REQUIRED (the declared code moved since the pin), BROKEN_REF, UNPINNED, HISTORICAL or
UNVERIFIABLE, and fails closed on a pin it cannot resolve.

Run from the root of the repository it governs, with `scripts/` laid out as here:

    node scripts/doc-freshness.cjs --check
    node scripts/doc-freshness.cjs --ref <rev>
    node scripts/doc-freshness.cjs --prepare-pin <doc> [--paths a,b]

Self-test (builds throwaway repositories, no network):

    python3 -m pytest tests

Needs: Node and git (the tests ran on Node 22); Python 3 with pytest for the tests. Pin records must say
`repository: Web-App` (the expected repository name is a constant in `scripts/doc-freshness.cjs`; change it to
yours), and governed documents live under `docs/` with the families named in `scripts/lib/doc-corpus.cjs`.
The allowlist is `scripts/.doc-freshness-allowlist.json`. `--main <ref>` or `MAIN_REF` picks the main
ref; otherwise the script resolves it itself (see `scripts/lib/main-ref.cjs`).
