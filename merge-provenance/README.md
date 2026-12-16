# merge-provenance

Checks where every required check of a pull request actually ran, from the check system itself: a GitHub
Actions job on a GitHub-hosted or the one allowed self-hosted runner, a Woodpecker pipeline whose every
workflow ran on one of the CI host's own agents, or the gate witness's App check run. A commit status that
reads success over a pipeline that is not, or points at another commit, event or repository, is FORGED.

Run:

    python3 -I scripts/check-merge-provenance.py <owner>/<repo> <pr-number> [--expect-head <40-hex>]
    # exit 0 all TRUSTED, 1 UNTRUSTED or FORGED, 2 cannot measure

Self-test (fixtures; no real process or network):

    python3 -I scripts/check-merge-provenance.py --self-test

Needs: Python 3 (the self-test passed on 3.12); `gh` logged in for live runs; for a Woodpecker context, `CI_URL` and a credentials
file (`CI_CREDENTIALS`, default `~/.ci/ci-credentials.env`, keys `WOODPECKER_TOKEN`, `CF_ACCESS_CLIENT_ID`,
`CF_ACCESS_CLIENT_SECRET`). The trusted Woodpecker agents are the `WOODPECKER_HOSTNAME` lines of
`docker-compose.yml` beside `scripts/` (an example is here). The constants at the top of the script
(`WITNESS_APP`, `TRUSTED_SELF_HOSTED`, `CI_URL_DEFAULT`, `SCAN_IMAGE`) are placeholders for your own.
