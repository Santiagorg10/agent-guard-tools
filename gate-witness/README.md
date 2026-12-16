# gate-witness

A poller that runs outside every pull request's reach and asks, for each open PR into `main`: does this PR
change the CI gates that judge it? It derives each ref's gate surface (the Woodpecker pipeline files and every
script they execute, two levels deep), compares the head with its base and with main, and posts one check run
per head: OK, PIPELINE-CHANGED, SCRIPT-CHANGED, STALE or CANNOT-MEASURE. A reviewed head can be released by an
exact allow line written through `--allow`.

Run (on a host with the GitHub App's key and the repositories' read access):

    python3 -I gate-witness.py [--dry-run] [--min-repos N]
    sudo -n python3 -I gate-witness.py --allow <owner>/<repo> <pr> <40-hex head>

Self-test (fixtures and fakes; no network, no real GitHub):

    python3 -I gate-witness.py --self-test        # last line: gate-witness: self-test 180 passed, 0 failed

The `PROVE-RED ... FAIL` lines in the self-test output are expected: each is a code mutant that must turn its
named case red.

Needs: Python 3 with PyYAML (the self-test passed on 3.12), git, openssl, and a POSIX host (`pwd`, `fcntl`). Configuration is read
by name from the environment (`GATEWITNESS_PUSH_URL`, `GATEWITNESS_APP_ID`, `GATEWITNESS_APP_KEY_FILE`, the
`NTFY_*` names); the pipeline file name `pipeline.yml`, the allow file `/etc/gate-witness/allow`, the state
directory `/var/lib/gate-witness` and the config fallback `~/.config/gate-witness/env` are defaults to adapt.
