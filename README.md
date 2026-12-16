# agent-guard-tools

Guardrails and gates for repositories run by AI coding agents. Each folder is one tool, copied from a
working estate of several repositories where agents build, review and merge, and scrubbed of that estate's
names, hosts and ids. The code is unchanged apart from names and paths; each tool keeps its own self-test.

| folder | what it does | self-test |
|---|---|---|
| [verbatim-check](verbatim-check/) | every `«…»` quote in a draft must be the exact bytes of a named source | `python3 verbatim-check.py --self-test` |
| [agent-git-guards](agent-git-guards/) | Claude Code PreToolUse hooks: no push to main, no force-push, one merge route, secret-path rules | `bash .claude/hooks/guard-secrets.sh --self-test` |
| [cdp-toolkit](cdp-toolkit/) | dependency-free Node scripts that drive an existing Chrome over the DevTools protocol | none (see its README) |
| [doc-freshness](doc-freshness/) | docs pin the code they were verified against; the check fails when that code moves | `python3 -m pytest tests` |
| [pass-carry-check](pass-carry-check/) | does a review PASS survive a rebase (line-level, doc-pin aware) | `python3 -m pytest test_pass_carry_check.py` |
| [pass-carry](pass-carry/) | does a review PASS survive a rebase (object ids and modes, never a text diff) | `python3 pass-carry.py --self-test` |
| [terminal-screen](terminal-screen/) | redacts credential shapes and ANSI-hidden tokens in CLI output before a UI shows it | `python3 screen.py --self-test` |
| [gate-witness](gate-witness/) | does an open pull request change the CI gates that judge it | `python3 gate-witness.py --self-test` |
| [merge-provenance](merge-provenance/) | did every required check of a pull request run in the trusted tier | `python3 scripts/check-merge-provenance.py --self-test` |
| [rebuild-on-main](rebuild-on-main/) | rebuilds a PR that conflicts only in append-only files, proving every other file byte-identical | `bash rebuild-on-main.selftest.sh` |
| [jt808-proof](jt808-proof/) | read-only JT/T 808 frame, latency and log reader for a Traccar server | `python3 jt808-proof.py --self-test` |

Names inside the tools (`Mail-App`, `CI-Stack`, `Web-App`, `example-org`, `ci-host`, `D:/src/...`) are
placeholders for the source estate's repositories, hosts and paths. Replace them with your own before use;
each README says where.

Released under the MIT licence; see LICENSE. Tools adapted from MIT-licensed upstream projects keep their notice in their own folder.
