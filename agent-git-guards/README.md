# agent-git-guards

Two Claude Code PreToolUse hooks for a repository that agents work in:

- `.claude/hooks/guard-git.sh` (Bash): no push to main, no force-push, one exact merge shape behind a
  single-use pre-flight token, no write on the owner's GitHub identity by a helper agent, and command-shape
  rules that refuse a command it cannot read for certain (a program name built at run time, a shell fed from a
  pipe, and more).
- `.claude/hooks/guard-secrets.sh` (Read, Grep, Glob, Edit, Write, NotebookEdit; also sourced by guard-git.sh
  for Bash): every actor is denied a write to a live secret file; only the lead session may read one; a helper
  agent may not edit Claude Code's own configuration outside a worktree or scratchpad.

Install: copy `.claude/hooks/` into your repository and merge the two `PreToolUse` entries of
`.claude/settings.json` into yours. Both hooks fail closed (`onFailure: block`).

Self-test (8,755 cases; it also drives guard-git.sh through its Bash read path):

    cd agent-git-guards && bash .claude/hooks/guard-secrets.sh --self-test
    # last line: secret-guard self-test: 8755 cases, 8755 as expected

Needs: bash 4 or later and jq. About four minutes on Linux; slower in Git Bash on Windows.

Adapt before use: the repository name (`Mail-App`), the checkout and scratch roots (`D:/src/...`,
`C:/Users/<user>/...`), the agent role names (`lead-executor`, `lead-merger`, ...), the helper scripts the
rules name (`scripts/gh-write.sh`, `scripts/findings.sh`) and the merge-token directory (`.git/mail-app-merge/`)
are the source repository's. The merge route needs a pre-flight script that writes the token; it is not part
of this folder, so with these hooks alone every merge is refused.
