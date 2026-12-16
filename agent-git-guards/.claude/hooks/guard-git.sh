#!/usr/bin/env bash
# guard-git.sh — mechanically enforces CLAUDE.md §2 (the inverted push rule) and the agent-merge model
# (policy 12 · policy 16 · policy 18). PreToolUse on Bash. Emits a JSON "deny" to block, or exits silently.
#
# WHAT THIS GUARDS (and does not): the one allowed merge is one exact shape, run by the lead or by a dispatched
# lead-merger (E0d-closeout-20: a payload with an agent_id and agent_type lead-merger), with a fresh single-use
# token (D26); every other merge route is denied; a subagent may not write on the owner's GitHub identity
# (rule 6, D12); pushes to main and force-pushes are denied (D-l); the token dir and the pre-flight writer
# are the lead's and lead-merger's (T4, D26). It does NO network I/O and spawns at most ONE process (the jq payload parse),
# and for a pinned wrapper form one more (the git diff of E0dc29-wrap);
# everything else is a bash builtin, so it answers inside the 30 s harness limit under load (gate A-19); past it
# the call is refused (settings.json sets onFailure block, E0d-closeout-17).
#
# NORMALIZE FIRST, THEN DECIDE (PR #65 micro-round). Two review rounds failed because some branches read
# the RAW command text, so a caller could disguise the command name (g''h, "gh") or an API path while the
# shell still ran the real command — and the raw backstops over-blocked a harmless merge-STATE GET and a
# graphql READ that uses $variables. The fix changes the order of operations:
#   1. reduce the command to a canonical token list — join line-continuations; split on ; && || | & and
#      command substitution; unquote and de-escape every token (tokens keep their CASE: gh flags like -X
#      are case-sensitive; only the program name, subcommand and route are compared case-insensitively);
#   2. decide ONLY on those tokens. No allow/deny branch reads the raw string (the §3 DNS *ask* and the
#      fail-closed trap's raw hint are the only raw reads, and neither can turn a deny into an allow;
#      E0d-closeout-19's raw reads, the second reading at the end among them, can only refuse);
#   3. a token that still holds `$` in a command-name or verb position, or a graphql MUTATION, is
#      UNRESOLVABLE → DENY. A `$` inside a field VALUE (a graphql read's variables) is data → it passes;
#   4. API routes are matched positively from the joined, unquoted path (pulls/<n>/merge, /merges,
#      pulls/<n>/reviews, issues/<n>/comments, issues/<n>/labels, statuses/<sha>, graphql), with read (GET) told from write.
# A text hook cannot catch every shell trick (see the residuals in HARNESS.md / the PR body); the REAL wall
# is GitHub's ruleset — every change to main needs a PR with the required checks green, for every actor.
# This hook is a fast speed-bump against mistakes and casual evasion, not the last line.
#
# DEGRADED MODE (F5): if jq is missing or the parse fails, the command is read by regex and every merge
# route is denied (fail closed). Every deny ends with the file route (A3/D14). NEVER echoes a secret.
set -uo pipefail

IFS= read -r -d '' input || true   # builtin read of all stdin (A-19: no `cat` spawn)

DECIDED=0
SENSITIVE=0
DEGRADED=0
IS_MERGE=0
GH_MERGE=0
ROUTE=""
EPR=""
ESHA=""
agent_id=""
agent_type=""
cmd=""
hwcwd=""
QA_DATA=0
HW_INPUT=""

on_exit() {
  local rc=$?
  # E0d-closeout-6 (D9): a helper agent's call that ends non-zero without a decision is denied (a crash in a
  # check used to let the command through). The lead keeps today's rule: a crash denies only a merge route or
  # a sensitive command.
  if [ "$DECIDED" != 1 ] && { [ "$IS_MERGE" = 1 ] || { [ "$rc" != 0 ] && { [ "$SENSITIVE" = 1 ] || [ -n "$agent_id$agent_type" ]; }; }; }; then
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"BLOCKED (fail-closed): the git/gh guard reached no decision (an internal error), so a guarded command does not proceed. Retry once; if it repeats, report it to the lead. If these words are data, not a command, pass them through a file instead: git commit -F <file>, gh pr create --body-file <file>, ledger.py --raw FIELD=PATH, or a payload file on stdin."}}\n'
    exit 2
  fi
}
trap on_exit EXIT

FILE_ROUTE="If these words are data, not a command, pass them through a file instead: git commit -F <file>, gh pr create --body-file <file>, ledger.py --raw FIELD=PATH, or a payload file on stdin."
deny() {
  DECIDED=1
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s %s"}}\n' "$1" "$FILE_ROUTE"
  exit 0
}
ask() {
  DECIDED=1
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"%s"}}\n' "$1"
  exit 0
}
# deny_plain — a deny whose message carries its OWN guidance (no FILE_ROUTE suffix). Used for the secret
# Bash-read path (A7b), whose alternative is "ask the lead", not "pass it through a file".
deny_plain() {
  DECIDED=1
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
  exit 0
}

GH_RD1='pr|issue|run|repo|release|label|workflow|ruleset|cache'   # E0dc33-write: the gh commands a helper reads under, and
GH_RD2='view|list|status|checks|diff|watch|check|checkout|download'   # the subcommands that are reads there; gh_pair and MSG_RULE6 take both lists from these two lines
MSG_RULE6="BLOCKED by E0d rule 6 (D12): a subagent may not write on the owner's GitHub identity (issue/PR comments and reviews, issue/PR edit/close/reopen/ready/lock, labels, commit statuses, or any API route that posts one). A helper's gh command is a read (${GH_RD2//|/, } under ${GH_RD1//|/, }; gh repo clone; gh api as a read; gh search; gh status), gh pr create with no --label, --reviewer or --assignee, or gh pr update-branch (E0d-closeout-33). The lead posts verdict comments and files issues with --body-file / --yes; return your draft to the lead. This refusal ends this action: never retry it or reach it another way. A lead-merger stops at any refusal; any other helper continues the rest of its task and reports this one."
MSG_INDIRECT="BLOCKED (E0d): gh aliases and extensions are indirection the guard cannot read through, so no actor creates, imports, installs or runs one through this session. Run the underlying gh command instead."
MSG_DYNAMIC="BLOCKED (E0d): a gh/git command whose name, subcommand or API route is built at run time (a variable or a substitution) is unresolvable — the guard cannot tell what it runs. Spell the command out."
MSG_GRAPHQL="BLOCKED (E0d): a gh/HTTP graphql MUTATION, or a graphql request whose query is read from a file (--input, field=@file), is refused for every actor — it can merge, comment or edit unseen. A graphql READ query (inline, no 'mutation') passes; to write, use the dedicated gh command (gh pr comment --body-file, gh issue …)."
MSG_MERGEAPI="BLOCKED by policy 12/18: a merge via the API (a write to pulls/<n>/merge or /merges, by gh api or any HTTP client) is not the one allowed shape. Run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>', then 'bash scripts/gh-write.sh gh pr merge <n> --merge --match-head-commit <40-hex>'. A read (GET) of merge state is allowed."
MSG_PUSHMAIN="BLOCKED by CLAUDE.md §2: never push to main — that includes a refspec whose destination is main or refs/heads/main, and --all / --mirror. Push the wo/<phase> branch and open a PR with 'gh pr create --body-file'; a lead-merger the lead dispatches merges it after the reviews its class needs."
MSG_FORCE="BLOCKED by CLAUDE.md §2: never force-push (--force, -f in any short-flag cluster, --force-with-lease, or a +refspec). If history must change, say so in chat and let the owner decide."
MSG_GITALIAS="BLOCKED (E0d): a git alias (git config alias.* or git -c alias.*) is indirection the guard cannot read through. Run the underlying git command instead."
MSG_MERGESHAPE="BLOCKED by policy 12/18: the only allowed merge is 'bash scripts/gh-write.sh gh pr merge <n> --merge --match-head-commit <40-hex>' — one segment, single spaces, lowercase hex, nothing else, no chaining, no flag between gh and merge, no env prefix, no alias or extension. Run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>', then that exact shape."
MSG_PREFLIGHT="BLOCKED (E0d D26, E0d-closeout-20): a subagent may run scripts/merge-preflight.sh only with --check or --self-test as its FIRST argument; minting a merge token is the lead session's and a dispatched lead-merger's, which runs exactly 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <40-hex>' with nothing before or after it. Ask the lead to dispatch a lead-merger."
MSG_PFSOURCE="BLOCKED (E0d D26): a subagent may not source scripts/merge-preflight.sh — that exposes the token writer. Run it with --check or --self-test as the first argument, or ask the lead."
MSG_FINDINGS="BLOCKED by E0d rule 6 (D12): only the lead files a finding (findings.sh … --yes). Draft it and hand it to the lead; a subagent may run findings.sh in/out and raise WITHOUT --yes to preview."
MSG_FINDINGS_DYN="BLOCKED (E0d rule 6 / F1): a helper agent may not pass a run-time-built argument (\$VAR or \$'…') to findings.sh — it can hide --yes. Spell every argument out; leave filing a finding to the lead."
# Codex/agy are NOT fenced by a hook (fix round PR #70, the owner's ruling: do it the way the sibling
# repositories do, without more rules). Web-App and CI-Stack keep
# that as prose. Since policy 37 the lead, or a role agent whose dispatch names the runtime, starts Codex
# or agy by lead-dispatcher.md's recipe; no hook reads agent_type or a flag list. The old rule 5 + L3
# fence were removed here.
MSG_DYNPROG="BLOCKED (E0d policy 24): a helper agent may run only a command whose PROGRAM WORD is spelled out literally. A program word built at run time — a variable (\$cmd), a command substitution \$(…) or backticks, eval, bash -c/sh -c on a \$-string, a brace-assembled word, or a glob (* ? [) — is refused because the guard cannot tell what it runs. Spell the command out, or return it to the lead. (A \$(…) in an ARGUMENT is fine when its own program word is spelled out; so are a glob there, a quoted heredoc's body, and a case pattern.)"
MSG_SHELLFEED="BLOCKED (E0d-closeout-24, finding #347): a helper agent's bash, sh, dash, zsh, ksh, source or . runs only a script file named literally, or a -c string. Code a shell reads from a pipe, a here-string, a heredoc, a < redirect, a process substitution <(...), -, /dev/stdin or /dev/fd/N, or with -s or -i, is refused, because the guard cannot read it. Write the script to a file and run the file, or return the job to the lead."
MSG_GITDIR_READ="BLOCKED (E0d-closeout-43a, finding #506): a helper agent's command that names a .git folder (a .git path, a .git file or its target, or a cwd inside one) runs only programs that read, the same list as for a .claude path: cat, ls, grep, test, cd, find without -exec, git's read subcommands (after -C too) and the rest. A program that unpacks, checks out or writes into a folder it is given (git --work-tree, git --git-dir, git checkout-index --prefix, tar -C, unzip -d, patch -d, or any program after a cd into .git) could place a hook that git runs in the lead's session. A variable is bound only under the names LC_*, LANG, LANGUAGE, TZ, NO_COLOR, TERM, COLUMNS, GIT_TERMINAL_PROMPT, GIT_OPTIONAL_LOCKS, MSYS2_ARG_CONV_EXCL and MSYS_NO_PATHCONV, and the command holds no arithmetic test or command. Run the program without naming .git (git status, tar --exclude-vcs), or return the step to the lead."
MSG_HARNESS_READ="BLOCKED (E0d-closeout-24, findings #342 and #345): a helper agent's command that names Claude Code's own configuration (a .claude path outside a harness worktree or a session scratchpad, .claude.json, or a glob that can match one) runs only programs that read: cat, head, tail, grep, jq, ls, wc, diff, sha256sum, echo, printf, test, cd, mkdir, sed with only p d q =, git's read subcommands, rg without --pre, find without -exec or -delete, gh without checkout, clone or download, and python or bash on a script file named literally. A variable bound under a name other than LC_*, LANG, LANGUAGE, TZ, NO_COLOR, TERM, COLUMNS, GIT_TERMINAL_PROMPT, GIT_OPTIONAL_LOCKS, MSYS2_ARG_CONV_EXCL or MSYS_NO_PATHCONV (by an assignment, export, unset or read; a for or select loop, declare, local and readonly with an operand, printf -v, wait -p, set -a, set -k and a {NAME} redirection are refused outright), an arithmetic test or command (-eq -ne -lt -le -gt -ge -v -R in test, [ or [[, a [[ cut by an operator, a (( )) command), git's --upload-pack, --receive-pack or --exec in any abbreviation, a wrapper (env, timeout, xargs), awk, cp, tar, node, python -c and a shell fed code are not readers. Copy what you need first (cat <file> > <scratch file>, or git show <rev>:<path> > <scratch file>) and work on the copy, make the change in your harness worktree, or return the job to the lead."
MSG_SED_E="BLOCKED (E0d-closeout-43b, findings #508 and #509): a helper agent's sed runs with --sandbox as its first argument (GNU sed then refuses its e, r and w commands itself), or with a script the guard can show holds no e command: each script one whole quoted word with no quote character inside it, or a plain unquoted word, that holds no letter e, or is only addresses with p d q = (no escaped slash in an address), or one s/RE/TEXT/ command with the flags g p I or a number; options only -n -r -E -s -u -z -i -e -f and their long names, spelled out. sed's e command and e flag run a shell command the guard cannot read. Write sed --sandbox and the same words, or return the job to the lead."
MSG_UNPACK44="BLOCKED (E0d-closeout-44, finding #510): a helper agent unpacks an archive (tar or bsdtar -x, unzip, 7z x or e, patch) only into a literal absolute folder under /tmp, /var/tmp, the Windows temp folder or a scratch root, outside every checkout and outside .git, .claude and the secret paths, given with -C, --directory, -d or -o, with only the plain extract options (for tar: x v z j J a O k m o f C and their long names, no member before -C); no TAR_OPTIONS or UNZIP variable; cpio unpacks nothing; git init, clone, submodule and svn and gh repo take no template; a program that xargs or find -exec hands paths to only reads (cat, grep, wc, ls, sha256sum and the rest of the reader list but mkdir), find does not -delete, -fprint or -fls, and parallel is refused. An archive's member names, a template folder and a run-time path can place a hook that git runs in the lead's session. Unpack into a temp folder and read from there, or return the step to the lead."
MSG_ALIAS44="BLOCKED (E0d-closeout-44, finding #513): a helper agent's write target or cd names no /proc, /dev/fd, /dev/stdin, /dev/stdout or /dev/stderr segment and does not start with ~ followed by +, - or a digit: each is a second name for a folder or a descriptor, so the write wall cannot read where the file lands. Write to the path itself (>&2 for the error stream), or return the step to the lead."
MSG_EXT="BLOCKED (E0d-closeout-46, finding #490): a helper agent's command that is not data-only names no git ext transport and no ext allow setting: no word that starts with ext:: or holds =ext:: or .ext:: (in any case, quotes removed), no remote-ext or git-remote-ext, no protocol.allow or protocol.ext.allow key (as -c, --config-env, a GIT_CONFIG_ variable or a git config key) and no GIT_ALLOW_PROTOCOL. git's ext transport runs its address as a command the guard does not read. Use an https remote, search with the Grep tool, or return the job to the lead."
MSG_CURL_K="BLOCKED (E0d-closeout-46, finding #491; E0d-closeout-49): a helper agent's curl reads no config file: no -K, no short option cluster whose letters reach K before a letter that takes a value (-sK), and no --config, --confi or --conf, alone or after --expand-, in any case. A config file holds options (url, output, request, data) the guard does not read. Write on the line only options that hold no credential; a job that needs a credential goes back to the lead."
MSG_CWD44="BLOCKED (E0d-closeout-44b, PR 523's security review; E0d-closeout-49): a helper agent's cd, pushd and popd run only as the shell's own, because the write wall reads later relative paths from the folder they name: not behind a wrapper (only command and builtin written as those words, and a plain time with no assignment or wrapper before it, run in the shell), a pushd with one folder and a popd alone (pushd -n, +N, -N, a bare pushd and popd with a word move a stack the guard does not hold). Name the folder, or write to the path itself."
MSG_CLAUDE="BLOCKED (E0d-closeout-23, finding #338 F5): a helper agent does not start Claude Code (the program word claude, or claude with .exe, .cmd, .bat, .ps1 or .com, at any path). The hooks read a run a helper starts as the lead's own session, or as an agent the lead never dispatched. Return the job to the lead, which dispatches every Claude run."
MSG_VEHICLE="BLOCKED (E0dc34-vehicle): a helper's git command carries a program-running option or setting and a glob (* ? [) in a later word; name the program and the paths in full, or return the step to the lead."
MSG_HOOKSPATH="BLOCKED (E0dc34-gitctl): a helper set core.hooksPath, which makes git run a program it names; return the action to the lead."

MSG_DYNURL="BLOCKED (E0d-closeout-19, finding #129): an HTTP write (curl, wget, httpie or xh with a write method or a data flag) whose URL is built at run time, by a variable, a \$(...) or a backtick, is unresolvable: the guard cannot tell whether it is a merge or a comment route. Spell the URL out, and pass a body from a file (-d @file)."
MSG_BRACE="BLOCKED (E0d-closeout-19, finding #236): bash expands an unquoted brace word ({a,b} or {a..b}) into words the guard does not read, so one is refused as the program word and in a segment that names gh, git, curl, wget, httpie, xh, merge-preflight.sh or findings.sh. Spell each word out, or quote the braces."
RE_BRACE='(^|[^$])\{[^}]*(,|\.\.)[^}]*\}'   # an unquoted brace expansion; a ${ opens a parameter, not this
MSG_SSH="BLOCKED (E0d-closeout-37, F-B, the lead's ruling (a) of 2026-12-09): a helper agent does not run ssh, scp or sftp, which use the account's SSH key on any host that key opens; only a helper whose agent_type is lead-ops does. Return the host step to the lead."
MSG_RSYNC="BLOCKED (E0d-closeout-37, fix round 2 of PR 488): a helper agent does not run rsync, which reaches a host with the account's SSH key as ssh, scp and sftp do (F-B, the lead's ruling (a) of 2026-12-09); only a helper whose agent_type is lead-ops does. Return the host step to the lead."
MSG_NUL="BLOCKED (E0d-closeout-25, finding #337): the command holds a NUL byte. The guard reads the command after jq and the shell have dropped every NUL, so it cannot read what runs. Remove the NUL byte."
R2=0
SH_TEXT=""

# ── E0d-closeout-6 (D1): one quote-aware scan, bash builtins only, for EVERY actor. Produces the stripped
#    text (heredoc bodies gone, marker line kept whole), the marked text (in-quote/escaped operators →
#    \x0e), the word-marked text (in-quote whitespace also → \x0f, and E0d-closeout-16: an in-quote * ? [ → \x0e
#    in one plain echo only, see below), and the flags live/open/unquoted-heredoc.
#    \x0e and \x0f are bytes the hooks do not otherwise use (they use \x01-\x08). D2 (qa_data_only) then
#    decides whether the relief applies. ────────────────────────────────────────────────────────────────
QA_OP=$'\x0e'; QA_WS=$'\x0f'
qa_scan() {   # sets QA_STRIPPED QA_MARKED QA_WORDMARKED QA_LIVE QA_OPEN QA_UHD
  local c=${1//$'\\'$'\n'/ }                 # join line continuations
  local -a lines bodyq pend; local stripped="" uhd=0 li n line i ch sq dq esc L k j w q c2
  mapfile -t lines <<<"$c"; n=${#lines[@]}; bodyq=(); QA_BODY=""   # QA_BODY: every heredoc's body lines (fix round 2 of PR 488)
  for ((li=0; li<n; li++)); do
    line=${lines[li]}
    if [ "${#bodyq[@]}" -gt 0 ]; then                       # inside a heredoc body: drop the line
      # E0dc37-hdend (fix round 2 of PR 488, R10-1): a heredoc ends where bash ends it. Each pending entry is the operator's
      # mark (- for <<-, = for <<) and the delimiter. For << the line must BE the delimiter, with nothing before or after it;
      # for <<- only leading TAB characters are taken off, never a space. The old reading took every leading blank off for
      # both, so behind  cat <<'E' / <space>E / : <<'F' / E  it read the rest of the command as F's body, which bash runs.
      local tr=$line
      [ "${bodyq[0]:0:1}" = - ] && tr=${line#"${line%%[!$'\t']*}"}
      if [ "$tr" = "${bodyq[0]:1}" ]; then bodyq=("${bodyq[@]:1}"); else QA_BODY+=$line$'\n'; fi
      continue
    fi
    case $line in *'<<'*) ;; *) stripped+="$line"$'\n'; continue ;; esac   # no `<<`: no heredoc can start here (A-19 speed)
    pend=(); L=${#line}; sq=0; dq=0; esc=0
    for ((i=0; i<L; i++)); do
      ch=${line:i:1}
      if [ "$esc" = 1 ]; then esc=0; continue; fi
      if [ "$sq" = 1 ]; then [ "$ch" = "'" ] && sq=0; continue; fi
      if [ "$dq" = 1 ]; then
        if [ "$ch" = '\' ]; then esc=1; continue; fi
        [ "$ch" = '"' ] && dq=0; continue
      fi
      case $ch in
        \\) esc=1 ;;
        \') sq=1 ;;
        \") dq=1 ;;
        '<')
          [ "${line:i:3}" = '<<<' ] && { i=$((i+2)); continue; }
          if [ "${line:i:2}" = '<<' ]; then
            j=$((i+2)); k='='; [ "${line:j:1}" = '-' ] && { j=$((j+1)); k=-; }
            while [ "${line:j:1}" = ' ' ] || [ "${line:j:1}" = $'\t' ]; do j=$((j+1)); done
            w=""; q=0
            while [ "$j" -lt "$L" ]; do
              c2=${line:j:1}
              case $c2 in
                ' '|$'\t'|'<'|'>'|'|'|'&'|';'|'(') break ;;
                \') q=1; j=$((j+1)); while [ "$j" -lt "$L" ] && [ "${line:j:1}" != "'" ]; do w+=${line:j:1}; j=$((j+1)); done; j=$((j+1)) ;;
                \") q=1; j=$((j+1)); while [ "$j" -lt "$L" ] && [ "${line:j:1}" != '"' ]; do w+=${line:j:1}; j=$((j+1)); done; j=$((j+1)) ;;
                \\) q=1; j=$((j+1)); w+=${line:j:1}; j=$((j+1)) ;;
                *) w+=$c2; j=$((j+1)) ;;
              esac
            done
            pend+=("$k$w"); [ "$q" = 0 ] && uhd=1
            i=$((i+1))
          fi ;;
      esac
    done
    stripped+="$line"$'\n'
    [ "${#pend[@]}" -gt 0 ] && bodyq=("${pend[@]}")
  done
  QA_STRIPPED=$stripped
  # E0d-closeout-16 fix 1 (PR 301's security lens F1): a quoted * ? [ is no glob (\x0e in the word-marked text) only in
  # one plain echo, a command that starts with `echo ` and holds no ; & | > or newline: bash expands none of them there
  # and echo's output reaches only the agent. Anywhere else a program may expand a quoted pattern itself (a git
  # pathspec, grep --include, find -name), so the word-marked text keeps it and the secret rule tests it as a glob.
  local s=$stripped out="" wout="" live=0 open=0 SL nx g=''
  case $c in 'echo '*) case $c in *[';&|>']*|*$'\n'*) ;; *) g=$QA_OP ;; esac ;; esac   # E0dc16f1-echo
  sq=0; dq=0; esc=0; SL=${#s}
  for ((i=0; i<SL; i++)); do
    ch=${s:i:1}
    if [ "$esc" = 1 ]; then
      esc=0
      case $ch in ';'|'&'|'|'|'<'|'>'|'('|')'|'{'|'}') out+=$QA_OP; wout+=$QA_OP ;; *) out+=$ch; wout+=$ch ;; esac
      continue
    fi
    if [ "$sq" = 1 ]; then
      case $ch in
        "'") sq=0; out+=$ch; wout+=$ch ;;
        ';'|'&'|'|'|'<'|'>'|'('|')'|'{'|'}'|'`') out+=$QA_OP; wout+=$QA_OP ;;
        ' '|$'\t') out+=$ch; wout+=$QA_WS ;;
        '*'|'?'|'[') out+=$ch; wout+=${g:-$ch} ;;
        *) out+=$ch; wout+=$ch ;;
      esac
      continue
    fi
    if [ "$dq" = 1 ]; then
      if [ "$ch" = '\' ]; then
        nx=${s:i+1:1}; case $nx in '"'|'\'|'$'|'`'|$'\n') esc=1 ;; esac; out+=$ch; wout+=$ch; continue
      fi
      case $ch in
        '"') dq=0; out+=$ch; wout+=$ch ;;
        '$') nx=${s:i+1:1}; [ "$nx" = '(' ] && live=1; out+=$ch; wout+=$ch ;;
        '`') live=1; out+=$ch; wout+=$ch ;;
        ';'|'&'|'|'|'<'|'>'|'('|')'|'{'|'}') out+=$QA_OP; wout+=$QA_OP ;;
        ' '|$'\t') out+=$ch; wout+=$QA_WS ;;
        '*'|'?'|'[') out+=$ch; wout+=${g:-$ch} ;;
        *) out+=$ch; wout+=$ch ;;
      esac
      continue
    fi
    case $ch in
      '\') esc=1; out+=$ch; wout+=$ch ;;
      "'") sq=1; out+=$ch; wout+=$ch ;;
      '"') dq=1; out+=$ch; wout+=$ch ;;
      '`') live=1; out+=$ch; wout+=$ch ;;
      '$') nx=${s:i+1:1}; case $nx in '('|"'"|'"') live=1 ;; esac; out+=$ch; wout+=$ch ;;
      *) out+=$ch; wout+=$ch ;;
    esac
  done
  if [ "$sq" = 1 ] || [ "$dq" = 1 ]; then open=1; fi
  QA_MARKED=$out; QA_WORDMARKED=$wout; QA_LIVE=$live; QA_OPEN=$open; QA_UHD=$uhd
}
QA_DO_PROGS=" grep egrep fgrep jq head tail wc cut tr uniq cat nl cd diff "
# E0d-closeout-21 (finding #298): qa_psub reads an input process substitution <(…) in the word-marked text the way
# bash reads it, or refuses. No # may start a word outside quotes (a comment); each <( must start a word and close
# at the first ), with no ( before it; no other ( or ) may stand anywhere; and a blank, newline, ; & or | (or the
# end) must follow the ). QA_PS is then the text with each <(…) read as the one word /dev/fd/63 and each body on a
# line of its own after it, so qa_data_only and the secret rule read a body's program and words as a command's. A
# nested, glued or output substitution, a subshell or group, and $( or a backtick (QA_LIVE) keep the old reading.
QA_PS=""
QA_PY=0
qa_psub() {   # returns 1 to refuse; sets QA_PS
  local t=$QA_WORDMARKED P=$'\x13' re=$'(^|[[:space:];&|()<>])#' out body rest nxt bodies=""
  [[ $t == *"$P"* ]] && return 1
  [[ $t =~ $re ]] && return 1                                # E0dc21-comment
  t=${t//'<('/$P}
  out=${t%%"$P"*}
  [ "$out" = "$t" ] && return 1                              # a ( or ) but no <(
  case $out in *'('*|*')'*) return 1 ;; esac
  case $out in ''|*[[:space:]]) ;; *) return 1 ;; esac      # E0dc21-word: the <( starts a word
  rest=${t#*"$P"}
  while :; do
    case $rest in *')'*) ;; *) return 1 ;; esac
    body=${rest%%')'*}; rest=${rest#*')'}
    case $body in *'('*) return 1 ;; esac
    nxt=${rest%%"$P"*}
    case $nxt in *'('*|*')'*) return 1 ;; esac
    case $nxt in ''|[[:space:]]*|';'*|'&'*|'|'*) ;; *) return 1 ;; esac   # the word ends at the )
    out+="/dev/fd/63$nxt"; bodies+=$'\n'"$body"
    [ "$nxt" = "$rest" ] && break
    case $nxt in *[[:space:]]) ;; *) return 1 ;; esac       # the next <( starts a word
    rest=${rest#*"$P"}
  done
  QA_PS=$out$bodies
}
# E0d-closeout-21 (Mail-App lead ledger 8216): python or python3 running a script file, whose arguments are data,
# when the command feeds it nothing (no | or < outside quotes anywhere: no pipe, redirect, here-string, heredoc or
# <(…)), every word before the script is a closed option (-I -E -s -S -B -u -q -O -OO, or -X or -W with a literal
# value), and the script word is a literal path: not empty, no option (so no -c, -m or -), no $, glob, backslash,
# redirect, quoted blank or operator, and not under /dev/ or /proc/. The secret rule still walks it the old way.
qa_py_ok() {   # $@ the words after python; returns 1 to refuse
  local t
  case $QA_WORDMARKED in *'|'*|*'<'*) return 1 ;; esac      # E0dc21-feed
  while [ "$#" -gt 0 ]; do
    t=${1//\'/}; t=${t//\"/}
    case $t in
      -I|-E|-s|-S|-B|-u|-q|-O|-OO) shift ;;                  # E0dc21-opts
      -X|-W) [ "$#" -ge 2 ] || return 1
             t=${2//\'/}; t=${t//\"/}
             case $t in ''|-*|*'$'*|*'*'*|*'?'*|*'['*|*'\'*|*"$QA_OP"*|*"$QA_WS"*) return 1 ;; esac
             shift 2 ;;
      *) break ;;
    esac
  done
  [ "$#" -gt 0 ] || return 1
  t=${1//\'/}; t=${t//\"/}
  case $t in ''|-*|*'$'*|*'*'*|*'?'*|*'['*|*'\'*|*'>'*|*'<'*|*"$QA_OP"*|*"$QA_WS"*|/dev/*|/proc/*) return 1 ;; esac   # E0dc21-script
  return 0
}
qa_data_only() {   # returns 0 when the scanned command is data-only (D2)
  QA_PS=""; QA_PY=0                                          # E0d-closeout-21: set below, read by the secret rule
  [ "$QA_LIVE" = 0 ] && [ "$QA_OPEN" = 0 ] && [ "$QA_UHD" = 0 ] || return 1
  case $QA_MARKED in *'{'*|*'}'*) return 1 ;; *'('*|*')'*) qa_psub || return 1 ;; esac   # E0d-closeout-21
  local c=${QA_PS:-$QA_WORDMARKED} S=$'\x11' R=$'\x12' seg first k t
  c=${c//'&&'/$S}; c=${c//'||'/$S}; c=${c//'|&'/$S}
  c=${c//'&>>'/$R}; c=${c//'&>'/$R}; c=${c//'>&'/$R}; c=${c//'<&'/$R}; c=${c//'<>'/$R}; c=${c//'>|'/$R}
  c=${c//'|'/$S}; c=${c//';'/$S}; c=${c//'&'/$S}; c=${c//$'\n'/$S}
  local -a segs w; IFS=$S read -ra segs <<<"$c"
  for seg in "${segs[@]}"; do
    [ -z "${seg//[[:space:]$R]/}" ] && continue
    w=(); read -ra w <<<"$seg"
    [ "${#w[@]}" -gt 0 ] || continue
    first=${w[0]//\'/}; first=${first//\"/}
    case $first in *"$QA_OP"*|*"$QA_WS"*|*'$'*|"$R") return 1 ;; esac
    if [ "$first" = gh ]; then
      first=${w[1]:-}; first=${first//\'/}; first=${first//\"/}
      case $first in pr|issue|api|run) continue ;; *) return 1 ;; esac
    elif [ "$first" = git ]; then
      k=1
      while [ "$k" -lt "${#w[@]}" ]; do
        t=${w[k]//\'/}; t=${t//\"/}
        case $t in
          -C) k=$((k+2)); continue ;;
          --no-pager) k=$((k+1)); continue ;;
          log|show|diff|status|commit|tag) break ;;
          *) return 1 ;;
        esac
      done
      [ "$k" -lt "${#w[@]}" ] && continue || return 1
    elif [ "$first" = python ] || [ "$first" = python3 ]; then   # E0d-closeout-21 (ledger 8216)
      qa_py_ok "${w[@]:1}" || return 1
      QA_PY=1
    else
      case $QA_DO_PROGS in *" $first "*) continue ;; *) return 1 ;; esac
    fi
  done
  return 0
}

# E0d-closeout-19 (findings #233, #227, #236, #325): the command as the shell reads it, for the second reading at the end.
# Each comment is removed (an unquoted # that starts a word, to the end of its line; a backslash in it continues
# nothing), each backslash-newline outside single quotes is removed as bash removes it, and each # { } that is quoted
# or escaped becomes \x10. A $( or a backtick inside double quotes opens an unquoted context until its close.
# Heredoc bodies are not modelled (HARNESS.md section 5).
sh_view() {   # $1 the command; sets SH_TEXT
  local s=$1 o="" i n=${#1} ch nx sq=0 dq=0 ws=1 st="" top
  for ((i=0; i<n; i++)); do
    ch=${s:i:1}
    if [ "$sq" = 1 ]; then
      case $ch in "'") sq=0 ;; '#'|'{'|'}') ch=$'\x10' ;; esac
      o+=$ch; continue
    fi
    if [ "$ch" = '\' ]; then
      nx=${s:i+1:1}; i=$((i+1))
      [ "$nx" = $'\n' ] && continue                      # a line continuation: bash removes it, ws as before
      case $nx in '#'|'{'|'}') nx=$'\x10' ;; esac
      o+=$ch$nx; ws=0; continue
    fi
    top=${st: -1}
    if [ "$dq" = 1 ]; then
      case $ch in
        '"') dq=0 ;;
        '#'|'{'|'}') ch=$'\x10' ;;
        '`') st+=b; dq=0; ws=1 ;;
        '$') if [ "${s:i+1:1}" = '(' ]; then st+=d; dq=0; o+='$('; i=$((i+1)); ws=1; continue; fi ;;
      esac
      o+=$ch; continue
    fi
    case $ch in
      '#') if [ "$ws" = 1 ]; then
             while [ "$i" -lt "$n" ] && [ "${s:i:1}" != $'\n' ]; do i=$((i+1)); done
             i=$((i-1)); continue
           fi ;;
      "'") sq=1; ws=0 ;;
      '"') dq=1; ws=0 ;;
      '$') if [ "${s:i+1:1}" = '(' ]; then st+=u; o+='$('; i=$((i+1)); ws=1; continue; fi; ws=0 ;;
      '(') st+=p; ws=1 ;;
      ')') if [ -n "$st" ]; then [ "$top" = d ] && dq=1; st=${st%?}; fi; ws=1 ;;
      '`') if [ "$top" = b ]; then st=${st%?}; dq=1; elif [ "$top" = B ]; then st=${st%?}; else st+=B; fi; ws=1 ;;
      ' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>') ws=1 ;;
      *) ws=0 ;;
    esac
    o+=$ch
  done
  SH_TEXT=$o
}

# ── parse: ONE jq spawn for all three fields; degraded mode on failure (F5) ──────────────────────────
# jq's -b only on Windows (Git Bash, MSYS, Cygwin): the native jq.exe writes CRLF and -b keeps LF. Linux jq 1.6
# rejects -b (E0e, measured in the ci-host's CI image). OSTYPE is a bash variable, so this hook still spawns one jq.
case "${OSTYPE:-}" in msys*|cygwin*) JQ_B=(-b) ;; *) JQ_B=() ;; esac
if blob=$(printf '%s' "$input" | jq "${JQ_B[@]}" -j '(.agent_id // "")+"\u0001"+(.agent_type // "")+"\u0001"+(.tool_input.command // "")+"\u0001"+((.cwd // "") | split("\u0001") | join("?"))' 2>/dev/null); then
  agent_id=${blob%%$'\x01'*}; rest=${blob#*$'\x01'}
  agent_type=${rest%%$'\x01'*}; cmd=${rest#*$'\x01'}
  hwcwd=${cmd##*$'\x01'}; cmd=${cmd%$'\x01'*}   # cwd is the LAST field, so a stray separator inside the command cannot shift it
else
  DEGRADED=1
  re_cmd='"command"[[:space:]]*:[[:space:]]*"(([^"\\]|\\.)*)"'
  if [[ $input =~ $re_cmd ]]; then cmd=${BASH_REMATCH[1]}; cmd=${cmd//\\n/$'\n'}; else cmd="$input"; fi
  re_cwd='"cwd"[[:space:]]*:[[:space:]]*"(([^"\\]|\\.)*)"'
  [[ $input =~ $re_cwd ]] && hwcwd=${BASH_REMATCH[1]}
  [[ $input =~ \"agent_id\"[[:space:]]*:[[:space:]]*\"[^\"] ]]   && agent_id="present"
  [[ $input =~ \"agent_type\"[[:space:]]*:[[:space:]]*\"[^\"] ]] && agent_type="present"
  echo "guard-git.sh: DEGRADED (jq unavailable or payload unparseable) — every merge route is denied" >&2
fi

# E0d-closeout-25 (finding #337): jq and the shell's $( ) drop a NUL byte, so a command that holds one is read as its NUL-stripped
# text. The payload carries a NUL as the JSON escape \u0000 after an even number of backslashes; it is refused for every actor.
re_nul='(^|[^\\])(\\\\)*\\u0000'
[[ $input =~ $re_nul ]] && deny "$MSG_NUL"   # E0dc25-nul
# E0d-closeout-37 (S-1, F-A): a helper's word, read the way bash removes its quoting. It is a lexical reading with no quote
# state: e0dc37_read drops every $' $" ' and ", with $2 = 1 it first decodes \xHH, \NNN, \uHHHH and \UHHHHHHHH (a byte outside
# the printable ASCII range becomes a space), and it leaves the backslashes to its caller, which reads them once dropped and
# once as slashes (c1's two readings). e0dc37_collapse drops // and /./, strips a segment's trailing dots (Windows opens .git.
# as .git; INFERRED, not measured) and collapses each /x/../ .
# Fix round 1 of PR 488 (M-1): bash ends an ANSI-C string at a NUL (measured in bash 5.2.15: $'.env\0abc'def is .envdef), so
# the decoding reading drops the text from a NUL escape (\0, \00, \000, \x0, \x00, \u0000, \U00000000, \c@, \c and a backtick
# or a byte past ASCII) to the string's closing quote and sets E37_NUL, and a helper's word that holds $' and such an escape is
# refused outright with MSG_E0DC37_NUL. \t and \cX are decoded too, and a blank an escape leaves right before a closing quote
# is dropped: Windows opens  .env<space>  as .env (INFERRED, not measured), so the name ends there.
MSG_E0DC37="helper command spells a secret or git control path in a way the guard cannot read (E0d-closeout-37): write the path plainly or ask the lead"
MSG_NOSECMOD="BLOCKED (fail-closed, policy 17): the secret guard module .claude/hooks/guard-secrets.sh did not load beside guard-git.sh, so a helper agent's Bash command cannot be checked for secret reads or for writes to Claude Code's own configuration. Report it to the lead."
MSG_E0DC37_NUL="helper command holds a NUL escape inside ANSI-C quotes, where bash ends the string and the guard cannot read the name (E0d-closeout-37, M-1): write the path plainly or ask the lead"
RE_E0DC37_ESC='\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|t)'
RE_E0DC37_DYN='\$[A-Za-z_0-9{@*#?!$(-]|`|[*?[]|[@+!]\('   # fix round 1: a $( or a backtick anywhere in the word
# e0dc37_glue CMD: sets E37_G, the command with every blank, newline and ; & | < > inside a $( ) or a backtick pair turned to
# the byte 0x1f, so a substitution stays one piece of the word it stands in (.e$(echo n)v is one word). It keeps quote state
# ('...', $'...', "...", a backslash escape) so a quoted ) closes nothing. shortcut: a case pattern's ) and a ) in a comment
# end a $( early, as in dyn_subst (HARNESS.md 5), until the guard reads what a word expands to.
e0dc37_glue() {
  local LC_ALL=C s=$1 o="" ch i n=${#1} st="" sq=0 dq=0 top
  for ((i=0; i<n; i++)); do
    ch=${s:i:1}
    if [ "$sq" != 0 ]; then
      if [ "$sq" = 2 ] && [ "$ch" = '\' ]; then o+=$ch; i=$((i+1)); ch=${s:i:1}; elif [ "$ch" = "'" ]; then sq=0; fi
    elif [ "$ch" = '\' ]; then o+=$ch; i=$((i+1)); ch=${s:i:1}
    elif [ "$dq" = 1 ]; then
      case $ch in
        '"') dq=0 ;;
        '`') st+=b; dq=0 ;;
        '$') if [ "${s:i+1:1}" = '(' ]; then st+=d; dq=0; o+='$('; i=$((i+1)); continue; fi ;;
      esac
    else
      top=${st: -1}
      case $ch in
        "'") sq=1 ;;
        '"') dq=1 ;;
        '$') case ${s:i+1:1} in '(') st+=u; o+='$('; i=$((i+1)); continue ;; "'") sq=2; o+=$ch; i=$((i+1)); ch="'" ;; esac ;;
        '(') [ -n "$st" ] && st+=p ;;
        ')') if [ -n "$st" ]; then [ "$top" = d ] && dq=1; st=${st%?}; fi ;;
        '`') if [ "$top" = b ]; then st=${st%?}; dq=1; elif [ "$top" = B ]; then st=${st%?}; else st+=B; fi ;;
      esac
    fi
    [ -n "$st" ] && case $ch in ' '|$'\t'|$'\n'|$'\r'|';'|'&'|'|'|'<'|'>') ch=$'\x1f' ;; esac
    o+=$ch
  done
  E37_G=$o
}
e0dc37_read() {   # $1 a word as written, $2 1 to decode the escapes of $'...'; sets E37_K
  local w=$1 m e v o ch r
  E37_NUL=0
  if [ "$2" = 1 ]; then
    while [[ $w =~ $RE_E0DC37_ESC ]]; do   # each turn makes the word shorter, so the loop ends
      m=${BASH_REMATCH[0]}; e=${BASH_REMATCH[1]}
      case $e in
        [xuU]*) v=$((16#${e:1})) ;;
        t) v=9 ;;
        c?) v=$(printf '%d' "'${e:1:1}"); v=$((v & 31)) ;;   # bash's \cX: space (32) and every byte divisible by 32 are NUL
        c*) v=1 ;;
        *) v=$(( (8#$e) & 255 )) ;;   # bash wraps octal escapes to one byte (\400 is NUL)
      esac
      if [ "$v" = 0 ]; then   # E0dc37-nul: the string ends here; what stands after its closing quote is still the word
        E37_NUL=1; r=${w#*"$m"}
        case $r in *\'*) r=\'${r#*\'} ;; *) r="" ;; esac
        w=${w%%"$m"*}$r; continue
      fi
      ch=' '; if [ "$v" -gt 32 ] && [ "$v" -lt 127 ]; then printf -v o '%03o' "$v"; printf -v ch "\\$o"; fi
      w=${w/"$m"/"$ch"}
    done
    while [[ $w == *" '"* ]]; do w=${w//" '"/"'"}; done   # E0dc37-blank: a word holds no blank but one an escape left
  fi
  w=${w//\$\'/}; w=${w//\$\"/}; E37_K=${w//[\'\"]/}
}
e0dc37_collapse() {   # $1 a path word; sets E37_C
  local w=$1 seg lead=""; local -a raw out=()
  E37_C=$w
  case $w in *//*|*./*|*.) ;; *) return 0 ;; esac
  [[ $w == /* ]] && lead=/
  IFS=/ read -ra raw <<<"$w"
  for seg in "${raw[@]}"; do
    case $seg in
      ''|.) continue ;;
      ..) if [ "${#out[@]}" -gt 0 ] && [ "${out[${#out[@]}-1]}" != .. ]; then unset "out[${#out[@]}-1]"; else out+=(..); fi; continue ;;
    esac
    while [[ $seg == ?*. ]]; do seg=${seg%.}; done
    out+=("$seg")
  done
  local IFS=/; E37_C=$lead${out[*]}
}
# A helper's brace range is too open ended to expand safely. For a glob, test
# each path segment against the secret names, independent of its path prefix.
# The leading dot is required for dotfiles, as in bash's default glob expansion.
e0dc37_secret_pattern() {
  local w seg rest more
  for w in "$@"; do
    qa_unquoted_glob "$w" || continue
    [[ $w =~ \{[^}]*\.\.[^}]*\} ]] && return 0
    rest=${w//\\//}
    while :; do
      more=0; [[ $rest == */* ]] && more=1
      seg=${rest%%/*}; rest=${rest#*/}
      [ "$more" = 1 ] && [[ secrets == $seg ]] && return 0
      [ "$seg" = "$rest" ] && break
    done
    seg=${w//\\//}; seg=${seg##*/}
    if [[ $seg == .* ]]; then
      [[ .env == $seg || .env.local == $seg ]] && return 0
    fi
    [[ mailcow.conf == $seg ]] && return 0
  done
  return 1
}
# e0dc37_check CMD: true when a word of a helper's command must be refused. Words are cut at blanks and at ; & | < > ( ) and a
# backtick, with no quote state (a quoted blank cuts a word too, as the secret wall's raw reading does).
# The second loop is a LEXICAL STOPGAP, until the guard reads what a word expands to: a word (cut at blanks and ; & | < >
# outside a substitution; e0dc37_glue keeps a $( ) or a backtick pair whole, body and all, in the word it stands in) that
# holds an expansion ($NAME, ${...}, or a $( or a backtick ANYWHERE in it: fix round 1 of PR 488, the lead's ruling, since
# cat .e$(echo n)v and cat $(printf .en)v read ALLOW), a brace list ({a,b} or {a..b}) or a glob character (* ? [ or an
# extglob), together with the letters of env, secret, .git, hooks or config in that order (other bytes may stand between
# them: .e{n,x}v and .en${u:-v} are .env to bash), is refused whatever the word expands to.
e0dc37_check() {
  local t=$1 u w p d a K N; local -a W
  E37_M=$MSG_E0DC37
  t=${t//$'\n'/ }; t=${t//$'\r'/ }
  for a in ';' '&' '|' '<' '>'; do t=${t//"$a"/ }; done
  u=$t; for a in '(' ')' '`'; do u=${u//"$a"/ }; done
  read -ra W <<<"$u"
  for w in "${W[@]}"; do
    case $w in *[\\\$]*|*//*|*./*|*.|*.[\'\"]*) ;; *) continue ;; esac   # the plain reading already is bash's
    p=${w//[\'\"]/}
    for d in 0 1; do
      [ "$d" = 1 ] && [[ $w != *'\'* ]] && continue
      e0dc37_read "$w" "$d"; K=$E37_K
      [ "$E37_NUL" = 1 ] && [[ $w == *"\$'"* ]] && { E37_M=$MSG_E0DC37_NUL; return 0; }   # E0dc37-nul
      for N in "${K//\\/}" "${K//\\//}"; do
        e0dc37_collapse "$N"; N=$E37_C
        [[ ${N,,} =~ $re_e0dc36 ]] && return 0
        token_names_secret "$N" && ! token_names_secret "$p" && return 0
      done
    done
  done
  case $1 in *'$('*|*'`'*)   # E0dc37-glue
    e0dc37_glue "$1"; t=$E37_G; t=${t//$'\n'/ }; t=${t//$'\r'/ }
    for a in ';' '&' '|' '<' '>'; do t=${t//"$a"/ }; done ;;
  esac
  read -ra W <<<"$t"
  for w in "${W[@]}"; do
    [[ $w =~ $RE_E0DC37_DYN || $w =~ $RE_BRACE ]] || continue
    case ${w,,} in *e*n*v*|*s*e*c*r*e*t*|*.*g*i*t*|*h*o*o*k*s*|*c*o*n*f*i*g*) return 0 ;; esac
  done
  return 1
}
# Fix round 1 of PR 488 (the two-step link): a helper's  ln -s .git g  read ALLOW, and a Write to g/hooks/pre-commit then named
# no .git (rule 2 reads the path as written). e0dc37_link CMD is true when one command of the line (cut at ; & | ( ) { } a
# backtick and a newline) holds a link maker (ln or mklink at any path, or cp with -s, -l, --symbolic-link or --link) and a
# word that names a .git folder itself: its last segment is .git in any case, behind / or \ or a =, read as e0dc37_read and
# e0dc37_collapse leave it. shortcut: lexical, like rule 1: a link made from inside .git (cd .git && ln -s . ../g), by another
# program (python, PowerShell's New-Item) or to a name built at run time with none of the stopgap's letters is not read.
MSG_E0DC37_LINK="helper command links a .git directory (E0d-closeout-37): a link is a second name for git's own files, which the guard cannot follow; ask the lead"
e0dc37_link() {
  local t=$1 a seg w d K N b mk cp g; local -a S W
  t=${t//$'\n'/;}; t=${t//$'\r'/ }
  for a in '&' '|' '(' ')' '{' '}' '`'; do t=${t//"$a"/;}; done
  t=${t//[<>]/ }
  IFS=';' read -ra S <<<"$t"
  for seg in "${S[@]}"; do
    read -ra W <<<"$seg"; mk=0; cp=0; g=0
    for w in "${W[@]}"; do
      for d in 0 1; do
        [ "$d" = 1 ] && [[ $w != *'\'* ]] && continue
        e0dc37_read "$w" "$d"; K=$E37_K
        b=${K//\\/}
        b=${b##*/}; b=${b,,}; case $b in *.exe|*.cmd|*.bat|*.com) b=${b%.*} ;; esac
        case $b in ln|mklink) mk=1 ;; cp) cp=1 ;; mv) mk=1 ;; esac
        for N in "${K//\\/}" "${K//\\//}"; do
          e0dc37_collapse "$N"; N=${E37_C,,}
          [[ $N =~ (^|[/=])\.git/*$ ]] && g=1
        done
      done
    done
    [ "$g" = 1 ] && { [ "$mk" = 1 ] || [ "$cp" = 1 ]; } && return 0
  done
  return 1
}
# Fix round 2 of PR 488 (F-B, PR 473's security lens): a helper wrote a git control file through a name the text does not hold
# ( d=.git; echo y > $d/hooks/pre-push   and   echo x >> .git/conf* ). The round 1 stopgap refuses those two spellings by their
# letters; these two rules refuse the class, for a HELPER only (the main session writes .git by design):
#  (a) E0dc37-dynw, e0dc37_wdyn TEXT: a redirect that can write ( > >> >| &> &>> <> >& ) whose target word, or a command whose
#      program word is cp, mv, ln, install or tee (at any path, with .exe .cmd .bat .com, also behind a wrapper such as env,
#      sudo, timeout, xargs or find) and one of whose words, holds an expansion bash performs: a $ or a backquote outside
#      single quotes and not behind a backslash (so "$T/out" refuses too: a variable target refuses by design), or a * ? [ or
#      a brace list {a,b} {a..b} outside every quote. It reads qa_scan's stripped text (heredoc bodies gone, R10-1's end) with
#      quote state, a # comment dropped, and the commands inside $( ) and a backtick pair read as commands.
#  (b) E0dc37-asg, e0dc37_asg CMD: a word NAME=VALUE (also NAME+=VALUE and NAME[i]=VALUE; so behind export, declare, local,
#      readonly, typeset and env too) whose value, read as e0dc37_read leaves it, holds .git in any case with no letter, digit
#      or underscore after it (.github, .gitignore and .gitmodules are not it). It reads the whole command with no quote state,
#      as rule 1 does, once more with each $( ) kept whole, and e0dc37_wdyn reads each quoted word once more.
# shortcut: both are lexical, until the guard reads what a word expands to. Not read: the string of bash -c or eval (policy 24
# refuses a $ in one); a comparison's > inside [[ ]] or (( )) is read as a redirect (a cost); a write by another program (dd of=,
# sed -i, git config -f, python); a cd into .git and a relative name after it; a name that reaches a variable with no assignment
# word (read, printf -v, mapfile, for g in .git, set --) or in pieces (g=.gi; g+=t); and a script file a helper wrote in an
# earlier call, which no rule reads. In an unquoted heredoc's body a $( ) or a backtick pair runs, so when one stands there the
# body is read with no quote state: a > before a word that holds an expansion, or a line that holds cp, mv, ln, install or tee.
MSG_E0DC37_DYNW="helper command writes to a path built at run time (E0d-closeout-37, fix round 2, F-B): a redirect target or a cp, mv, ln, install or tee operand holds a variable, a substitution, a glob or a brace list, which the guard cannot read; write the path plainly or ask the lead"
MSG_E0DC37_ASG="helper command assigns a value that holds .git (E0d-closeout-37, fix round 2, F-B): a variable is a second name for git's own folder, which the guard cannot follow; write the path plainly or ask the lead"
RE_E0DC37_ASG='^[a-z_][a-z0-9_]*(\[[^]]*\])?\+?=.*\.git($|[^a-z0-9_])'
e0dc37_asg() {
  local t w d K N a pass arr; local -a W
  case $1 in *=*) ;; *) return 1 ;; esac
  for pass in 0 1; do
    t=$1
    if [ "$pass" = 1 ]; then   # each $( ) and backtick pair kept whole, and a ( ) kept in its word: a=(.git)
      case $1 in *'$('*|*'`'*) e0dc37_glue "$1"; t=$E37_G ;; *'('*) ;; *) break ;; esac
    else
      for a in '(' ')' '`'; do t=${t//"$a"/ }; done
    fi
    t=${t//$'\n'/ }; t=${t//$'\r'/ }
    for a in ';' '&' '|' '<' '>'; do t=${t//"$a"/ }; done
    read -ra W <<<"$t"; arr=0
    for w in "${W[@]}"; do
      case $arr$w in 0*=*|1*) ;; *) continue ;; esac
      for d in 0 1; do
        [ "$d" = 1 ] && [[ $w != *'\'* ]] && continue
        e0dc37_read "$w" "$d"; K=$E37_K
        for N in "${K//\\/}" "${K//\\//}"; do
          N=${N,,}; while [[ $N == ['({$`']* ]]; do N=${N#?}; done
          [[ $N =~ $RE_E0DC37_ASG ]] && return 0
          [ "$arr" = 1 ] && [[ $N =~ \.git($|[^a-z0-9_]) ]] && return 0   # a later element of NAME=( ... )
        done
      done
      if [ "$pass" = 1 ]; then
        if [ "$arr" = 1 ]; then [[ $w == *')'* ]] && arr=0
        elif [[ ${w,,} =~ ^[a-z_][a-z0-9_]*\+?=\([^\)]*$ ]]; then arr=1; fi
      fi
    done
  done
  return 1
}
# e37w_end: e0dc37_wdyn's end of a word (it reads and sets that function's locals). v is the word with its quoting removed,
# m the same with every quoted or escaped byte as _ (a $ and a backtick inside double quotes stay). Returns 1 to refuse.
e37w_end() {
  [ "$has" = 1 ] || return 0
  local d=0 b
  has=0
  [[ $m == *['$`*?[']* || $m =~ $RE_BRACE ]] && d=1
  if [[ ${v,,} =~ $RE_E0DC37_ASG ]]; then E37_M=$MSG_E0DC37_ASG; return 1; fi
  if [ "$R" = 1 ]; then R=0; v=""; m=""; [ "$d" = 0 ] || return 1; return 0; fi   # a writing redirect's target
  if [ "$R" = 2 ]; then R=0; v=""; m=""; return 0; fi                              # a reading redirect's word
  if [ "$P" = 1 ]; then [ "$d" = 0 ] || return 1
  elif [ "$P" = 0 ] || [ "$W" = 1 ]; then
    b=${v##*/}; b=${b##*\\}; b=${b,,}; case $b in *.exe|*.cmd|*.bat|*.com) b=${b%.*} ;; esac
    case $b in
      cp|mv|ln|install|tee) P=1 ;;
      *) if [ "$P" = 0 ] && ! [[ $v =~ ^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?= ]]; then
           case $b in
             if|then|elif|else|while|until|do|'!'|time|coproc|function|'{') ;;
             env|sudo|doas|command|nohup|xargs|timeout|nice|stdbuf|setsid|ionice|exec|builtin|find|busybox|chroot|flock|parallel|watch|winpty|strace|ltrace) P=2; W=1 ;;
             *) P=2 ;;
           esac
         fi ;;
    esac
  fi
  v=""; m=""; return 0
}
e0dc37_wdyn() {   # $1 the stripped text; true (0) to refuse, with E37_M the message
  local LC_ALL=C s=$1 n=${#1} i ch nx v="" m="" has=0 sq=0 dq=0 P=0 W=0 R=0 st="" top k
  local -a SP=() SW=() SR=() SV=() SM=()
  E37_M=$MSG_E0DC37_DYNW
  for ((i=0; i<n; i++)); do
    ch=${s:i:1}
    if [ "$sq" = 1 ]; then
      if [ "$ch" = "'" ]; then sq=0; else v+=$ch; m+=_; fi
      continue
    fi
    if [ "$sq" = 2 ]; then
      if [ "$ch" = '\' ]; then i=$((i+1)); v+=${s:i:1}; m+=_; elif [ "$ch" = "'" ]; then sq=0; else v+=$ch; m+=_; fi
      continue
    fi
    if [ "$ch" = '\' ]; then
      nx=${s:i+1:1}; has=1
      if [ "$dq" = 1 ]; then case $nx in '"'|'\'|'$'|'`'|$'\n') ;; *) v+=$ch; m+=_; continue ;; esac; fi
      i=$((i+1)); [ "$nx" = $'\n' ] && continue
      v+=$nx; m+=_; continue
    fi
    if [ "$dq" = 1 ]; then
      case $ch in
        '"') dq=0 ;;
        '$') m+=$ch; v+=$ch
             if [ "${s:i+1:1}" = '(' ]; then
               k=${#st}; SP[k]=$P; SW[k]=$W; SR[k]=$R; SV[k]=$v; SM[k]=$m; st+=d; i=$((i+1)); dq=0; P=0; W=0; R=0; v=""; m=""; has=0
             fi ;;
        '`') m+=$ch; v+=$ch; k=${#st}; SP[k]=$P; SW[k]=$W; SR[k]=$R; SV[k]=$v; SM[k]=$m; st+=b; dq=0; P=0; W=0; R=0; v=""; m=""; has=0 ;;
        *) v+=$ch; m+=_ ;;
      esac
      continue
    fi
    top=${st: -1}
    case $ch in
      "'") sq=1; has=1 ;;
      '"') dq=1; has=1 ;;
      '$') has=1; m+=$ch; v+=$ch
           case ${s:i+1:1} in
             "'") sq=2; i=$((i+1)) ;;
             '(') k=${#st}; SP[k]=$P; SW[k]=$W; SR[k]=$R; SV[k]=$v; SM[k]=$m; st+=u; i=$((i+1)); P=0; W=0; R=0; v=""; m=""; has=0 ;;
           esac ;;
      '`') if [ "$top" = b ] || [ "$top" = B ]; then
             e37w_end || return 0
             st=${st%?}; k=${#st}; P=${SP[k]}; W=${SW[k]}; R=${SR[k]}; v=${SV[k]}; m=${SM[k]}; has=1; [ "$top" = b ] && dq=1
           else
             has=1; m+=$ch; v+=$ch; k=${#st}; SP[k]=$P; SW[k]=$W; SR[k]=$R; SV[k]=$v; SM[k]=$m; st+=B; P=0; W=0; R=0; v=""; m=""; has=0
           fi ;;
      ' '|$'\t'|$'\r') e37w_end || return 0 ;;
      '#') if [ "$has" = 0 ]; then
             while [ "$i" -lt "$n" ] && [ "${s:i:1}" != $'\n' ]; do i=$((i+1)); done
             i=$((i-1))
           else v+=$ch; m+=$ch; fi ;;
      $'\n'|';'|'|') e37w_end || return 0; P=0; W=0; R=0 ;;
      '&') e37w_end || return 0
           if [ "${s:i+1:1}" = '>' ]; then i=$((i+1)); [ "${s:i+1:1}" = '>' ] && i=$((i+1)); R=1; else P=0; W=0; R=0; fi ;;
      '(') e37w_end || return 0
           k=${#st}; SP[k]=0; SW[k]=0; SR[k]=0; SV[k]=""; SM[k]=""; st+=p; P=0; W=0; R=0 ;;
      ')') e37w_end || return 0
           if [ -n "$st" ]; then
             st=${st%?}; k=${#st}
             if [ "$top" = p ]; then P=0; W=0; R=0
             else P=${SP[k]}; W=${SW[k]}; R=${SR[k]}; v=${SV[k]}; m=${SM[k]}; has=1; [ "$top" = d ] && dq=1; fi
           else P=0; W=0; R=0; fi ;;
      '>') if [ "$has" = 1 ] && [[ $m =~ ^[0-9]+$ ]]; then has=0; v=""; m=""; else e37w_end || return 0; fi
           case ${s:i+1:1} in '>'|'|'|'&') i=$((i+1)) ;; esac
           R=1 ;;
      '<') if [ "$has" = 1 ] && [[ $m =~ ^[0-9]+$ ]]; then has=0; v=""; m=""; else e37w_end || return 0; fi
           R=2
           case ${s:i+1:2} in
             '<<') i=$((i+2)) ;;
             '<'*) i=$((i+1)); [ "${s:i+1:1}" = - ] && i=$((i+1)) ;;
             '>'*) i=$((i+1)); R=1 ;;
             '&'*) i=$((i+1)) ;;
             '('*) R=0 ;;
           esac ;;
      *) v+=$ch; m+=$ch; has=1 ;;
    esac
  done
  e37w_end || return 0
  return 1
}
# e0dc37_body: the crude reading of an unquoted heredoc's body that holds a $( or a backtick (see the shortcut above).
e0dc37_body() {
  local b=${QA_BODY//[\'\"\\]/} re1 re2 l
  re1='>[>|&]?[[:space:]]*[^[:space:];&|<>()]*[$`*?[{]'
  re2='(^|[^A-Za-z0-9_.-])(cp|mv|ln|install|tee)(\.(exe|cmd|bat|com))?($|[^A-Za-z0-9_-])'
  E37_M=$MSG_E0DC37_DYNW
  [[ $b =~ $re1 ]] && return 0
  shopt -s nocasematch; [[ $b =~ $re2 ]] && { shopt -u nocasematch; return 0; }; shopt -u nocasematch
  return 1
}
# E0d-closeout-36 (F1): the readings below join a backslash-newline everywhere, a quoted heredoc's body included, where bash
# keeps it, so behind  cat <<'E' / a\ / E  they took the delimiter line and every later line for body. A helper's command
# that holds one (also backslash, CR, newline) is refused here, before the first exit 0 and before any reading: above this
# line stand only definitions, the payload parse and the NUL refusal. The test is subagent()'s; the main session's readings
# are unchanged. In degraded mode the regex reading leaves the escape \r as two bytes, so it is read as a CR here; that
# reading also turns a literal backslash-n into a newline, which refuses a helper's command that holds \\n (fail closed).
# Fix round 4: read helper commands as raw text before any spelling or heredoc parser. This is deliberately a
# small lexical allow-shape: it never decodes escapes or removes quotes. E37_PLAIN_TOKEN names a refusal.
# Fix round 5: e0dc37_plain reads a quote span at a time, not a byte at a time (round 4's loop took 5.8 s of an 18.8 KB
# command on the Pi); its decisions are round 4's (300,000 random strings, none it allows that round 4 refused), and only
# the refusal it names first may differ when a command holds two. E37_PLAIN_DQ is 1 when the refused $' $" or backslash
# sits inside double quotes, where single quotes are the fix.
# E0d-closeout-37 fix round 6 (design change 4, the lead's ruling on PR 488): no secret spelling is named. e0dc37_words reads a
# helper's raw command once, a byte at a time, with bash's quote state: inside '...' every byte is literal; inside "..." a $ and
# a backtick act; outside quotes a $, a backtick, * ? [, a backslash and a brace list act. It cuts words at unquoted blanks,
# newlines and ; & | ( ) < >, skips a comment, and judges every word, its quotes and backslashes removed, with the secret
# wall's own token_names_secret (is_secret_path and its readers, a leading @, an =, a :, a -X and a comma part).
# A word that holds an acting byte passes only as a glob under a safe tree (E37_SAFE): its literal text before the first acting
# byte, after one glued @, --name= or -X, starts with a safe prefix (or ./ and one), it holds no .., no segment of it that
# starts with a dot holds a glob (where globskipdots is off .? matches ..), and the word and each of its /-suffixes pass
# token_names_secret. A $ or a backtick passes only as a word that is $HOME ${HOME} $PWD ${PWD} $TMPDIR or ${TMPDIR} alone, or
# "$NAME" inside the body of a for NAME in loop of the same command; that NAME (and IFS, for the unquoted three) must appear
# in the command nowhere else, so no assignment, read, printf -v or declare reaches it. A brace list and an extglob are refused.
# With $2 = 1 (every helper but lead-ops: verifier F5), a shell program word followed by an option is refused, but bash -n FILE;
# with $2 = 0 (lead-ops) only a -c option word in the shell word's own simple command is (round-5 F3: bash -o x -c), so ssh h bash -s stays.
# shortcut: a glob under a safe tree reaches what that tree holds, a secret-named file or a link put there included; the
# guard reads words, not the filesystem.
E37_SAFE=(docs/ scripts/ journal/ runbooks/ decisions/ memory/ config/ tests/ .claude/skills/ .claude/agents/)   # not /tmp/, the shared tree (lead's ruling, round 6 part 2); a literal /tmp path is no acting word
MSG_E0DC37_SHOPT="BLOCKED (E0d-closeout-37, fix round 6, F3): a helper's shell program word (bash, sh, zsh, dash or ksh, at any path) is followed by a word that starts with - or +, an option that can take its own argument and hide a -c behind it; bash -n FILE alone is allowed. Run a script file named literally with no option before it, or write the commands to a script file in your scratch folder and run that."
E37_FIX="use the Read tool, or name a path under a safe tree (docs/ scripts/ journal/ runbooks/ decisions/ memory/ config/ tests/ .claude/skills/ .claude/agents/; a glob under /tmp/ is not), or write the path in full"
e0dc37_json() {   # $1 any bytes: sets E37_J, safe inside a JSON string (every byte but printable ASCII becomes ?)
  local LC_ALL=C
  local m=${1//\\/\\\\}
  m=${m//\"/\\\"}; E37_J=${m//[^[:print:]]/?}
}
e37_deny() {   # $1 the word as written, $2 what it holds, [$3 the fix round, 6 by default]: sets E37_WM, returns 1
  e0dc37_json "$1"
  E37_WM="BLOCKED (E0d-closeout-37, fix round ${3:-6}): the word $E37_J $2"
  return 1
}
# Fix round 8 (E0dc37-name, replacing round 7's folder model): is_secret_path knows every secret by its file name but five, which
# need a folder (.codex/auth.json, gh/hosts.yml, .claude/settings.local.json, dkim/*.private, proc/*/environ). A word that holds
# one of those names, its quotes and backslashes removed and lowercased, is refused in any folder, so no folder change (cd, pushd,
# -C, --git-dir, HOME=, an alias, a trap ...) is modelled. No left boundary, so a name after = : , a glued -X or inside a quoted
# string (awk's system(...)) is read; environ only as a whole name, after the start, a -X or a byte that is no letter, digit, _
# . or - (os.environ passes). The right boundary is the word's end or a byte that is no letter, digit, _ or -, so a trailing dot
# or blank (hosts.yml. on Windows) or :stream is read too. A backslash is read once removed and once as / (\proc\1\environ).
E37_FOLDER_NAME='(auth\.json|hosts\.yml|settings\.local\.json|\.private)($|[^a-z0-9_-])|(^-[a-z0-9]*|^|[^a-z0-9_.-])environ($|[^a-z0-9_-])'
e37_end() {   # e0dc37_words' end of a word (it reads and sets that function's locals); 1 to refuse, with E37_WM
  [[ $st == 1 ]] || return 0
  local v=$lit u=$uq t o=0 rest urest seg kw=0
  st=0; lit=''; uq=''
  if [[ $ex == 1 ]]; then sh=0
  else
    if [[ $opt == 0 && $shl == 1 && $v =~ ^[-+][A-Za-z]*c ]]; then   # lead-ops: a -c after a shell word, behind its options too
      e0dc37_json "$w"; E37_WM="$MSG_E0DC37_SHOPT (lead-ops: a -c in the shell word's own command; the option word: $E37_J)"; return 1
    fi
    t=${v##*/}; t=${t,,}; t=${t%.exe}
    [[ $opt == 0 ]] && case $t in bash|sh|zsh|dash|ksh) shl=1 ;; esac
    if [[ $sh != 0 && $v == [-+]* ]]; then
      [[ $sh == 1 && $v == -n ]] || { e0dc37_json "$w"; E37_WM="$MSG_E0DC37_SHOPT (the option word: $E37_J)"; return 1; }
      sh=2
    else
      sh=0
      [[ $opt == 1 ]] && case $t in bash|sh|zsh|dash|ksh) sh=1 ;; esac
    fi
    t=${v,,}   # E0dc37-name
    [[ ${t//\\/} =~ $E37_FOLDER_NAME || ${t//\\//} =~ $E37_FOLDER_NAME ]] && { e37_deny "$w" "names auth.json, hosts.yml, settings.local.json, a .private file or environ, a secret file in the folder is_secret_path names, and the guard refuses that name in any folder. Only the lead reads a secret file: ask the lead for a boolean, a length or a hash." 8; return 1; }
    [[ -n $v && -z ${e37c[$v]+x} ]] && { e37c[$v]=0; token_names_secret "$v" && e37c[$v]=1; }   # a word is judged once per command
    [[ -n $v && ${e37c[$v]} == 1 ]] && { e37_deny "$w" "names a secret path once its quotes and backslashes are removed (is_secret_path). Only the lead reads a secret file: ask the lead for a boolean, a length or a hash."; return 1; }
    [[ $u == *\{* && $u =~ \{.*(,|\.\.).*\} ]] && { e37_deny "$w" "holds a brace list, which the shell turns into other words; $E37_FIX."; return 1; }
    if [[ $u == *[*?[\\]* && $w != '[' && $w != '[[' ]]; then
      t=${u%%[*?[\\]*}; t=${v:0:${#t}}
      if [[ $t == @* ]]; then o=1
      elif [[ $t =~ ^--[A-Za-z0-9][A-Za-z0-9_-]*= ]]; then o=${#BASH_REMATCH[0]}
      elif [[ $t == -[A-Za-z]?* ]]; then o=2
      fi
      v=${v:o}; u=${u:o}; t=${t:o}
      while [[ $t == ./* ]]; do t=${t:2}; done
      for seg in "${E37_SAFE[@]}"; do [[ $t == "$seg"* ]] && { kw=1; break; }; done
      [[ $kw == 1 ]] || { e37_deny "$w" "holds a glob or a backslash outside a safe tree, where the shell can turn it into a secret name; $E37_FIX."; return 1; }
      [[ $v == *..* ]] && { e37_deny "$w" "holds .. beside a glob; $E37_FIX."; return 1; }
      rest=$v; urest=$u
      while :; do
        seg=${rest%%/*}
        [[ $seg == .* && ${urest:0:${#seg}} == *[*?[]* ]] && { e37_deny "$w" "holds a glob in a name that starts with a dot; $E37_FIX."; return 1; }
        [[ $rest == */* ]] || break
        rest=${rest#*/}; urest=${urest:${#seg}+1}
        token_names_secret "$rest" && { e37_deny "$w" "could name a secret path inside a safe tree (is_secret_path). Only the lead reads a secret file: ask the lead."; return 1; }
      done
    fi
  fi
  ex=0
  [[ $w == in && $w1 =~ ^[A-Za-z_][A-Za-z0-9_]*$ && $w2 == for && $c2 == 1 ]] && { fp+=("$w1"); fh[$w1]=$(( ${fh[$w1]:-0} + 1 )); }
  if [[ $cw == 1 ]]; then
    case $w in
      do) dd=$((dd+1)); if (( ${#fp[@]} )); then fa[dd]=${fp[0]}; fp=("${fp[@]:1}"); fi ;;
      done) unset 'fa[dd]'; (( dd > 0 )) && dd=$((dd-1)) ;;
    esac
  fi
  w2=$w1; c2=$c1; w1=$w; c1=$cw
  case $w in do|then|else|elif|'{'|'!'|time) cp=1 ;; *) cp=0 ;; esac
  w=''
  return 0
}
E42_ANSI_RE=$'^(\\$\'(\\\\[nrt]){1,8}\')($|[ \t\n;&|()<>])'
E42_DQ_RE='^([^"\\]|\\[^\\$`])*"'
e0dc42_high_before_slash() { local LC_ALL=C re=$'[\200-\377]\\\\'; [[ $1 =~ $re ]]; }
e0dc37_words() {   # $1 the raw command, $2 1 to apply the shell-option rule; true to refuse, with E37_WM the message
  local LC_ALL=C
  local s=$1 n=${#1} off=0 j=0 c=${1:0:512} ch nx q='' w='' lit='' uq='' st=0 ex=0 cp=1 cw=1 sh=0 shl=0 opt=${2:-1} dd=0 w1='' w2='' c1=0 c2=0 t k name re
  local -a fp=() fa=()
  local -A fh=() fu=() eu=() e37c=()
  while (( off + j < n )); do
    (( j > 400 )) && { off=$((off+j)); c=${s:off:512}; j=0; }   # a window of the command: a slice of a long string costs its length
    ch=${c:j:1}
    if [[ $q == "'" ]]; then
      t=${c:j:64}; t=${t%%\'*}   # a run of plain bytes is taken in one step (64 at most: a slice of a long string is cheap)
      if [[ -n $t ]]; then lit+=$t; uq+=${t//?/_}; w+=$t; j=$((j+${#t})); continue; fi
      if [[ $ch == "'" ]]; then q=''; else lit+=$ch; uq+=_; fi
      w+=$ch; j=$((j+1)); continue
    fi
    if [[ $q == '"' ]]; then
      t=${c:j:64}; t=${t%%[\"\\\$\`]*}
      if [[ -n $t ]]; then lit+=$t; uq+=${t//?/_}; w+=$t; j=$((j+${#t})); continue; fi
      case $ch in
        '"') q='' ;;
        \\) nx=${c:j+1:1}
            case $nx in
              \$|\`|\"|\\) lit+=$nx; uq+=_; w+=$ch$nx; j=$((j+2)); continue ;;
              $'\n') w+=$ch$nx; j=$((j+2)); continue ;;
              *) lit+=$ch; uq+=_ ;;
            esac ;;
        \$) re='^\$([A-Za-z_][A-Za-z0-9_]{0,63})"'
            t=${c:j:70}
            if [[ $w == '"' && $t =~ $re ]]; then
              name=${BASH_REMATCH[1]}; k=${#BASH_REMATCH[0]}; nx=${c:j+k:1}
              if [[ ( -z $nx || $nx == [[:space:]\;\&\|\(\)\<\>] ) && " ${fa[*]} " == *" $name "* ]]; then
                fu[$name]=$(( ${fu[$name]:-0} + 1 )); w+=${BASH_REMATCH[0]}; q=''; ex=1; j=$((j+k)); continue
              fi
            fi
            t=${c:j:64}; w+=${t%%[ $'\t\n'\;\&\|\(\)\<\>]*}; e37_deny "$w" "holds a variable or a substitution; only \$HOME, \$PWD or \$TMPDIR alone, or \$f in double quotes inside the body of its own for f in loop, pass. $E37_FIX."; return 0 ;;
        \`) w+=$ch; e37_deny "$w" "holds a backtick; $E37_FIX."; return 0 ;;
        *) lit+=$ch; uq+=_ ;;
      esac
      w+=$ch; j=$((j+1)); continue
    fi
    t=${c:j:64}; t=${t%%[ $'\t\n'\;\&\|\(\)\<\>\'\"\\\$\`#]*}
    if [[ -n $t ]]; then [[ $st == 1 ]] || { st=1; cw=$cp; }; lit+=$t; uq+=$t; w+=$t; j=$((j+${#t})); continue; fi
    case $ch in
      ' '|$'\t'|$'\n'|';'|'&'|'|'|'('|')'|'<'|'>')
        [[ $ch == '(' && $st == 1 && ${w: -1} == [?*+@!] ]] && { w+=$ch; e37_deny "$w" "opens an extended glob; $E37_FIX."; return 0; }
        [[ $st == 1 ]] && { e37_end || return 0; }   # a word ends here (a separator after a separator ends none)
        case $ch in ' '|$'\t'|'<'|'>') ;; *) cp=1; shl=0 ;; esac ;;
      "'"|'"') [[ $st == 1 ]] || { st=1; cw=$cp; }; q=$ch; w+=$ch ;;
      \\) nx=${c:j+1:1}
          if [[ $nx == $'\n' ]]; then j=$((j+2)); continue; fi
          [[ $st == 1 ]] || { st=1; cw=$cp; }
          lit+=${nx:-\\}; uq+=\\; w+=$ch$nx; j=$((j+2)); continue ;;   # a last backslash stays itself
      '#') if [[ $st == 1 ]]; then lit+=$ch; uq+=$ch; w+=$ch
           else t=${s:off+j}; t=${t%%$'\n'*}; j=$((j+${#t})); continue; fi ;;
      \$) t=${s:off+j:64}
          if [[ $st == 0 && $cp == 0 && $t =~ $E42_ANSI_RE ]]; then
            j=$((j+${#BASH_REMATCH[1]})); continue
          fi
          re='^\$(\{(HOME|PWD|TMPDIR)\}|(HOME|PWD|TMPDIR))'
          t=${c:j:10}
          if [[ $st == 0 && $t =~ $re ]]; then
            k=${#BASH_REMATCH[0]}; nx=${c:j+k:1}; name=${BASH_REMATCH[2]}${BASH_REMATCH[3]}
            if [[ -z $nx || $nx == [[:space:]\;\&\|\(\)\<\>] ]]; then
              eu[$name]=$(( ${eu[$name]:-0} + 1 )); st=1; cw=$cp; ex=1; w=${BASH_REMATCH[0]}; j=$((j+k)); continue
            fi
          fi
          t=${c:j:64}; w+=${t%%[ $'\t\n'\;\&\|\(\)\<\>]*}; e37_deny "$w" "holds a variable or a substitution; only \$HOME, \$PWD or \$TMPDIR alone, or \$f in double quotes inside the body of its own for f in loop, pass. $E37_FIX."; return 0 ;;
      \`) w+=$ch; e37_deny "$w" "holds a backtick; $E37_FIX."; return 0 ;;
      *) [[ $st == 1 ]] || { st=1; cw=$cp; }; lit+=$ch; uq+=$ch; w+=$ch ;;
    esac
    j=$((j+1))
  done
  e37_end || return 0
  # an exception's name appears nowhere else: each token of it is one of its uses or one for header (IFS too, for $HOME and the rest)
  (( ${#eu[@]} )) && eu[IFS]=0
  for name in "${!fu[@]}" "${!eu[@]}"; do
    re="(^|[^A-Za-z0-9_])${name}([^A-Za-z0-9_]|\$)"; t=$s; k=0
    while [[ $t =~ $re ]]; do k=$((k+1)); t=${t#*"${BASH_REMATCH[0]}"}; t=${BASH_REMATCH[2]}$t; done
    (( k == ${fu[$name]:-0} + ${fh[$name]:-0} + ${eu[$name]:-0} )) ||
      { e37_deny "\$$name" "is read as its own word, but the command names $name elsewhere too (an assignment, a read or a second loop could change it); $E37_FIX."; return 0; }
  done
  return 1
}
e0dc37_glob_word() {
  local w=$1 re='[*?\[]' glob
  [[ $w =~ $re ]] || return 1
  glob=${BASH_REMATCH[0]}
  re='(^|/)\.'
  if [[ $w =~ $re || $w =~ (\.key|\.pem|\.p12|\.token|\.netrc|\.pgpass|mailcow\.conf|id_|app-pass|aws-cred|dkim) ]]; then
    E37_PLAIN_TOKEN="glob $glob beside dot-led or secret name"; return 0
  fi
  return 1
}
e0dc37_plain() {
  local s=$1 rest=$1 seg u q='' word='' brace='' param=0 prev='' c k p re part parts cand
  E37_PLAIN_TOKEN=''; E37_PLAIN_DQ=0; E42_C1_PAIR=0
  [[ $s == *$'\x60'* ]] && { E37_PLAIN_TOKEN='backtick'; return 0; }   # \x60, a backtick
  [[ $s == *'<<'* ]] && { E37_PLAIN_TOKEN='<<'; return 0; }
  [[ $s == *'<('* ]] && { E37_PLAIN_TOKEN='<('; return 0; }
  [[ $s == *'>('* ]] && { E37_PLAIN_TOKEN='>('; return 0; }
  while [[ -n $rest ]]; do
    if [[ $q == '"' && ${rest%%\"*} == *\\* ]]; then
      if [[ $rest =~ $E42_DQ_RE ]]; then
        seg=${BASH_REMATCH[0]}
        if ! e0dc42_high_before_slash "$seg"; then
          rest=${rest:${#seg}}; word+=$seg; q=''; E42_C1_PAIR=1; continue
        fi
      fi
      E37_PLAIN_TOKEN='backslash outside single quotes'; E37_PLAIN_DQ=1; return 0
    fi
    if [[ -z $q ]]; then seg=${rest%%[\'\"]*}; else seg=${rest%%"$q"*}; fi
    rest=${rest:${#seg}}
    if [[ -z $q && $seg == *'$' && $rest == "'"* ]]; then
      cand='$'"$rest"
      if [[ $cand =~ $E42_ANSI_RE ]]; then
        p=${seg:0:${#seg}-1}
        case ${p: -1} in
          ''|' '|$'\t'|$'\n'|';'|'&'|'|'|'('|')'|'<'|'>')
            rest=${rest:${#BASH_REMATCH[1]}-1}; seg=${seg:0:${#seg}-1}x ;;
        esac
      fi
    fi
    u=$seg
    if [[ $q != "'" ]]; then
      u=${u//$'\\\r\n'/}; u=${u//$'\\\n'/}
      if [[ $u == *\\* ]]; then
        E37_PLAIN_TOKEN='backslash outside single quotes'; [[ $q == '"' ]] && E37_PLAIN_DQ=1; return 0
      fi
    fi
    if [[ $seg == *\$[\'\"]* || ( $seg == *\$ && -n $rest ) ]]; then
      if [[ $seg == *\$\"* || ( $seg == *\$ && $rest == \"* ) ]]; then E37_PLAIN_TOKEN='$"'; else E37_PLAIN_TOKEN="\$'"; fi
      [[ $q == '"' ]] && E37_PLAIN_DQ=1
      return 0
    fi
    if [[ -n $q ]]; then
      word+=$u
    else
      p=$u
      while [[ $p == *[{}]* ]]; do
        k=${p%%[\{\}]*}; c=${p:${#k}:1}
        [[ -n $k ]] && prev=${k: -1}
        [[ -n $brace && $param -eq 0 ]] && brace+=$k
        if [[ $c == '{' && $prev == '$' ]]; then ((param++))
        elif [[ $c == '}' && $param -gt 0 ]]; then ((param--))
        elif [[ $param -eq 0 ]]; then
          if [[ $c == '{' ]]; then brace='{'
          elif [[ -n $brace ]]; then
            if [[ $brace == *','* ]]; then E37_PLAIN_TOKEN='brace expansion {,}'; return 0; fi
            if [[ $brace == *'..'* ]]; then E37_PLAIN_TOKEN='brace expansion {..}'; return 0; fi
            brace=''
          fi
        fi
        prev=$c; p=${p:${#k}+1}
      done
      [[ -n $brace && $param -eq 0 ]] && brace+=$p
      [[ -n $p ]] && prev=${p: -1}
      if [[ $u == *[[:space:]\;\&\|\<\>\(\)]* ]]; then
        parts=${u//[[:space:]\;\&\|\<\>\(\)]/$'\x01'}
        word+=${parts%%$'\x01'*}
        e0dc37_glob_word "$word" && return 0
        parts=${parts#*$'\x01'}
        while [[ $parts == *$'\x01'* ]]; do
          part=${parts%%$'\x01'*}; parts=${parts#*$'\x01'}
          [[ $part == *[*?[]* ]] && e0dc37_glob_word "$part" && return 0
        done
        word=$parts
      else
        word+=$u
      fi
    fi
    [[ -z $rest ]] && break
    c=${rest:0:1}; rest=${rest:1}; word+=$c; prev=$c
    if [[ -z $q ]]; then q=$c; else q=''; fi
  done
  e0dc37_glob_word "$word" && return 0
  re='(^|[[:space:];|&()<>])eval([[:space:];|&()<>]|$)'
  if [[ $1 =~ $re ]]; then E37_PLAIN_TOKEN='eval'; return 0; fi
  re='(^|[[:space:];|&()<>/])(bash|sh|zsh|dash)([[:space:]]+-[[:alnum:]-]+)*[[:space:]]+-[[:alnum:]]*c[[:alnum:]]*([[:space:]]|$)'
  if [[ $1 =~ $re ]]; then E37_PLAIN_TOKEN='shell -c'; return 0; fi
  re='(^|[[:space:];|&()<>])source[[:space:]]+[^[:space:];|&()<>]*(\.claude/|secrets/|\.env|\.key|\.pem|\.p12|\.token|\.netrc|\.pgpass|mailcow\.conf|id_|app-pass|aws-cred|dkim)'
  if [[ $1 =~ $re ]]; then E37_PLAIN_TOKEN='source protected path'; return 0; fi
  re="(^|[;&|()]|"$'\n'")[[:space:]]*(command[[:space:]]+)?\.[[:space:]]+[^[:space:];|&()<>]*(\.claude/|secrets/|\.env|\.key|\.pem|\.p12|\.token|\.netrc|\.pgpass|mailcow\.conf|id_|app-pass|aws-cred|dkim)"
  if [[ $1 =~ $re ]]; then E37_PLAIN_TOKEN='. protected path'; return 0; fi
  return 1
}
if [ -n "$agent_id$agent_type" ]; then
  # shellcheck source=/dev/null
  [ -f "${BASH_SOURCE[0]%/*}/../../.claude/hooks/guard-secrets.sh" ] && . "${BASH_SOURCE[0]%/*}/../../.claude/hooks/guard-secrets.sh" 2>/dev/null || true
  declare -F token_names_secret >/dev/null 2>&1 || deny_plain "$MSG_NOSECMOD"
  E37_OPT=1; [ "$agent_type" = lead-ops ] && E37_OPT=0   # the shell-option rule is not lead-ops' (verifier F5)
  [[ -n $hwcwd ]] && token_names_secret "$hwcwd" &&   # E0dc37-name: a cwd that is itself a secret location, judged once
    deny_plain "BLOCKED (E0d-closeout-37, fix round 8): the payload's cwd is itself a secret location (a secrets folder, .ssh, .config/gh or another path token_names_secret reads), where a bare file name reads a secret. Only the lead reads a secret file: work from another folder, or ask the lead for a boolean, a length or a hash."
  e0dc37_words "$cmd" "$E37_OPT" && deny_plain "$E37_WM"   # E0dc37-words (fix round 6): before every older helper rule
  if e0dc37_plain "$cmd"; then
    e0dc37_json "$E37_PLAIN_TOKEN"
    case $E37_PLAIN_DQ$E37_PLAIN_TOKEN in
      1*) deny_plain "helper command holds $E37_J inside double quotes (E0d-closeout-37, fix round 4): single quotes are the fix, where \$ and a backslash are plain characters; or use the Write tool for file content, or a script file in your scratch folder" ;;
      0\$*) deny_plain "helper command holds $E37_J (E0d-closeout-37, fix round 4): a \$ before a quote; inside single quotes (a regex anchor such as '^\$') put the pattern in a file (grep -f); otherwise use plain single quotes, the Write tool for file content, or a script file in your scratch folder" ;;
      *) deny_plain "helper command holds $E37_J (E0d-closeout-37, fix round 4): use the Write tool for file content, or a script file in your scratch folder" ;;
    esac
  fi
  E0DC36_T=$cmd; [ "$DEGRADED" = 1 ] && E0DC36_T=${cmd//'\r'/$'\r'}
  case $E0DC36_T in *$'\\\n'*|*$'\\\r\n'*)
    deny_plain "helper command holds a backslash-newline: write it on one line or put it in a script file (E0d-closeout-36)" ;;   # E0dc36-bsnl
  esac
  # E0d-closeout-36 (c1): a helper's command whose text names a git control path (.git/hooks, .git/config, .git/info or
  # .git/modules, in any case, behind / or \, as $GIT_DIR/<name> too, and so inside a GIT_DIR= or --git-dir value) is
  # refused, a read included: the helper asks the lead. The text is read lowercased with its quotes removed, once with
  # each backslash as a slash and once with each backslash dropped, as bash drops an escape.
  # shortcut: a lexical reading (a glob, a variable or a cd into .git names no path here), until PR 473's git-control rule merges.
  E0DC36_T=${cmd,,}; E0DC36_T=${E0DC36_T//[\'\"]/}
  re_e0dc36='(\.git|git_dir)\}?(/+\.)*/+(hooks|config|info|modules)'
  [[ ${E0DC36_T//\\//} =~ $re_e0dc36 || ${E0DC36_T//\\/} =~ $re_e0dc36 ]] &&
    deny_plain "helper command names a git control path (E0d-closeout-36)"   # E0dc36-gitctl
  # E0d-closeout-37 (S-1, F-A): the secret wall and c1 read a word with its ' and " removed, so a helper spelled a secret or a
  # git control path past them (.\env, $'.env', .en$''v, $'.e\x6ev', .git/$'hooks', .git/refs/../hooks). Each word is read here
  # as bash leaves it (e0dc37_read) and refused when that reading names a secret path the plain reading does not (the one
  # definition, token_names_secret in guard-secrets.sh, sourced at this block's head before any helper ALLOW) or a git control path (c1's
  # expression). The plain spelling stays with the rules that read it, with their data positions.
  [[ $cmd == *"\$'"* && $cmd == *'\c '* ]] && deny_plain "$MSG_E0DC37_NUL"   # a blank inside ANSI-C quotes splits the lexical words
  e0dc37_check "$cmd" && deny_plain "$E37_M"   # E0dc37-spell
  e0dc37_link "$cmd" && deny_plain "$MSG_E0DC37_LINK"   # E0dc37-link: gate on the unquoted program word
  e0dc37_asg "$cmd" && deny_plain "$MSG_E0DC37_ASG"   # E0dc37-asg (fix round 2, F-B)
fi
[ -z "$cmd" ] && exit 0
lc=${cmd,,}
[[ $lc =~ (merge|comment|issue|label|alias|ext|api|push|graphql|preflight|findings|review|reopen) ]] && SENSITIVE=1

# E0d-closeout-6 (D1/D2/D3): scan once, decide data-only once, and pick the text each rule reads.
qa_scan "$cmd"
if [ -n "$agent_id$agent_type" ]; then
  read -ra E37_PATTERN_WORDS <<<"${QA_STRIPPED//$'\n'/ }"
  e0dc37_secret_pattern "${E37_PATTERN_WORDS[@]}" && deny_plain "$MSG_E0DC37"   # E0dc37-range/glob
fi
if qa_data_only; then QA_DATA=1; else QA_DATA=0; fi
if [ "$QA_DATA" = 1 ]; then HW_INPUT=$QA_MARKED; else HW_INPUT=$QA_STRIPPED; fi
# E0dc37-dynw (fix round 2 of PR 488, F-B): the helper's write through a run-time name, read on the scan above. No helper ALLOW
# stands before this line: between the helper block and here only an empty command exits.
if [ -n "$agent_id$agent_type" ]; then
  E0DC37_T=${QA_STRIPPED//[\'\"\\]/}; E0DC37_T=${E0DC37_T,,}
  case $E0DC37_T in
    *'>'*|*cp*|*mv*|*ln*|*install*|*tee*) case $QA_STRIPPED in *['$`*?[{']*) e0dc37_wdyn "$QA_STRIPPED" && deny_plain "$E37_M" ;; esac ;;   # E0dc37-dynw
    *=*.git*) e0dc37_wdyn "$QA_STRIPPED" && deny_plain "$E37_M" ;;   # E0dc37-asg, a value with a quoted blank
  esac
  [ "$QA_UHD" = 1 ] && case $QA_BODY in *'$('*|*'`'*) e0dc37_body && deny_plain "$E37_M" ;; esac   # E0dc37-hdbody
fi

subagent() { [ -n "$agent_id$agent_type" ]; }
merger() { [ -n "$agent_id" ] && [ "$agent_type" = lead-merger ]; }
# E0dc29-credenv: a helper cannot change the credential selection by an inline assignment or option.
# This literal list is checked against settings.json's env keys by the merge-guard self-test.
E0DC29_CRED_NAMES=' GH_TOKEN GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 GIT_CONFIG_PARAMETERS GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_CONFIG_NOSYSTEM '
e0dc29_cred_name() { [[ $E0DC29_CRED_NAMES == *" ${1^^} "* ]]; }
e0dc29_normalise() {
  E0DC29_NORM=${1//[\'\"]/}
  E0DC29_NORM=${E0DC29_NORM//\\/}
}
if subagent && [ "$QA_DATA" = 0 ]; then
  # E0dc29-credenv: join Bash line continuations, then strip quotes and backslashes once.
  # Credential names are ASCII identifier tokens; other checks keep punctuation needed by git and URLs.
  E0DC29_TEXT=$QA_STRIPPED
  if [[ $cmd == *$'\\'$'\n'* ]]; then
    qa_scan "${cmd//$'\\'$'\n'/}"
    E0DC29_TEXT=$QA_STRIPPED
    qa_scan "$cmd" # restore the ordinary reading for the rules after E0dc29-credenv
  fi
  e0dc29_normalise "$E0DC29_TEXT"
  E0DC29_TEXT=$E0DC29_NORM
  E0DC29_TOKENS=${E0DC29_TEXT//[!A-Za-z0-9_]/ }
  read -ra E0DC29_NAMES <<<"${E0DC29_TOKENS//$'\n'/ }"
  for E0DC29_C in "${E0DC29_NAMES[@]}"; do
    if e0dc29_cred_name "$E0DC29_C"; then
      deny_plain "BLOCKED (E0dc29-credenv): a helper named $E0DC29_C, which selects the GitHub credential; return the action to the lead."
    fi
  done
  # [A-Za-z0-9_.=:@/+-] retains option, config-key and SSH URL punctuation; every other byte ends a word.
  E0DC29_WORD_TEXT=${E0DC29_TEXT//[!A-Za-z0-9_.=:@\/+\-]/ }
  read -ra E0DC29_WORDS <<<"${E0DC29_WORD_TEXT//$'\n'/ }"
  for ((E0DC29_I=0; E0DC29_I<${#E0DC29_WORDS[@]}; E0DC29_I++)); do
    E0DC29_W=${E0DC29_WORDS[E0DC29_I]}
    E0DC29_NEXT=${E0DC29_WORDS[E0DC29_I+1]:-}
    case ${E0DC29_W,,} in git-credential-manager|credential-manager|cmdkey)
      deny_plain 'BLOCKED (E0dc29-credenv): a helper named a credential manager; return the action to the lead.' ;;
    esac
    # E0dc29-credenv rev 5.1: git over SSH uses the account's SSH key, not GH_TOKEN (HARNESS L8(c)); literal words only.
    case ${E0DC29_W,,} in *git_ssh*|*sshcommand*|*git@github.com*|*ssh://*)
      deny_plain 'BLOCKED (E0dc29-credenv): a helper named an SSH route to GitHub (GIT_SSH, GIT_SSH_COMMAND, core.sshCommand, git@github.com or ssh://), which uses the account SSH key, not the read-only token; return the action to the lead.' ;;
    esac
    case ${E0DC29_W,,} in
      -c|--config-env)
        [[ ${E0DC29_NEXT,,} == credential.* ]] &&
          deny_plain 'BLOCKED (E0dc29-credenv): a helper changed credential. config; return the action to the lead.'
        [[ ${E0DC29_NEXT,,} == core.hookspath* ]] && deny_plain "$MSG_HOOKSPATH" ;;   # E0dc34-gitctl (R3a)
      -c*|--config-env=*)
        E0DC29_KEY=${E0DC29_W#-c}
        E0DC29_KEY=${E0DC29_KEY#--config-env=}
        [[ ${E0DC29_KEY,,} == credential.* || ( -z $E0DC29_KEY && ${E0DC29_NEXT,,} == credential.* ) ]] &&
          deny_plain 'BLOCKED (E0dc29-credenv): a helper changed credential. config; return the action to the lead.'
        [[ ${E0DC29_KEY,,} == core.hookspath* || ( -z $E0DC29_KEY && ${E0DC29_NEXT,,} == core.hookspath* ) ]] && deny_plain "$MSG_HOOKSPATH" ;;   # E0dc34-gitctl (R3a)
    esac
    if [ "${E0DC29_W,,}" = env ] && [[ $E0DC29_NEXT == -* ]]; then
      deny_plain 'BLOCKED (E0dc29-credenv): a helper used an env option that changes the inherited credential; return the action to the lead.'
    fi
  done
fi
# E0dc29-wrap: the only command that may discard the read-only session environment is a reviewed
# wrapper in this checkout. Its four no-write forms keep the caller's environment and need no pin.
WRAPPED=0; E0DC29_NOWRITE=0
case $cmd in
  'bash scripts/gh-write.sh --self-test'|'bash scripts/gh-cred-probe.sh'|\
  'bash scripts/gh-cred-probe.sh --status'|'bash scripts/gh-cred-probe.sh --self-test') E0DC29_NOWRITE=1 ;; # E0dc29-nowrite
esac
E0DC29_RAW_CMD=${cmd//$'\\'$'\n'/} # E0dc29-merge: Bash joins a line continuation before it runs the one segment
if [ "$E0DC29_NOWRITE" = 0 ]; then
  E0DC29_DATA=0
  [ "$QA_DATA" = 1 ] && E0DC29_DATA=1
  case $cmd in
    'git add '*|'git diff -- '*|'git log -- '*|'git ls-tree '*|'git hash-object --no-filters '*|'grep '*|'cat '*|'sed -n '*|'ls '*|'sha256sum '*|'bash -n '*)   # E0dc41-wrapdata (finding #468): two more read-only forms that may name the wrapper as data
      E0DC29_SAFE_FORM=1
      if [[ $cmd == 'bash -n '* ]]; then
        E0DC29_SYNTAX_PATH=${cmd#bash -n }
        [[ -n $E0DC29_SYNTAX_PATH && $E0DC29_SYNTAX_PATH != [-+]* && $E0DC29_SYNTAX_PATH != *[[:space:]]* ]] || E0DC29_SAFE_FORM=0
      fi
      if [ "$E0DC29_SAFE_FORM" = 1 ]; then
        case $cmd in *'$('*|*'`'*|*';'*|*'&'*|*'|'*|*'<'*|*'>'*|*$'\n'*) ;; *) E0DC29_DATA=1 ;; esac
      fi ;;
  esac
  if [ "$E0DC29_DATA" = 0 ] && [[ ${cmd,,} == *gh-write.sh* || ${cmd,,} == *gh-cred-probe.sh* ]]; then
    case $cmd in
      'bash scripts/gh-write.sh '*) WRAPPED=1; cmd=${cmd#bash scripts/gh-write.sh } ;;
      'bash scripts/gh-cred-probe.sh --writer') WRAPPED=2 ;;
      *) deny_plain 'BLOCKED (E0dc29-wrap): the wrapper or writer probe must be a whole, exact bash scripts/ form; run it from the main checkout on main, pulled, with no prefix or chain.' ;;
    esac
    if [ "$QA_LIVE" = 1 ] || [ "$QA_OPEN" = 1 ]; then
      deny_plain 'BLOCKED (E0dc29-wrap): the wrapper or writer probe must be alone in one shell segment, with no live substitution or unclosed quote.'
    fi
    E0DC29_MARKED=${QA_MARKED%$'\n'}
    case $E0DC29_MARKED in
      *';'*|*'&'*|*'|'*|*'<'*|*'>'*|*$'\n'*)
        deny_plain 'BLOCKED (E0dc29-wrap): the wrapper or writer probe must be alone in one shell segment, with no pipe, chain, redirect or extra command.' ;;
    esac
    if subagent && ! merger; then
      deny_plain 'BLOCKED (E0dc29-wrapper): the lead runs GitHub writes; return the push, PR or comment to the lead; this refusal ends this action.'
    fi
    m_root=$(CDPATH='' cd -P -- "${BASH_SOURCE[0]%/*}/../.." 2>/dev/null && pwd -P)
    m_cwd=$(CDPATH='' cd -P -- "$hwcwd" 2>/dev/null && pwd -P)
    { [ -n "$hwcwd" ] && [ -n "$m_root" ] && [ "$m_cwd" = "$m_root" ]; } ||
      deny_plain "BLOCKED (E0dc29-wrap cwd): run it from $m_root on main, pulled (git -C $m_root pull); use git -C <dir> for another worktree."
    git -C "$m_root" -c core.fsmonitor=false diff --quiet --no-ext-diff --no-textconv origin/main -- \
      scripts/gh-write.sh scripts/gh-cred-probe.sh scripts/findings.sh scripts/merge-preflight.sh .claude/settings.json ||
      deny_plain "BLOCKED (E0dc29-wrap pin): wrapper files differ from origin/main; run it from $m_root on main, pulled (git -C $m_root pull); use git -C <dir> for another worktree."
    [ "$WRAPPED" = 1 ] && { qa_scan "$cmd"; if qa_data_only; then QA_DATA=1; else QA_DATA=0; fi; if [ "$QA_DATA" = 1 ]; then HW_INPUT=$QA_MARKED; else HW_INPUT=$QA_STRIPPED; fi; }
  fi
fi
# E0d-closeout-20: the one dispatched merge agent, a payload with an agent_id and agent_type exactly lead-merger.
# A payload with agent_type alone is not it (rows M06, M24). Whether a `claude -p --agent` run sends an agent_id
# is UNMEASURED; either way every payload this test accepts is held to the three commands below.
merger() { [ -n "$agent_id" ] && [ "$agent_type" = lead-merger ]; }
# E0d-closeout-20, revision 2: the merger's WHOLE command is one of three, alone in its call, nothing before or
# after it (no cd, pipe, ';', '&&', newline, subshell, redirect, file write or script): its own pre-flight, the
# merge, a read of the PR in exactly one of the two field lists its procedure uses (fix round 1: no body, no
# comments, no other field, no --jq). Bash's =~ has no REG_NEWLINE, so ^ and $ anchor the whole string. The payload's cwd
# must be this hook's own checkout, because the pre-flight's path is relative to it. E0d-closeout-23 (finding #338 F7): a
# payload with no cwd, or an empty one, is refused; Claude Code's hook input carries cwd on every call (rows E0dc23 N).
MSG_MERGER="BLOCKED (E0d-closeout-20): a lead-merger runs only 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <40-hex>', 'bash scripts/gh-write.sh gh pr merge <pr> --merge --match-head-commit <40-hex>' or 'gh pr view <pr> --json state,headRefOid' or 'gh pr view <pr> --json state,mergedAt,mergeCommit', each alone in its call, from the lead's main checkout. Stop and return this line to the lead."
if merger; then
  re_mpf='^bash scripts/gh-write\.sh bash scripts/merge-preflight\.sh [1-9][0-9]* [0-9a-f]{40}$'
  re_mm='^bash scripts/gh-write\.sh gh pr merge [1-9][0-9]* --merge --match-head-commit [0-9a-f]{40}$'
  re_mv='^gh pr view [1-9][0-9]* --json (state,headRefOid|state,mergedAt,mergeCommit)$'
  [[ $E0DC29_RAW_CMD =~ $re_mpf ]] || [[ $E0DC29_RAW_CMD =~ $re_mm ]] || [[ $E0DC29_RAW_CMD =~ $re_mv ]] || deny "$MSG_MERGER"
  [ -n "$hwcwd" ] || deny "$MSG_MERGER"   # E0dc23-cwd
  m_root=$(CDPATH='' cd -P -- "${BASH_SOURCE[0]%/*}/../.." 2>/dev/null && pwd -P)
  m_cwd=$(CDPATH='' cd -P -- "$hwcwd" 2>/dev/null && pwd -P)
  { [ -n "$m_root" ] && [ "$m_cwd" = "$m_root" ]; } || deny "$MSG_MERGER"
fi

# ── §3 live-DNS tripwire — an ASK (never allow/deny of a guarded verb), so a raw read is sound ───────
if [[ $cmd == *example.org* ]]; then
  if [[ $cmd =~ (^|[^[:alnum:]])(curl|wget|http|cf|flarectl|nsupdate)([^[:alnum:]]|$) ]] \
     && [[ $cmd =~ (POST|PUT|PATCH|DELETE|--data|-X[[:space:]]) ]]; then
    ask "CLAUDE.md §3 TRIPWIRE: this looks like a MUTATING request touching example.org. That domain is live, third-party-hosted and READ-ONLY until the one-shot cutover. Confirm this is not a DNS change."
  fi
fi

# ── D26 / T4: the token dir is written only by the pre-flight, inside its own process. A pure deny. ──
if [[ $lc == *mail-app-merge* ]]; then
  deny "BLOCKED (E0d D26): the merge-token dir .git/mail-app-merge/ is written and emptied only by scripts/merge-preflight.sh inside its own process. Do not read, write or name it on a command line — run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>', which deletes and rewrites its own token."
fi

# ── A7b (D25): the secret-read rule for Bash lives in guard-secrets.sh and is SOURCED here by its literal
#    path beside this file — no second process, no second jq. A helper agent reading a secret path with a
#    read verb is refused (policy 17); the lead's reads pass. Degraded mode still has the fields (regex).
#    (SOURCING runs inline, so secret_bash_guard is defined immediately; the guard-git-local walk
#    functions, defined below, are called from the segment loop — NOT here.) ─────────────────────────
#    The source line names the file by its literal repo path (.claude/hooks/guard-secrets.sh, reached from
#    this hook's own dir), so merge-preflight.sh's closure check resolves it against the `.claude/` entry.
# shellcheck source=/dev/null
[ -f "${BASH_SOURCE[0]%/*}/../../.claude/hooks/guard-secrets.sh" ] && . "${BASH_SOURCE[0]%/*}/../../.claude/hooks/guard-secrets.sh" 2>/dev/null || true
if subagent; then
  # Fail CLOSED for a helper agent if the module did not load: a renamed or deleted guard-secrets.sh must
  # not silently drop the secret wall. The lead is never blocked by this.
  { declare -F secret_bash_guard >/dev/null 2>&1 && declare -F is_harness_path >/dev/null 2>&1 && declare -F is_git_path >/dev/null 2>&1 && declare -F is_gitconfig_path >/dev/null 2>&1; } \
    || deny_plain "$MSG_NOSECMOD"
  if secret_bash_guard "$cmd" "$agent_id" "$agent_type"; then deny_plain "$SECRET_REASON"; fi
fi

route_kind() {   # sets ROUTE from a joined, unquoted path (case-insensitive); no subshell
  local p=${1,,}; ROUTE=""
  [[ $p =~ pulls/[0-9]+/merge ]]      && { ROUTE=merge;   return; }
  [[ $p =~ (^|/)merges([/?#]|$) ]]    && { ROUTE=merge;   return; }
  [[ $p =~ pulls/[0-9]+/reviews ]]    && { ROUTE=review;  return; }
  [[ $p =~ issues/[0-9]+/comments ]]  && { ROUTE=comment; return; }
  [[ $p =~ issues/[0-9]+/labels ]]    && { ROUTE=label;   return; }
  [[ $p =~ (^|/)statuses/[^/?#]+ ]]   && { ROUTE=status;  return; }
}

gh_known() {   # $1 lowercased
  case $1 in
    alias|api|attestation|auth|browse|cache|co|codespace|completion|config|copilot|extension|extensions|ext|gist) return 0 ;;
    gpg-key|help|issue|label|org|pr|preview|project|release|repo|ruleset|run|search|secret|ssh-key|status) return 0 ;;
    variable|workflow|"") return 0 ;;
  esac
  return 1
}

# gh api: method / fields / graphql / endpoint — read from tokens (flags case-sensitive, route/verb not)
api_walk() {
  local s=$1 j w method="" field=0 filef=0 gq=0 endpoint="" skip=0 seen_api=0 t hasmut=0 write=0 ml cw=0 eps=""
  for ((j=s; j<NT; j++)); do
    w=${T[j]}
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    if [[ $w == -[!-X]?* ]]; then   # fix round 2 (PR #327): a short-option cluster, read by gh api's table (-iX PUT; -iX GET stays a read)
      dc_x "$w" "$DCV_API" fF; t=${T[j+1]:-}
      case ${DC_M,,} in w|post|put|patch|delete) cw=1 ;; +) case ${t,,} in post|put|patch|delete) cw=1 ;; esac ;; esac
    fi
    case $w in
      -X|--method)                 method=${T[j+1]:-}; skip=1; continue ;;
      -X*)                         method=${w#-X}; continue ;;
      --method=*)                  method=${w#--method=}; continue ;;
      -f|-F|--field|--raw-field)   field=1; [[ ${T[j+1]:-} == *@* ]] && filef=1; skip=1; continue ;;
      -f*|-F*)                     field=1; [[ $w == *@* ]] && filef=1; continue ;;
      --field=*|--raw-field=*)     field=1; [[ $w == *=@* ]] && filef=1; continue ;;
      --input|--input=*)           field=1; filef=1; [[ $w == --input ]] && skip=1; continue ;;
      -R|--repo|--hostname|-H|--header|-q|--jq|-t|--template|-p|--preview|--cache) skip=1; continue ;;
      -R*|--repo=*|-H*|-q*|-t*|-p*) continue ;;
      -*)                          continue ;;
    esac
    # a positional: the gh-api subcommand 'api' (skip once), then the endpoint
    if [ -z "$endpoint" ]; then
      if [ "$seen_api" = 0 ] && [ "${w,,}" = api ]; then seen_api=1; else endpoint=$w; fi
    fi
    eps+=" $w"   # fix round 2: every positional word, for the route below
  done
  [[ ${endpoint,,} == graphql || ${endpoint,,} == */graphql ]] && gq=1
  ml=${method,,}
  case $ml in post|put|patch|delete) write=1 ;; get) write=0 ;; "") [ "$field" = 1 ] && write=1 ;; esac
  [ "$cw" = 1 ] && write=1
  if subagent && [[ ${T[*],,} == *method-override* ]]; then write=1; fi   # E0dc33-write: a helper's method-override header is read as a write
  if [ "$gq" = 1 ]; then
    [ "$filef" = 1 ] && deny "$MSG_GRAPHQL"
    for ((j=s; j<NT; j++)); do t=${T[j],,}; [[ $t == *mutation* || $t == *mergepullrequest* || $t == *enablepullrequestautomerge* || $t == *mergebranch* ]] && hasmut=1; done
    [ "$hasmut" = 1 ] && deny "$MSG_GRAPHQL"
    return 0
  fi
  route_words "$eps"   # fix round 2 (PR #327's WO check B1): every positional word, each routed on its own
  # fix round 2: cut_write reads to the end of the command, so it runs only where a write can change the decision
  if [ "$write" = 0 ] && { [ -n "$ROUTE" ] || [ -z "$endpoint" ] || [[ $endpoint == *'$'* ]] || glued "$endpoint"; }; then
    cut_write && write=1   # fix round 1: a method word or a field flag after a substitution's close
  fi
  if [[ $endpoint == *'$'* ]]; then [ "$write" = 1 ] && deny "$MSG_DYNAMIC"; return 0; fi
  # E0d-closeout-19 (finding #129): a write with no endpoint word, where the command holds a substitution
  [ -z "$endpoint" ] && [ "$write" = 1 ] && [[ $cmd == *'$('* || $cmd == *'`'* ]] && deny "$MSG_DYNAMIC"
  [ "$write" = 1 ] && glued "$endpoint" && deny "$MSG_DYNAMIC"   # fix round 1: an endpoint glued to a $( or a backtick
  case $ROUTE in
    merge)                [ "$write" = 1 ] && deny "$MSG_MERGEAPI" ;;
    *)                    if subagent && [ "$write" = 1 ]; then deny "$MSG_RULE6"; fi ;;   # E0dc33-write: a helper's gh api write, on any route
  esac
}

# E0d-closeout-19 fix round 1 (PR #327's security lens F1 and verifier B1, finding #129). The main walk cuts a segment at
# a $( or a backtick and walks the words after the substitution's close as a segment of their own, so a method word or a
# data or field flag there is not in this client's walk (cut_write reads them), and a URL or endpoint word glued to the
# substitution is read without its run-time part (glued says so). Both read the text this reading walks, and each
# only ever leads to a refusal.
cut_write() {   # true when main_walk's current segment ($seg) was cut at a $( or a backtick and a later word marks a write
  local t=$cmd rest w; local -a L
  [ "$QA_DATA" = 1 ] && return 1                   # a data-only command holds no live substitution
  [ "$R2" = 1 ] && t=$SH_TEXT
  t=${t//$'\\'$'\n'/ }
  if [[ $t == *"$seg"'$('* ]]; then rest=${t#*"$seg"'$('}
  elif [[ $t == *"$seg"'`'* ]]; then rest=${t#*"$seg"'`'}
  else return 1; fi
  read -ra L <<<"${rest//$'\n'/ }"
  for w in "${L[@]}"; do
    w=${w//\'/}; w=${w//\"/}
    case $w in -X*|--request*|--method*|-d*|--data*|--json*|-F*|--form*|-T*|--upload-file*|--post-*|--body-*|-f*|--field*|--raw-field*|--input*) return 0 ;; esac
    case ${w,,} in post|put|patch|delete) return 0 ;; esac
  done
  return 1
}
glued() {   # $1 a URL or endpoint word: true when the walked text, unquoted, holds it glued to a $( or a backtick
  local t=$cmd
  [ "$R2" = 1 ] && t=$SH_TEXT
  t=${t//\'/}; t=${t//\"/}; t=${t//"$BS"/}
  [ -n "$1" ] && [[ $t == *"$1"'$('* || $t == *"$1"'`'* ]]
}

http_walk() {   # curl / wget / httpie / xh — flags case-sensitive
  local s=$1 j w method="" url="" dw=0 body="" t ml write=0 xw=0 hp urls="" tab="" wl=""
  hp=${T[s-1]##*/}; hp=${hp%.exe}; hp=${hp,,}   # the client (E0d-closeout-19, finding #323)
  case $hp in curl) tab=$DCV_CURL; wl=dFT ;; wget) tab=$DCV_WGET ;; esac   # fix round 2 (PR #327): the client's own table
  for ((j=s; j<NT; j++)); do
    w=${T[j]}
    if [[ $w == -[!-X]?* ]]; then   # fix round 2: a short-option cluster, read by the client's table (curl -sX PUT, -sd @f; -sX GET stays a read)
      dc_x "$w" "$tab" "$wl"; t=${T[j+1]:-}
      case ${DC_M,,} in w|post|put|patch|delete) xw=1 ;; +) case ${t,,} in post|put|patch|delete) xw=1 ;; esac ;; esac
    fi
    case $w in
      -X|--request)   method=${T[j+1]:-} ;;
      -X*)            method=${w#-X} ;;
      --request=*)    method=${w#--request=} ;;
      -G|--get)       method=GET ;;
      -d|--data|--data-raw|--data-binary|--data-urlencode|--json|-F|--form|-T|--upload-file) dw=1; body="$body ${T[j+1]:-}" ;;
      -d*|--data=*|--data-raw=*|--json=*|-F*|--form=*) dw=1; body="$body ${w#*=}" ;;
    esac
    # E0d-closeout-19 (finding #323): wget's --method and post or body flags, and an httpie or xh method word, mark a
    # write; they set xw only, so they never turn a write the lines above found into a read
    case $w in
      --method)            t=${T[j+1]:-}; case ${t,,} in post|put|patch|delete) xw=1 ;; esac ;;
      --method=*)          t=${w#--method=}; case ${t,,} in post|put|patch|delete) xw=1 ;; esac ;;
      --post-data|--post-data=*|--post-file|--post-file=*|--body-data|--body-data=*|--body-file|--body-file=*) xw=1 ;;
    esac
    case $hp in http|https|xh) case ${w,,} in post|put|patch|delete) xw=1 ;; esac ;; esac
    [[ ${w,,} =~ ^https?:// || ${w,,} == *api.github.com* || $w == /repos/* ]] && { url=$w; urls+=" $w"; }
  done
  ml=${method,,}
  case $ml in post|put|patch|delete) write=1 ;; get) write=0 ;; "") [ "$dw" = 1 ] && write=1 ;; esac
  [ "$xw" = 1 ] && write=1
  route_words "$urls"   # fix round 2 (PR #327's security lens F-3, its WO check B1): every URL word, each routed on its own
  # fix round 2: cut_write reads to the end of the command, so it runs only where a write can change the decision
  if [ "$write" = 0 ] && { [ -n "$ROUTE" ] || [ -z "$url" ] || [[ $urls == *'$'* ]] || glued "$url"; }; then
    cut_write && write=1   # fix round 1: a method word or a data flag after a substitution's close
  fi
  # E0d-closeout-19 (finding #129): a write whose URL is built at run time is unresolvable
  if [ "$write" = 1 ]; then
    [[ $urls == *'$'* ]] && deny "$MSG_DYNURL"   # fix round 2: any URL word
    glued "$url" && deny "$MSG_DYNURL"   # fix round 1: a URL word glued to a $( or a backtick
    if [ -z "$url" ]; then
      for ((j=s; j<NT; j++)); do [[ ${T[j]} == *'$'* ]] && deny "$MSG_DYNURL"; done
      [[ $cmd == *'$('* || $cmd == *'`'* ]] && deny "$MSG_DYNURL"
    fi
  fi
  [ -z "$url" ] && return 0
  if [[ ${urls,,} == *graphql || ${urls,,} == *graphql\ * ]]; then   # fix round 2: any URL word
    for ((j=s; j<NT; j++)); do t=${T[j],,}; [[ $t == *mutation* || $t == *mergepullrequest* || $t == *enablepullrequestautomerge* || $t == *mergebranch* ]] && deny "$MSG_GRAPHQL"; done   # E0d-closeout-19 (#323): every word, so a wget or httpie body is read too
    [[ $body == *@* ]] && deny "$MSG_GRAPHQL"
  fi
  case $ROUTE in
    merge)                [ "$write" = 1 ] && deny "$MSG_MERGEAPI" ;;
    *)                    if subagent && [ "$write" = 1 ] && { [ -n "$ROUTE" ] || [[ ${urls,,} == *github.com* ]]; }; then deny "$MSG_RULE6"; fi ;;   # E0dc33-write: a helper's HTTP write to GitHub, on any route
  esac
}

# E0d-closeout-19 fix round 2 (PR #327: its WO checks' B1, B2, L1 and L2, the verifier's F-C, the security lens's F-1 to
# F-3, the second-family review's two cases; finding #129). A client invocation is read by its own client's manual, and
# each word of it is classified once (revision 8, after the WO check's value-slot case). Each client has three lists
# from its manual: DCV_ the options that take a value naming no request target, method, config, proxy or host; DCD_ the
# options that take a value naming one; DCN_ the options that take none. curl 8.18.0 `curl --help all`: 273 options,
# 124 in DCV_ (146 names), 22 in DCD_ (27 names), 127 in DCN_ (159 names). gh 2.93.0 `gh api --help`: 16 flags, 7, 3
# and 6 (13, 4 and 7 names). BusyBox wget 1.37.0 `wget --help`: 13 options, 9, 0 and 4. httpie and xh had no manual on
# the planning laptop, so they have no lists. An option in no list is unknown. dc_x reads a short-option cluster by the
# DCV_ list for a write; route_words routes each word on its own, as route_kind reads one.
DCV_CURL=" -E -C -b -c -d -D -F -P -H -m -o -U -Q -r -e -Y -y -t -z -u -A -w --alt-svc --aws-sigv4 --cacert --capath --cert --cert-type --ciphers --connect-timeout --continue-at --cookie --cookie-jar --create-file-mode --crlfile --curves --data --data-ascii --data-binary --data-raw --data-urlencode --delegation --dns-interface --dns-ipv4-addr --dns-ipv6-addr --dump-header --ech --egd-file --engine --etag-compare --etag-save --expect100-timeout --form --form-string --ftp-account --ftp-alternative-to-user --ftp-method --ftp-port --ftp-ssl-ccc-mode --happy-eyeballs-timeout-ms --haproxy-clientip --header --hostpubmd5 --hostpubsha256 --hsts --interface --ip-tos --json --keepalive-cnt --keepalive-time --key --key-type --knownhosts --krb --libcurl --limit-rate --local-port --login-options --mail-auth --mail-from --mail-rcpt --max-filesize --max-redirs --max-time --netrc-file --noproxy --oauth2-bearer --output --output-dir --parallel-max --parallel-max-host --pass --pinnedpubkey --proto --proto-default --proto-redir --proxy-cacert --proxy-capath --proxy-cert --proxy-cert-type --proxy-ciphers --proxy-crlfile --proxy-header --proxy-key --proxy-key-type --proxy-pass --proxy-pinnedpubkey --proxy-service-name --proxy-tls13-ciphers --proxy-tlsauthtype --proxy-tlspassword --proxy-tlsuser --proxy-user --pubkey --quote --random-file --range --rate --referer --retry --retry-delay --retry-max-time --sasl-authzid --service-name --sigalgs --socks5-gssapi-service --speed-limit --speed-time --ssl-sessions --stderr --telnet-option --tftp-blksize --time-cond --tls-max --tls13-ciphers --tlsauthtype --tlspassword --tlsuser --trace --trace-ascii --trace-config --upload-flags --user --user-agent --vlan-priority --write-out "
DCD_CURL=" -K -h -x -X -T --abstract-unix-socket --config --connect-to --dns-servers --doh-url --help --ipfs-gateway --preproxy --proxy --proxy1.0 --request --request-target --resolve --socks4 --socks4a --socks5 --socks5-hostname --unix-socket --upload-file --url --url-query --variable "
DCN_CURL=" -a -q -f -G -g -I -0 -k -4 -6 -j -l -L -M -n -: -N -Z -# -p -J -O -R -S -i -s -2 -3 -1 -B -v -V --anyauth --append --basic --ca-native --cert-status --compressed --compressed-ssh --create-dirs --crlf --digest --disable --disable-eprt --disable-epsv --disallow-username-in-url --doh-cert-status --doh-insecure --dump-ca-embed --fail --fail-early --fail-with-body --false-start --follow --form-escape --ftp-create-dirs --ftp-pasv --ftp-pret --ftp-skip-pasv-ip --ftp-ssl-ccc --ftp-ssl-control --get --globoff --haproxy-protocol --head --http0.9 --http1.0 --http1.1 --http2 --http2-prior-knowledge --http3 --http3-only --ignore-content-length --insecure --ipv4 --ipv6 --junk-session-cookies --list-only --location --location-trusted --mail-rcpt-allowfails --manual --metalink --mptcp --negotiate --netrc --netrc-optional --next --no-alpn --no-buffer --no-clobber --no-keepalive --no-npn --no-progress-meter --no-sessionid --ntlm --ntlm-wb --out-null --parallel --parallel-immediate --path-as-is --post301 --post302 --post303 --progress-bar --proxy-anyauth --proxy-basic --proxy-ca-native --proxy-digest --proxy-http2 --proxy-insecure --proxy-negotiate --proxy-ntlm --proxy-ssl-allow-beast --proxy-ssl-auto-client-cert --proxy-tlsv1 --proxytunnel --raw --remote-header-name --remote-name --remote-name-all --remote-time --remove-on-error --retry-all-errors --retry-connrefused --sasl-ir --show-error --show-headers --silent --skip-existing --socks5-basic --socks5-gssapi --socks5-gssapi-nec --ssl --ssl-allow-beast --ssl-auto-client-cert --ssl-no-revoke --ssl-reqd --ssl-revoke-best-effort --sslv2 --sslv3 --styled-output --suppress-connect-headers --tcp-fastopen --tcp-nodelay --tftp-no-options --tls-earlydata --tlsv1 --tlsv1.0 --tlsv1.1 --tlsv1.2 --tlsv1.3 --tr-encoding --trace-ids --trace-time --use-ascii --verbose --version --xattr "
DCV_API=" -F --field -f --raw-field -H --header -q --jq -t --template -p --preview --cache "
DCD_API=" -X --method --hostname --input "
DCN_API=" -i --include --paginate --silent --slurp --verbose --help "
DCV_WGET=" -O -o -U -P -T -Y --header --post-data --post-file "
DCN_WGET=" -c -q -S --spider "
DCV_BODY=" -d --data --data-ascii --data-binary --data-raw --data-urlencode --json -F --form --form-string --post-data --post-file "
DC_SP=$'[\x0e\x0f`$()<>]'
DC_NEST=$'(\\$\\(|\\$\x0e|`|<\\(|>\\()"?\x0f*(\\$[\'"(\x0e]|`)'   # a substitution whose first word is built at run time too
DC_RD='^([0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?$'   # what can stand before the operator in a word that is only a redirect
dc_x() {   # $1 a short-option word, $2 the client's table, $3 the letters that make a write; sets DC_M: w, + (-X, its value next), the value glued to -X, or ""
  local o=${1#-} i ch; DC_M=""
  for ((i=0; i<${#o}; i++)); do
    ch=${o:i:1}
    case $3 in *"$ch"*) DC_M=w; return 0 ;; esac
    if [ "$ch" = X ]; then DC_M=${o:i+1}; [ -n "$DC_M" ] || DC_M=+; return 0; fi
    case $2 in *" -$ch "*) return 0 ;; esac   # an option that takes a value: the rest of the word is that value
  done
  return 0
}
route_words() {   # $1 words; sets ROUTE to merge when a word routes there, else to the first route a word shows
  local -; set -f
  local w r=""
  for w in $1; do route_kind "$w"; [ "$ROUTE" = merge ] && return 0; [ -n "$r" ] || r=$ROUTE; done
  ROUTE=$r
}
dc_c() {   # revision 8: $1 the shown start of a word, quotes removed; $2 1 when a hidden part follows it; $3 $4 $5 the client's DCV_ DCD_ DCN_ lists. Sets DC_N to the slot the NEXT word stands in: s (a DCV_ option's value), v (a DCD_ option's value, or the value of a cluster's last letter), u (uncertain), e (this word is --) or "" (a fresh word)
  local p=$1 i ch; DC_N=""
  case $p in
    --) if [ "$2" = 1 ]; then DC_N=u; else DC_N=e; fi ;;
    --*=*) ;;                                              # a long option and its value in one word
    --*) [ "$2" = 1 ] && { DC_N=u; return 0; }             # a hidden part can end the name
         case $3 in *" $p "*) DC_N=s; return 0 ;; esac
         case $4 in *" $p "*) DC_N=v; return 0 ;; esac
         case $5 in *" $p "*) return 0 ;; esac
         DC_N=u ;;                                         # an option the manual does not list
    -) [ "$2" = 1 ] && DC_N=u ;;
    -*) for ((i=1; i<${#p}; i++)); do
          ch=${p:i:1}
          case "$3$4" in
            *" -$ch "*)                                    # a letter that takes a value
              { [ "$((i+1))" -lt "${#p}" ] || [ "$2" = 1 ]; } && return 0   # its value is the rest of the word
              DC_N=v; [ "${#p}" = 2 ] && case $3 in *" -$ch "*) DC_N=s ;; esac
              return 0 ;;
          esac
          case $5 in *" -$ch "*) ;; *) DC_N=u; return 0 ;; esac
        done
        [ "$2" = 1 ] && DC_N=u ;;                          # a hidden part can add a letter
    '') [ "$2" = 1 ] && DC_N=u ;;                          # the word begins hidden: it can be any option
  esac
  return 0
}
dc_n() {   # revision 8: $1 a word of the word-marked text; true when the shell can expand it to no word or to several: an unquoted $ or backtick, an unquoted * ? [, or a quoted "$@" or ${...@...}
  local s=$1 i ch q=""
  [[ $s == *['$`*?[']* ]] || return 1
  for ((i=0; i<${#s}; i++)); do
    ch=${s:i:1}
    if [ "$q" = "'" ]; then [ "$ch" = "'" ] && q=""; continue; fi
    case $ch in
      \\) i=$((i+1)) ;;
      \") if [ -n "$q" ]; then q=""; else q='"'; fi ;;
      \') [ -z "$q" ] && q="'" ;;
      '$') if [ -n "$q" ]; then
             case ${s:i+1:1} in '@') return 0 ;; "$QA_OP") [[ ${s:i+1} == *@* ]] && return 0 ;; esac   # a quoted { reads as QA_OP
           else
             case ${s:i+1:1} in "'"|'"') ;; *) return 0 ;; esac
           fi ;;
      '`'|'*'|'?'|'[') [ -z "$q" ] && return 0 ;;
    esac
  done
  return 1
}
# One rule for a client whose words hold a part the text does not show: a $( or a backtick, a process substitution, or
# an ANSI-C or locale-quoted word ($'...' or $"..."). It reads qa_scan's word-marked text of this reading once, and each
# client (a curl, wget, http, https or xh word, gh then api, or a program word built at run time) from that word to the
# next ; & | or newline at its own depth, or the close of the substitution it sits in. Revision 8: each word after the
# client is classified once, by the client's lists, in the slot the words before it leave: the value of a DCV_ option
# (a hidden part there stays one word in that slot: C17, C19), the value of a DCD_ option or of a cluster's last letter
# (read, never a harmless slot), or a fresh word (an option, read by the lists, or an operand). A value is consumed and
# never read as an option. A redirect and its target are no argument, so the slot passes over them. A word after an
# option the lists do not hold, a word bash can expand to no word or to several, a word of an unquoted substitution, a
# word that begins hidden and every word after a `--` is never a harmless slot, nor is the next word while each can be
# an option that takes a value. It refuses a write (a method word, a method option whose value is not a literal GET or
# HEAD, a data, field or upload option, a cluster holding one, an ANSI-C or locale word where an option can go, a
# hidden config, or two words that begin hidden) whose words show a GitHub route or hold a hidden operand; a word that
# begins hidden beside a route the other words show; a run-time program word followed by a write or a route; and a
# graphql request whose query or body is hidden. Each word is read once; its time is not linear in the number of clients
# (finding #127). It only ever refuses.
dyn_client() {
  [ "$QA_DATA" = 1 ] && return 0
  local c=$QA_WORDMARKED w v t o x y pv="" pw="" cn on=0 g=0 pm=0 cp=1 aw=0 dep=0 cd=0 k e h kd="" tab="" wl="" wr=0 op=0 gq=0 gl=0 hw=0 rv="" rs=""
  local sd="" sn="" ps="" po="" z a r n0 on0 rt=0 dd=0
  local -a WS
  [[ $c == *'$('* || $c == *"\$$QA_OP"* || $c == *'`'* || $c == *"\$'"* || $c == *'$"'* || $c == *'<('* || $c == *'>('* ]] || return 0
  local -; set -f
  c=${c//$'\x11'/}; c=${c//$'\\'$'\n'/ }; c=${c//'&>'/' >'}; c=${c//'>&'/'> '}; c=${c//'<&'/'< '}; c=${c//'>|'/'> '}
  c=${c//';'/ $'\x11' }; c=${c//'&'/ $'\x11' }; c=${c//'|'/ $'\x11' }; c=${c//$'\n'/ $'\x11' }
  read -ra WS <<<"$c"; WS+=($'\x11')
  for w in "${WS[@]}"; do
    e=0
    if [ "$w" = $'\x11' ]; then
      [ "$on" = 1 ] && [ "$dep" -le "$cd" ] && e=1
      pv=""; pw=""; g=0; cp=1; aw=0
    else
      v=${w//"\$'"/}; v=${v//'$"'/}; v=${v//\'/}; v=${v//\"/}; v=${v//"$BS"/}; v=${v//$DC_SP/ }
      k=0; o=$w; h=0; z=$ps; a=$w; r=""; n0=$dep; on0=$on
      [[ $w == *'$('* || $w == *"\$$QA_OP"* || $w == *'`'* || $w == *'<('* || $w == *'>('* || $w == *"\$'"* || $w == *'$"'* ]] && h=1
      if [ "$on" = 1 ]; then                                                # revision 8: the slot this word stands in
        if [ "$rt" = 1 ]; then
          rt=0; r=1                                                         # a redirect's target: no argument
          [[ $w != *'$('* && $w != *'`'* && $w != *'<('* && $w != *'>('* ]] && case $pw in '>'|'>>'|[0-9]'>'|[0-9]'>>'|'<') k=1 ;; esac
        elif [ "$n0" = "$cd" ] && [[ $w == *['<>']* ]]; then
          a=${w%%['<>']*}; x=${w#"$a"}
          if [[ $x == '<('* || $x == '>('* ]]; then a=$w                   # a process substitution is one word
          else
            [[ $x == *['<>'] ]] && rt=1                                     # the redirect's target is the next word
            [[ $a =~ $DC_RD ]] && r=1                                       # the word is only a redirect: no argument
          fi
        fi
        [ -z "$r" ] && [ "$z" = s ] && [[ $w != *'$('* && $w != *'`'* && $w != *'<('* && $w != *'>('* ]] && k=1   # the value of a DCV_ option
      fi
      if [ "$on" = 0 ] && [ "$h" = 1 ] && { { [ "$cp" = 1 ] && [[ $v != [A-Za-z_]*=* ]]; } || [[ $w =~ $DC_NEST ]]; }; then
        on=1; kd=dyn; tab=""; sd=""; sn=""; wl=dFTf; cd=$dep; op=1; o=""   # a program word built at run time can spell any client
      fi
      if [ "$k" = 0 ]; then
        for t in $v; do
          if [ "$on" = 0 ]; then
            cn=${t##*/}; cn=${cn%.exe}; cn=${cn,,}
            case $cn in
              curl) on=1; kd=curl; tab=$DCV_CURL; sd=$DCD_CURL; sn=$DCN_CURL; wl=dFT ;;
              wget) on=1; kd=wget; tab=$DCV_WGET; sd=""; sn=$DCN_WGET; wl="" ;;
              http|https|xh) on=1; kd=http; tab=""; sd=""; sn=""; wl="" ;;
              gh) g=1 ;;
              api) [ "$g" = 1 ] && { on=1; kd=api; tab=$DCV_API; sd=$DCD_API; sn=$DCN_API; wl=fF; } ;;
              -*) ;;
              *) g=0 ;;
            esac
            if [ "$on" = 1 ]; then o=${w#*"$cn"}; x=${w%%"$cn"*}; y=${x//[^(]/}; x=${x//[^)]/}; cd=$((dep+${#y}-${#x})); fi
            continue
          fi
          if [ "$pm" = 1 ]; then pm=0; case ${t,,} in get|head) ;; *) wr=1 ;; esac; fi
          case $t in
            -X|--request|--method) pm=1 ;;
            --request=*|--method=*) case ${t#*=} in '') pm=1 ;; [Gg][Ee][Tt]|[Hh][Ee][Aa][Dd]) ;; *) wr=1 ;; esac ;;
            --data*|--json*|--form*|--upload-file*|--post-*|--body-*|--field*|--raw-field*|--input*) wr=1 ;;
            -[!-]*) dc_x "$t" "$tab" "$wl"; case $DC_M in '') ;; w) wr=1 ;; +) pm=1 ;; [Gg][Ee][Tt]|[Hh][Ee][Aa][Dd]) ;; *) wr=1 ;; esac ;;
          esac
          case ${t,,} in post|put|patch|delete) wr=1 ;; graphql|*/graphql) gl=1 ;; esac
          rv+=" $t"; [ "$h" = 1 ] || rs+=" $t"
        done
      fi
      if [ "$on" = 1 ]; then
        if [ "$k" = 1 ]; then
          if [[ $o == *"\$$QA_OP"* || $o == *"\$'"* || $o == *'$"'* ]]; then
            if [ "$kd" = api ]; then [[ ${v,,} == *query=* ]] && gq=1; else case $DCV_BODY in *" $pv "*|*" $po "*) gq=1 ;; esac; fi
          fi
        elif [[ $o == *'$('* || $o == *"\$$QA_OP"* || $o == *'`'* || $o == *'<('* || $o == *'>('* || $o == *"\$'"* || $o == *'$"'* ]]; then
          op=1; gq=1
          [[ $o == *"\$'"* || $o == *'$"'* ]] && wr=1                    # an ANSI-C or locale word where an option can go
          x=${o#[\"\']}
          [[ $x == '$('* || $x == "\$$QA_OP"* || $x == '`'* || $x == "\$'"* || $x == '$"'* ]] && hw=$((hw+1))   # it can be an option
          [ "$kd" = curl ] && case " $pv ${v#"${v%%[! ]*}"}" in *" -K"*|*" --config"*) wr=1 ;; esac   # a config read at run time
          [ "$kd" = curl ] && [ "$z" = v ] && case $po in -K|--config|-[!-]*K) wr=1 ;; esac   # revision 8: the hidden value of a config option
        fi
      fi
      x=${w//[^(]/}; y=${w//[^)]/}; dep=$((dep+${#x}-${#y}))
      [ "$on" = 1 ] && [ "$dep" -lt "$cd" ] && e=1
      x=${v#"${v%%[! ]*}"}
      case ${x%% *} in
        ''|[A-Za-z_]*=*|env|sudo|doas|command|builtin|nohup|exec|xargs|time|timeout|nice|stdbuf|setsid|ionice|'{'|'!'|if|then|elif|else|do|while|until) aw=1 ;;
        -*|[0-9]*) [ "$aw" = 1 ] || cp=0 ;;
        *) cp=0 ;;
      esac
      [[ $w == *'$(' || $w == *"\$$QA_OP" || $w == *'<(' || $w == *'>(' ]] && { cp=1; aw=0; }   # a substitution opens: its first word is a program word
      if [ "$on" = 1 ] && [ -z "$r" ]; then                                 # revision 8: the slot the next word stands in
        if [ "$on0" = 0 ]; then
          ps=""; po=""; dd=0; rt=0; dc_n "$w" && ps=u                       # the client's own word
        elif [ "$n0" != "$cd" ] || dc_n "$w"; then
          ps=u; po=""                                                       # a word of an unquoted substitution, or one bash can expand to no word or to several
        elif [ "$z" = s ] || [ "$z" = v ]; then
          ps=""; po=""                                                      # a value, consumed: never read as an option
        elif [ "$dd" = 1 ]; then
          ps=""                                                             # after --, every word is an operand
        else
          x=${a%%['$`']*}; y=0
          { [ "$x" = "$a" ] && [[ $a != *'<('* && $a != *'>('* ]]; } || y=1
          x=${x//[\'\"]/}; x=${x//"$BS"/}
          dc_c "$x" "$y" "$tab" "$sd" "$sn"
          [ "$DC_N" = e ] && { dd=1; DC_N=""; }
          if [ "$z" = u ]; then
            case $DC_N in s|v|u) ps=u ;; *) ps="" ;; esac; po=""             # the value of the option before it, or an option
          else
            ps=$DC_N; po=$x
          fi
        fi
      fi
      pv=$v; pw=$w
    fi
    if [ "$e" = 1 ]; then
      [ "$gl" = 1 ] && [ "$gq" = 1 ] && deny "$MSG_GRAPHQL"
      [ "$hw" -ge 2 ] && wr=1                                               # one hidden word can be a write option, another the URL
      ROUTE=""
      if [ "$wr" = 1 ] || [ "$kd" = dyn ]; then route_words "$rv"; elif [ "$hw" = 1 ]; then route_words "$rs"; fi
      [ "$kd" = dyn ] && { [ "$wr" = 1 ] || [ -n "$ROUTE" ]; } && deny "$MSG_DYNAMIC"
      [ "$ROUTE" = merge ] && deny "$MSG_MERGEAPI"
      [ -n "$ROUTE" ] && subagent && deny "$MSG_RULE6"
      if [ "$wr" = 1 ] && [ "$op" = 1 ]; then [ "$kd" = api ] && deny "$MSG_DYNAMIC"; deny "$MSG_DYNURL"; fi
      on=0; g=0; pm=0; kd=""; tab=""; wl=""; wr=0; op=0; gq=0; gl=0; hw=0; rv=""; rs=""
    fi
  done
  return 0
}

gh_pair() {   # $1 $2 = a candidate subcommand path (lowercased); $3 = first-word-after-gh index
  local c1=$1 c2=$2 s=$3
  case "$c1 $c2" in
    'pr merge')                 GH_MERGE=1 ;;
    'alias set'|'alias import') deny "$MSG_INDIRECT" ;;
  esac
  case $c1 in extension|extensions|ext) case $c2 in install|exec|upgrade|browse) deny "$MSG_INDIRECT" ;; esac ;; esac
  if subagent && gh_known "$c1" && ! { [ "$QA_DATA" = 1 ] && [ "$QA_PY" = 0 ] && [ "$s" -gt 1 ]; }; then   # E0dc33-write: a helper's gh command is a read, pr create or pr update-branch; pr merge is the merge wall's. Not read: an argument in a data-only command that runs no python
    local j
    if [ -z "$c1" ] || [[ $c1 == @(api|search|status|help) ]]; then :
    elif [[ $c1 == @($GH_RD1) ]]; then
      if [ -z "$c2" ] || [[ $c2 == @($GH_RD2) ]]; then :
      elif [ "$c1 $c2" = 'repo clone' ]; then :   # E0dc33-clone: the one clone that is a read; gh label clone writes labels into a repository
      elif [ "$c1" = pr ] && [[ $c2 == @(create|update-branch|merge) ]]; then
        if [ "$c2" = create ]; then for ((j=s; j<NT; j++)); do case ${T[j]} in --label|--label=*|-l|--reviewer|--reviewer=*|-r|--assignee|--assignee=*|-a) deny "$MSG_RULE6" ;; esac; done; fi   # E0dc33-create: a label, a reviewer or an assignee on the helper's own PR is a write of its own
      else deny "$MSG_RULE6"; fi
    else deny "$MSG_RULE6"; fi
  fi
  [ "$c1" = api ] && api_walk "$s"
}

gh_walk() {   # $1 = index of the first word after gh
  local s=$1 j w a1="" a2="" b1="" b2="" skip=0 got1=0 got2=0
  for ((j=s; j<NT; j++)); do w=${T[j]}; [[ $w == -* ]] && continue; if [ "$got1" = 0 ]; then a1=${w,,}; got1=1; else a2=${w,,}; break; fi; done
  got1=0
  for ((j=s; j<NT; j++)); do
    w=${T[j]}
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    if [[ $w == -* ]]; then [[ $w == *=* || $w =~ ^-[A-Za-z0-9].+ ]] || skip=1; continue; fi
    if [ "$got1" = 0 ]; then b1=${w,,}; got1=1; else b2=${w,,}; break; fi
  done
  gh_pair "$a1" "$a2" "$s"
  gh_pair "$b1" "$b2" "$s"
  case $a1 in *'$'*) deny "$MSG_DYNAMIC" ;; esac
  case $b1 in *'$'*) deny "$MSG_DYNAMIC" ;; esac
  case $a1 in pr|issue|label) case $a2 in *'$'*) deny "$MSG_DYNAMIC" ;; esac ;; esac
  case $b1 in pr|issue|label) case $b2 in *'$'*) deny "$MSG_DYNAMIC" ;; esac ;; esac
  for ((j=s; j<NT; j++)); do case ${T[j],,} in --merge|--squash|--rebase|--admin|--auto|--disable-auto|--match-head-commit|--match-head-commit=*) GH_MERGE=1 ;; esac; done
  if ! gh_known "$a1" && ! gh_known "$b1"; then
    if subagent && [ "$((s-1))" = "$h" ]; then deny "$MSG_RULE6"; fi   # E0dc33-write: a helper's gh, the command word of its segment (main_walk's h), with no subcommand word the guard knows (an extension)
    for ((j=s; j<NT; j++)); do case ${T[j],,} in -m|-s|-r) GH_MERGE=1 ;; esac; done
  fi
}

push_walk() {   # $1 = index of the first word after git
  local s=$1 j w d past=0
  for ((j=s; j<NT; j++)); do
    w=${T[j]}
    if [ "$past" = 0 ]; then [ "${w,,}" = push ] && past=1; continue; fi
    case ${w,,} in
      --force|--force-with-lease|--force-with-lease=*|--force-if-includes) deny "$MSG_FORCE" ;;
      --all|--mirror) deny "$MSG_PUSHMAIN" ;;
      --*) continue ;;
    esac
    case $w in
      -*) [[ $w =~ ^-[A-Za-z]*f ]] && deny "$MSG_FORCE"; continue ;;
    esac
    [[ $w == +* ]] && deny "$MSG_FORCE"
    d=${w##*:}; d=${d#+}
    case ${d,,} in main|heads/main|refs/heads/main) deny "$MSG_PUSHMAIN" ;; esac
  done
}

# E0dc34-gitctl (R3b; memory/GENERAL.md: a helper uses git -c, never git config, because a worktree's git config writes the shared
# .git/config): a helper's git config runs only as a read. After scope and format options the next word is get or list, or an
# option --get, --get-all, --get-regexp, --get-urlmatch, --get-color, --get-colorbool, -l or --list, or one word is left, a key (it
# holds a dot; a redirection may follow it). Every other form is a write. In main_walk's scope (T NT); $1 the index of config.
RE_REDIR='^[0-9]*[<>]'
git_config_read() {
  local j
  for ((j=$1+1; j<NT; j++)); do
    case ${T[j]} in
      --local|--global|--system|--worktree|--bool|--int|--path|-z|--null|--name-only|--show-origin|--show-scope|--includes|--no-includes|--type=*|--file=*|--blob=*|--default=*) ;;
      --file|-f|--blob|--type|--default) j=$((j+1)) ;;
      get|list|--get|--get-all|--get-regexp|--get-urlmatch|--get-color|--get-colorbool|-l|--list) return 0 ;;
      -*) return 1 ;;
      *) break ;;
    esac
  done
  [[ ${T[j]:-} == *.* ]] || return 1
  [ "$j" = "$((NT-1))" ] || [[ ${T[j+1]} =~ $RE_REDIR ]]
}
# E0dc34-vehicle (R4, the class of finding #404): git runs a shell string from rebase -x or --exec, difftool -x or --extcmd, a
# filter-branch filter, mergetool, submodule foreach, bisect run, a program key in -c or --config-env and a GIT_* program variable
# before git. A helper's git command that carries one is refused when a word after git (after the variable, when that is the
# vehicle) holds * ? or [: a program spelled with a glob is one no reading of this hook can name. The words are git_walk's, read
# without the quotes, so a glob in a path beside a vehicle is refused too (HARNESS section 5 names that cost). In main_walk's
# scope (T NT); $1 the index of the first word after git, $2 and $3 git_walk's two readings of the subcommand.
RE_VEH_KEY='^(pager\..+|alias\..+|diff\..+\.textconv|diff\.external|core\.(pager|editor|sshcommand|gitproxy|fsmonitor|hookspath|askpass)|sequence\.editor|credential\.helper|gpg\.program)$'
RE_VEH_ENV='^git_(pager|editor|sequence_editor|ssh|ssh_command|proxy_command|external_diff|askpass)='
git_vehicle() {
  local s=$1 subs=" $2 $3 " j w k v=0 g=$1
  for ((j=s-2; j>=0; j--)); do [[ ${T[j],,} =~ $RE_VEH_ENV ]] && { v=1; g=$j; }; done
  [[ $subs == *" mergetool "* ]] && v=1
  for ((j=s; j<NT; j++)); do
    w=${T[j]}; k=""
    case $w in
      -c|--config-env) k=${T[j+1]:-} ;;
      --config-env=*) k=${w#--config-env=} ;;
      -c?*) k=${w#-c} ;;
    esac
    k=${k%%=*}; [[ ${k,,} =~ $RE_VEH_KEY ]] && v=1
    case $w in
      -x*|--ex*) [[ $subs == *" rebase "* || $subs == *" difftool "* ]] && v=1 ;;   # -x, --exec, --extcmd, glued or shortened
      --*-filter|--*-filter=*) [[ $subs == *" filter-branch "* ]] && v=1 ;;
      foreach) [[ $subs == *" submodule "* ]] && v=1 ;;
      run) [[ $subs == *" bisect "* ]] && v=1 ;;
    esac
  done
  [ "$v" = 1 ] || return 0
  for ((j=g; j<NT; j++)); do [[ ${T[j]} == *[*?[]* ]] && deny "$MSG_VEHICLE"; done
  return 0
}
git_walk() {   # $1 = index of the first word after git
  local s=$1 j w sa="" sb="" sj=0 skip=0 got=0
  for ((j=s; j<NT; j++)); do w=${T[j]}; [[ $w == -* ]] && continue; sa=${w,,}; break; done
  for ((j=s; j<NT; j++)); do
    w=${T[j]}
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    case $w in
      -C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--exec-path) skip=1; continue ;;
      -*) continue ;;
    esac
    sb=${w,,}; sj=$j; break
  done
  for ((j=s; j<NT; j++)); do [[ ${T[j],,} =~ (^|=)alias\. ]] && deny "$MSG_GITALIAS"; done
  if subagent; then case $sb in send-pack|credential|credential-*) deny "$MSG_HGIT" ;; esac; fi   # E0dc33-git: a push by plumbing the push rule does not read, and a print of a stored credential
  if subagent && [ "$sb" = config ] && [ "$QA_DATA" = 0 ]; then git_config_read "$sj" || deny "$MSG_WRITE_GITCTL"; fi   # E0dc34-gitctl (R3b): a write form of git config; a data-only command runs no git config, its words are data
  subagent && git_vehicle "$s" "$sa" "$sb"   # E0dc34-vehicle (R4)
  case $sb in *'$'*) deny "$MSG_DYNAMIC" ;; esac
  if [ "$sa" = push ] || [ "$sb" = push ]; then push_walk "$s"; fi
}

pf_walk() {   # $1 = index of the merge-preflight.sh word
  local i=$1 k b="" ex=0 nflag=0 nx=${T[$1+1]:-}
  subagent || return 0
  for ((k=i-1; k>=0; k--)); do
    if [[ ${T[k]} == -* ]]; then [ "${T[k]}" = -n ] && nflag=1; continue; fi
    [[ ${T[k]} =~ ^[A-Za-z_][A-Za-z0-9_]*= || ${T[k]} =~ ^[0-9.]+[smhd]?$ ]] && continue
    b=${T[k]##*/}; b=${b%.exe}; b=${b,,}; break
  done
  if [ "$k" -lt 0 ]; then ex=1; else
    case $b in bash|sh|source|.|exec|env|command|nohup|xargs|time|timeout|nice|stdbuf) ex=1 ;; esac
  fi
  case $b in bash|sh) [ "$nflag" = 1 ] && ex=0 ;; esac
  [ "$ex" = 1 ] || return 0
  case $b in source|.) deny "$MSG_PFSOURCE" ;; esac
  # E0d-closeout-20: a dispatched lead-merger mints its own token, in this one shape and no other
  if merger && [ "$i" -eq 1 ] && [ "${T[0]}" = bash ] && [ "${T[1]}" = scripts/merge-preflight.sh ] && [ "$NT" -eq 4 ] &&
     [[ $nx =~ ^[1-9][0-9]*$ ]] && [[ ${T[3]} =~ ^[0-9a-f]{40}$ ]]; then return 0; fi
  [ "$nx" = --check ] || [ "$nx" = --self-test ] || deny "$MSG_PREFLIGHT"
}

fs_walk() {   # $1 = index of the first word after findings.sh
  local j
  subagent || return 0
  for ((j=$1; j<NT; j++)); do
    [ "${T[j]}" = --yes ] && deny "$MSG_FINDINGS"
    [[ ${T[j]} == *'$'* ]] && deny "$MSG_FINDINGS_DYN"   # F1: a $-token can hide --yes ($Y, $'--yes')
  done
}


# ── policy 24 (A2), narrowed (fix round PR #70, verifier MEDIUM): refuse ONLY a command whose PROGRAM
#    WORD is built at run time — a variable (`$x`), a command substitution `$(…)`/`` `…` `` in program
#    position, `eval`, `bash -c/sh -c` on a `$`-string, a brace-assembled word (`{a,b}`), or a glob.
#    A `$(…)`/glob in an ARGUMENT, a heredoc body, and a `case` pattern are all fine (they do not name
#    the program). The old rule denied `$(`/backtick ANYWHERE and scanned heredoc/case bodies, blocking
#    the very file route its message recommends (`cat > f <<'EOT'`), `cd "$(…)"`, `out=$(…)` and `case`.
#    Guarded commands hidden inside a substitution are still caught by the MAIN loop (it splits on `$(`).
#    E0d-closeout-6: the heredoc strip is now qa_scan's (QA_STRIPPED), quote-aware and marker-line-whole; the
#    old line-based dyn_strip_heredocs is gone, and this walk runs only when the command is NOT data-only.
# A bare NEWLINE is a command separator too (micro-round PR #70, lens HIGH): without this, a run-time-built
# program word on a second line (`C=curl⏎$C -X PUT …/merge`) kept the "expect a program word" state from the
# first line and escaped the check. Convert an OUT-OF-QUOTE newline to a `;`; a newline INSIDE a quote is
# data, so it becomes a space (the quoted-newline ALLOW control). Heredoc bodies are already gone.
# E0d-closeout-16: a backslash outside single quotes escapes the next character, as in qa_scan, so `don\'t` opens no quote.
dyn_nl_split() {
  local LC_ALL=C s=$1; local out="" i ch sq=0 dq=0 n=${#s}
  for ((i=0; i<n; i++)); do
    ch=${s:i:1}
    case $ch in
      \\) out+=$ch; if [ "$sq" = 0 ] && [ "$i" -lt "$((n-1))" ]; then i=$((i+1)); out+=${s:i:1}; fi ;;
      \') [ "$dq" = 0 ] && sq=$((1-sq)); out+=$ch ;;
      \") [ "$sq" = 0 ] && dq=$((1-dq)); out+=$ch ;;
      $'\n') if [ "$sq" = 1 ] || [ "$dq" = 1 ]; then out+=' '; else out+=' ; '; fi ;;
      *)  out+=$ch ;;
    esac
  done
  DYN_NL=$out   # no fork
}
# E0d-closeout-16 (finding #294): the walk reads the word-marked text, in which a ; & | < > ( ) { } or a blank
# inside quotes is data, when the scan can be trusted: every quote closed, no $( or backtick, no $' or $",
# no process substitution, and no comment (a # that starts a word outside quotes, whose quote characters the scan
# would read). In that reading every program word must be on the data list (QA_DO_PROGS and DYN_DATA) or a shell
# whose first word is a script file and whose input the command does not feed (fix 1: no pipe before it and no <
# in the command); otherwise (a shell given an option, reading stdin or fed by the command, rbash, ssh, script,
# find -exec, a wrapper's next word) the walk reads the stripped text as before.
DYN_DATA="sed awk printf echo sort python3 "
# E0d-closeout-22 (Mail-App lead ledger 8226, 8248, 8475): in the word-marked reading a program that never evaluates a string
# it is given is read like the data list, so a quoted | stays data. Not when the text holds an unquoted ( ) { } (a function of
# that name), after an assignment (but dyn_msys's) or a wrapper, or with a / in the word. `test` is off: test -v evaluates a subscript.
DYN_PLAIN=" ls stat file date sha256sum md5sum basename dirname readlink realpath comm paste column tac od cmp du df seq true curl "
dyn_plain() {   # in dyn_walk's scope (TOK, n, prog, w); $1 the program's index; 1 asks for the old reading
  local k=$(($1+1)) t s=$w
  case $prog in */*) return 1 ;; esac
  case $DYN_PLAIN in *" $w "*) return 0 ;; esac
  case $w in
    rg) ;;
    gh) case ${TOK[k]:-} in pr|issue|api|run) return 0 ;; esac; return 1 ;;
    git) while :; do case ${TOK[k]:-} in -C) k=$((k+2)) ;; --no-pager) k=$((k+1)) ;; *) break ;; esac; done
         s=${TOK[k]:-}
         case $s in grep|log|show|diff|status|ls-files|ls-tree|rev-parse|rev-list|cat-file|merge-base|blame|describe|shortlog|for-each-ref) ;; *) return 1 ;; esac ;;
    *) return 1 ;;
  esac
  for ((; k<n; k++)); do   # every word to the end of its own command: an option that names a program, or a run-time word
    t=${TOK[k]}
    case $t in ';'|'&'|'|'|$'\x03'|$'\x04'|$'\x05')   # E0dc24b-end (finding #365): the operator that ends git's or rg's command
      case ${TOK[k-1]} in '<'|'>') ;; *) case $t${TOK[k+1]:-} in '&>'|'&'$'\x08') ;; *) break ;; esac ;; esac ;;   # E0dc24b-redir: not >& <& >| &> &>>
    esac
    case $s in
      rg)   case $t in --pre*|--hostname-b*|'$'*) return 1 ;; esac ;;   # E0dc22-rg
      grep) case $t in -O*|-[!-]*O*|--op*|--textc*|'$'*) return 1 ;; esac ;;   # E0dc22-O
      *)    case $t in --ext*|--textc*|--fil*|--e|--ex|--t|--te|--tex*|--f|--fi|'$'*) return 1 ;; esac ;;   # E0dc24-prefix: git's unique prefixes
    esac
  done
  return 0
}
# E0d-closeout-24b (the Mail-App lead's ruling of 2026-11-25; ledger records 8782 and 8796): in Git Bash a helper puts
# MSYS2_ARG_CONV_EXCL or MSYS_NO_PATHCONV before git or rg so that MSYS leaves a <rev>:<path> argument alone. The two knobs
# name no program, so an assignment keeps the word-marked reading (nw stays 0) when it and each assignment after it is one of
# them with a value that holds no $, and the program word after them is a literal git or rg. Any other name (GIT_PAGER,
# GIT_SSH_COMMAND, GIT_EXTERNAL_DIFF, GIT_CONFIG_*), a $ in a value, or another program keeps nw=1. A $( or a backtick does
# not reach here: outside single quotes it sets QA_LIVE and the word-marked reading is not walked; inside them it is text.
dyn_msys() {   # in dyn_walk's scope (TOK); $1 an assignment's index. 0: the command keeps the word-marked reading
  local j=$1
  while :; do
    case ${TOK[j]:-} in
      *'$'*) return 1 ;;   # E0dc24b-msys-dollar
      MSYS2_ARG_CONV_EXCL=*|MSYS_NO_PATHCONV=*) j=$((j+1)) ;;   # E0dc24b-msys-name
      git|rg) return 0 ;;   # E0dc24b-msys-prog
      *) return 1 ;;
    esac
  done
}
# E0d-closeout-21 (finding #341): the stripped reading took a process substitution's body for a redirect's target, so
# a program word built at run time inside <(…) or >(…) was never read. dyn_psub_open opens each one as a command: in
# the stripped text its <( or >( becomes " ;", the same length. When the scan can be trusted and the two texts line up,
# only the substitutions the word-marked text shows are opened, so a quoted "<(" stays data; otherwise every <( and >(
# in the text is opened. The opened text is a reading more, never instead of the stripped one, which also takes a word
# of a body for a program word (`bash <(cat $x)`, refused on main), so it can only refuse more.
dyn_psub_open() {   # $1 1 when the scan can be trusted; prints QA_STRIPPED with its substitutions opened
  local s=$QA_STRIPPED w=$QA_WORDMARKED op t pre k off
  if [ "$1" != 1 ] || [ "${#w}" != "${#s}" ]; then   # E0dc21-psall
    s=${s//'<('/' ;'}; s=${s//'>('/' ;'}; printf '%s' "$s"; return 0
  fi
  for op in '<(' '>('; do
    t=$w; off=0
    while [[ $t == *"$op"* ]]; do
      pre=${t%%"$op"*}; k=$((off+${#pre}))
      s=${s:0:k}' ;'${s:k+2}; off=$((k+2)); t=${w:off}
    done
  done
  printf '%s' "$s"
}
dyn_subagent_check() {
  local re=$'(^|[[:space:];&|()<>])#' tr=0
  if [ "$QA_OPEN" = 0 ] && [ "$QA_LIVE" = 0 ] && ! [[ $QA_WORDMARKED =~ $re ]]; then
    tr=1
    case $QA_WORDMARKED in *'<('*|*'>('*) ;; *) dyn_walk "$QA_WORDMARKED" 1 && return 0 ;; esac
  fi
  case $QA_STRIPPED in *'<('*|*'>('*) dyn_walk "$(dyn_psub_open "$tr")" 0 ;; esac   # E0dc21-psopen (#341): a reading more
  dyn_walk "$QA_STRIPPED" 0
}
# E0d-closeout-23 (finding #338 F5): a helper's program word claude or claude.exe, at any path and in any letter case, is
# refused wherever the walk reads a program word, the first word of a -c string and a substitution's body included.
# E0d-closeout-24 (PR #361's security lens L2): claude.cmd, .bat, .ps1 and .com too, the launchers Windows runs.
dyn_claude() { local w=${1##*/}; w=${w,,}; case $w in *.exe|*.cmd|*.bat|*.ps1|*.com) w=${w%.*} ;; esac; [ "$w" != claude ] || deny "$MSG_CLAUDE"   # E0dc24-launch
  # E0d-closeout-37 (F-B, the lead's ruling (a) of 2026-12-09T01:29Z): ssh, scp and sftp are refused in the same seats, for
  # every helper but agent_type lead-ops. In degraded mode the role is not read, so lead-ops is refused there too (fail closed).
  # Fix round 2 of PR 488: rsync too (measured at 685f6531: a helper's plain  rsync -a a host:b  read ALLOW), with its own message.
  case $w in ssh|scp|sftp) [ "$agent_type" = lead-ops ] || deny_plain "$MSG_SSH" ;;   # E0dc37-ssh
             rsync) [ "$agent_type" = lead-ops ] || deny_plain "$MSG_RSYNC" ;; esac; return 0; }   # E0dc37-rsync
# E0d-closeout-24 (PR #361's verifier LOW1): in the stripped reading the walk reaches the program word after a wrapper's options,
# the value of each option that takes one, a -- and env's assignments (env -i claude, nohup -- claude, xargs -n 1 claude, nice -n 5
# claude, exec claude), and after timeout's duration when it is a number. It can only refuse more than main: a skipped option word
# that main read as the program word is still refused when it is built at run time, it stops at an operator, and when it lands on
# case or esac it goes back to main's reading. env -S splits a string the guard does not read, so it is refused. command keeps
# main's reading of its options. In dyn_walk's scope (TOK n i expect); $1 the wrapper; leaves i at the program word.
dyn_wrap() {
  local v="" u w0=$i
  case $1 in
    env) v=" -u -C --unset --chdir " ;;
    sudo|doas) v=" -u -g -C -h -p -D -T -r -t -U " ;;
    xargs) v=" -a -d -E -I -L -n -P -s " ;;
    timeout) v=" -s -k --signal --kill-after " ;;
    nice|ionice) v=" -n -c -p --adjustment --class --classdata " ;;
    stdbuf) v=" -i -o -e " ;;
    exec) v=" -a " ;;
  esac
  i=$((i+1))
  while [ "$i" -lt "$n" ]; do
    u=${TOK[i]}
    case $u in
      ';'|'&'|'|'|'<'|'>'|$'\x03'|$'\x04'|$'\x05'|$'\x06'|$'\x07'|$'\x08') break ;;
      --) i=$((i+1)); break ;;
      -*) [ "$1" = command ] && [ "$u" != -p ] && break   # E0dc37-cmdp (fix round 1, L-1): command -p runs the next word; -v and -V run nothing
          { [[ $u == *[\$*?[{}]* ]] || [[ $u == *$'\x02'* ]]; } && deny "$MSG_DYNPROG"   # main read it as the program word
          [ "$1" = env ] && case $u in -S*|--split-string*) deny "$MSG_DYNPROG" ;; esac   # E0dc24-envS
          [[ $v == *" $u "* ]] && case ${TOK[i+1]:-} in ''|';'|'&'|'|'|'<'|'>'|$'\x03'|$'\x04'|$'\x05'|$'\x06'|$'\x07'|$'\x08') ;; *) i=$((i+1)) ;; esac ;;
      *) [ "$1" = env ] && [[ $u =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || break ;;
    esac
    i=$((i+1))
  done
  [ "$1" = timeout ] && [ "$i" -lt "$n" ] && [[ ${TOK[i]} =~ ^[0-9.]+[smhd]?$ ]] && i=$((i+1))   # its duration
  case ${TOK[i]:-} in case|esac) i=$((w0+1)); case $1 in exec|builtin) expect=0 ;; esac ;; esac   # E0dc24-wrapkw: main's reading
  return 0
}
# E0d-closeout-24 (finding #347, the helper's half): a shell, source or . runs only a script file named literally, or a -c string.
# Refused: no script word after its options (a pipe, a here-string, a heredoc, a < or a process substitution feeds it), a script
# word - /dev/stdin /dev/fd/N /proc/... or all digits (a redirect's fd), and an option -s or -i, alone or in a cluster. A -c in a
# cluster (-lc) is -c; -o +o -O +O --rcfile --init-file take a value; --version or --help runs no code. In dyn_walk's scope
# (TOK n); $1 the shell's index. Sets DF_C (1: a -c string) and DF_J (the word after the options).
dyn_feed() {
  local j=$(($1+1)) u v=0 s=0
  DF_C=0
  case ${TOK[$1]} in
    source|.) ;;
    *) while [ "$j" -lt "$n" ]; do
         u=${TOK[j]}
         case $u in
           --) j=$((j+1)); break ;;
           --version|--help) v=1 ;;
           --rcfile|--init-file) j=$((j+1)) ;;
           --*) ;;
           [-+]o|[-+]O) j=$((j+1)) ;;
           [-+]?*) [[ $u == *c* ]] && DF_C=1; [[ ${u:1} == *[si]* ]] && s=1 ;;
           *) break ;;
         esac
         j=$((j+1))
       done ;;
  esac
  DF_J=$j
  { [ "$DF_C" = 1 ] || [ "$v" = 1 ]; } && return 0
  [ "$s" = 1 ] && deny "$MSG_SHELLFEED"   # E0dc24-feed-s
  u=${TOK[j]:-}
  case $u in ''|';'|'&'|'|'|'<'|'>'|$'\x03'|$'\x04'|$'\x05'|$'\x06'|$'\x07'|$'\x08'|-|/dev/stdin|/dev/fd/*|/proc/*) deny "$MSG_SHELLFEED" ;; esac   # E0dc24-feed
  [[ $u =~ ^[0-9]+$ ]] && deny "$MSG_SHELLFEED"
  return 0
}
dyn_walk() {   # $1 the text; $2 1 when it is the word-marked text. Returns 1 to ask for the stripped reading.
  local BS=$'\\' c=$1 s w t prog j hasc sw=0 nw=0
  case $1 in *'('*|*')'*|*'{'*|*'}'*) nw=1 ;; esac   # E0dc22-func
  dyn_nl_split "$c"; c=$DYN_NL                # an out-of-quote newline becomes a `;` separator (micro-round)
  c=${c//'$('/$'\x02'}                        # protect $( → sentinel (marks a substitution program word)
  c=${c//'`'/$'\x02'}                         # backtick → same sentinel
  c=${c//';;'/ $'\x03' }                      # DSEMI (case arm terminator)
  c=${c//'&&'/ $'\x04' }; c=${c//'||'/ $'\x05' }
  c=${c//'<<<'/ $'\x06' }; c=${c//'<<'/ $'\x07' }; c=${c//'>>'/ $'\x08' }
  # Pad single-char operators into their own tokens — but NOT bare ( ) : a `(` inside a QUOTED argument
  # (a graphql query `query($pr:ID!){…}`) must not be split, or `$pr` surfaces as a program word and a
  # legitimate read is denied (verifier PR #70). A real subshell `(gh …)` is still caught by the main loop.
  for s in ';' '&' '|' '<' '>'; do c=${c//"$s"/ $s }; done
  local -a TOK raw; raw=(); read -ra raw <<<"$c"
  for w in "${raw[@]}"; do w=${w//\'/}; w=${w//\"/}; w=${w//"$BS"/}; [ -n "$w" ] && TOK+=("$w"); done
  local n=${#TOK[@]} i=0 expect=1 incase=0 casehdr=0 casepat=0 skipnext=0
  while [ "$i" -lt "$n" ]; do
    t=${TOK[i]}
    if [ "$skipnext" = 1 ]; then skipnext=0; i=$((i+1)); continue; fi
    case $t in
      $'\x03') if [ "$incase" = 1 ]; then casepat=1; expect=0; else expect=1; fi; i=$((i+1)); continue ;;
      $'\x04'|$'\x05'|';'|'&'|'|') expect=1; i=$((i+1)); continue ;;
      $'\x06'|$'\x07'|$'\x08'|'<'|'>')
        case $t${TOK[i+1]:-} in '>&'|'<&'|'>|'|'<>') i=$((i+1)) ;; esac   # E0dc37-redir (fix round 1, L-1): >&N <&N >&- <&- >|f <>f, the target is the word after
        skipnext=1; i=$((i+1)); continue ;;
      'esac') incase=0; casepat=0; expect=0; i=$((i+1)); continue ;;
    esac
    if [ "$casehdr" = 1 ]; then [ "$t" = in ] && { casehdr=0; casepat=1; }; i=$((i+1)); continue; fi
    # a case pattern label runs until a token ending in `)` (bare `(`/`)` are not padded). `*)`, `a)` → skip.
    if [ "$casepat" = 1 ]; then [ "${t: -1}" = ')' ] && { casepat=0; expect=1; }; i=$((i+1)); continue; fi
    [ "$expect" = 1 ] || { i=$((i+1)); continue; }
    # E0dc37-fd (fix round 1 of PR 488, L-1): a redirect may stand before the program word (2>/dev/null ssh h id, 2>&1 claude -p x).
    # The digits before a < or a > are its fd number, not a program: hop them and still expect the program word.
    [[ $t =~ ^[0-9]+$ ]] && case ${TOK[i+1]:-} in '<'|'>'|$'\x06'|$'\x07'|$'\x08') i=$((i+1)); continue ;; esac
    [[ $t =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && { dyn_msys "$i" || nw=1; i=$((i+1)); continue; }   # NAME=val assignment: hop, still expect; E0dc24b-msys
    case $t in bash|sh|dash|zsh|ksh|bash.exe|sh.exe) ;; *) s=${t##*/}; s=${s,,}; s=${s%.exe}   # E0dc25-L2 (#347 lens L2): /bin/sh, BASH.EXE, ash
      case $s in bash|sh|dash|zsh|ksh) [ "$2" = 1 ] && return 1; t=$s ;; ash) [ "$2" = 1 ] && return 1; t=sh ;; esac ;; esac   # main's word reading asks for the stripped one too
    case $t in
      'case') incase=1; casehdr=1; expect=0; i=$((i+1)); continue ;;
      '{') expect=1; i=$((i+1)); continue ;;                        # group open: next is a command
      '}') expect=0; i=$((i+1)); continue ;;
      if|then|elif|else|fi|while|until|do|done|for|select|function|'!'|in) expect=1; i=$((i+1)); continue ;;
      time) expect=1; i=$((i+1)); [ "$2" = 0 ] && [ "${TOK[i]:-}" = -p ] && i=$((i+1)); continue ;;   # E0dc24-wrap: time -p, stripped reading
      env|sudo|doas|command|nohup|xargs|timeout|nice|stdbuf|setsid|ionice|exec|builtin)   # E0dc22-wrap; E0dc24-wrap: the stripped reading skips options
        if [ "$2" = 1 ]; then case $t in exec|builtin) return 1 ;; esac; nw=1; expect=1; i=$((i+1)); continue; fi
        case $t in exec|builtin) [ "$i" -gt 0 ] && [[ ${TOK[i-1]} =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && { expect=0; i=$((i+1)); continue; } ;; esac   # x=$(docker exec …): main's reading
        nw=1; expect=1; dyn_wrap "$t"; continue ;;
      eval|eval.exe) deny "$MSG_DYNPROG" ;;
      source|.)   # E0dc24-feed (finding #347): the file source or . runs is named literally, and nothing feeds it
        [ "$2" = 1 ] && return 1
        dyn_feed "$i"; j=$DF_J
        case ${TOK[j]:-} in *$'\x02'*|*'$'*|*'*'*|*'?'*|*'['*|*'{'*|*'}'*) deny "$MSG_DYNPROG" ;; esac
        dyn_claude "${TOK[j]:-}"
        expect=0; i=$((i+1)); continue ;;
      bash|sh|dash|zsh|ksh|bash.exe|sh.exe)
        if [ "$2" = 1 ]; then   # E0d-closeout-16: in the word-marked reading a shell runs only a script file, named by its first word
          case ${TOK[i+1]:-} in -*) return 1 ;; esac   # E0dc16-opt: -c, -lc, -s or -: a string or stdin
          case ${TOK[i+1]:-} in ''|';'|'&'|'|'|[0-9]*|$'\x03'|$'\x04'|$'\x05') return 1 ;; esac   # E0dc16-stdin: no script word
          case ${TOK[i+1]:-} in '<'|'>'|$'\x06'|$'\x07'|$'\x08') return 1 ;; esac   # E0dc16-redir: a redirect or here-string first
          for ((j=0; j<i; j++)); do [ "${TOK[j]}" = '|' ] && return 1; done   # E0dc16f1-pipe: a pipe before it may feed it the command's own text (… | bash /dev/stdin)
          case $1 in *'<'*) return 1 ;; esac   # E0dc16f1-feed: so may a <, a here-string or a heredoc anywhere (bash /dev/stdin <<< '…')
          sw=1
        fi
        hasc=0
        for ((j=i+1; j<n; j++)); do case ${TOK[j]} in --) break ;; -c) hasc=1; break ;; -*) ;; *) break ;; esac; done
        dyn_feed "$i"; [ "$DF_C" = 1 ] && hasc=1   # E0dc24-feed (finding #347); a -c in a cluster (-lc) is -c
        if [ "$hasc" = 1 ]; then
          for ((j=i+1; j<n; j++)); do [[ ${TOK[j]} == -* ]] && continue; { [[ ${TOK[j]} == *'$'* ]] || [[ ${TOK[j]} == *$'\x02'* ]]; } && deny "$MSG_DYNPROG"; dyn_claude "${TOK[j]}"; break; done   # E0dc23-c
          j=$DF_J; { [[ ${TOK[j]:-} == *'$'* ]] || [[ ${TOK[j]:-} == *$'\x02'* ]]; } && deny "$MSG_DYNPROG"; dyn_claude "${TOK[j]:-}"   # E0dc24-c: the word after the options
          expect=0; i=$((i+1)); continue
        fi
        expect=1; i=$((i+1)); continue ;;                           # `bash script` → check the script word next
    esac
    prog=$t                                                         # this token IS the program word
    case $prog in '['|'[[') expect=0; i=$((i+1)); continue ;; esac  # test commands are literal
    case $prog in
      *$'\x02'*|*'$'*)   deny "$MSG_DYNPROG" ;;                     # substitution or variable program word
      *'*'*|*'?'*|*'['*) deny "$MSG_DYNPROG" ;;                     # a glob as the program word
      *'{'*|*'}'*)       deny "$MSG_DYNPROG" ;;                     # a brace-assembled word ({a,b})
    esac
    dyn_claude "$prog"   # E0dc23-claude
    if [ "$2" = 1 ]; then   # E0d-closeout-16: a program off the data list may run a quoted string, so the old reading decides
      w=${prog##*/}; w=${w,,}; w=${w%.exe}
      [ "$sw" = 1 ] || case "$QA_DO_PROGS$DYN_DATA" in *" $w "*) ;; *) { [ "$nw" = 0 ] && dyn_plain "$i"; } || return 1 ;; esac   # E0dc16-list, E0dc22-plain
      sw=0
    fi
    expect=0; i=$((i+1))
  done
  return 0
}

# E0d-closeout-22 (finding #344): the walk above reads the words of a $( ) or backtick pair as words of the command around
# it. dyn_subst reads the command as bash does (quotes, comments, heredocs, $((…)), nesting) and leaves in SB each pair's body
# and then the command itself, with every pair in them read as the one word W. dyn_subst_check walks each as a command of
# its own: a reading more, after every other, so it can only refuse more. A case pattern's ) ends a pair early (HARNESS.md 5).
dyn_subst() {   # $1 the command; sets SB
  local LC_ALL=C s i n ch nx st sq dq ws hd lv qi q=0 j w k t body dash   # LC_ALL=C: a character is a byte, for speed
  local -a WQ=("$1") HF=(0) O pend pq pd
  SB=()
  while [ "$q" -lt "${#WQ[@]}" ]; do
    s=${WQ[q]}; hd=${HF[q]}; q=$((q+1))
    n=${#s}; st=""; sq=0; dq=$hd; ws=1; lv=0; qi=-2; O=(""); pend=(); pq=(); pd=()
    for ((i=0; i<n; i++)); do
      ch=${s:i:1}
      if [ "$sq" != 0 ]; then
        if [ "$sq" = 2 ] && [ "$ch" = '\' ]; then O[lv]+=_; i=$((i+1)); continue; fi   # an escape in $'…'
        [ "$ch" = "'" ] && sq=0
        O[lv]+=$ch; continue
      fi
      case $ch in
        \\) nx=${s:i+1:1}; i=$((i+1)); [ "$nx" = $'\n' ] && continue
            O[lv]+=$ch$nx; ws=0; continue ;;
        '`') j=$((i+1)); body=""
             while [ "$j" -lt "$n" ]; do
               nx=${s:j:1}
               case $nx in
                 '`') break ;;
                 \\) j=$((j+1)); nx=${s:j:1}; case $nx in '`'|\\|'$') ;; '"') [ "$dq" = 1 ] || nx='\"' ;; *) nx="\\$nx" ;; esac ;;
               esac
               body+=$nx; j=$((j+1))
             done
             WQ+=("$body"); HF+=(0); O[lv]+=W; i=$j; ws=0; continue ;;   # E0dc22-tick
        '$') if [ "${s:i+1:1}" = '(' ]; then
               lv=$((lv+1)); O[lv]=""; k=c
               if [ "${s:i+2:1}" = '(' ]; then k=aq; O[lv]='('; i=$((i+1)); fi
               i=$((i+1)); [ "$dq" = 1 ] && { k=${k/a/A}; k=${k/c/C}; }
               st+=$k; dq=0; ws=1; continue
             fi
             [ "$dq" = 0 ] && [ "${s:i+1:1}" = "'" ] && { sq=2; O[lv]+="\$'"; i=$((i+1)); ws=0; continue; } ;;
      esac
      if [ "$dq" = 1 ]; then
        [ "$ch" = '"' ] && [ "$hd$st" != 1 ] && dq=0
        O[lv]+=$ch; ws=0; continue
      fi
      case $ch in
        '#') if [ "$ws" = 1 ]; then t=${s:i}; t=${t%%$'\n'*}; i=$((i+${#t}-1)); continue; fi ;;
        "'") sq=1 ;;
        '"') dq=1 ;;
        '(') st+=p ;;
        ')') k=${st: -1}
             case $k in
               p) st=${st%?} ;;
               q) st=${st%?}; qi=$i ;;
               '') ;;
               *) { [[ $k == [aA] ]] && [ "$qi" = "$((i-1))" ]; } || SB+=("${O[lv]}")   # E0dc22-body
                  lv=$((lv-1)); O[lv]+=W; st=${st%?}; [[ $k == [AC] ]] && dq=1; ws=0; continue ;;
             esac ;;
        '<') if [ "${s:i:3}" = '<<<' ]; then O[lv]+='<<<'; i=$((i+2)); ws=1; continue; fi
             if [ "${s:i:2}" = '<<' ] && [[ $st != *[aA]q* && $st != *pp ]]; then
               j=$((i+2)); dash=0; [ "${s:j:1}" = - ] && { dash=1; j=$((j+1)); }
               while [ "${s:j:1}" = ' ' ] || [ "${s:j:1}" = $'\t' ]; do j=$((j+1)); done
               w=""; k=1
               while [ "$j" -lt "$n" ]; do
                 nx=${s:j:1}
                 case $nx in
                   ' '|$'\t'|$'\n'|'<'|'>'|'|'|'&'|';'|'('|')') break ;;
                   \'|\") k=0; t=${s:j+1}; t=${t%%"$nx"*}; w+=$t; j=$((j+${#t}+2)) ;;
                   \\) k=0; w+=${s:j+1:1}; j=$((j+2)) ;;
                   *) w+=$nx; j=$((j+1)) ;;
                 esac
               done
               pend+=("$w"); pq+=("$k"); pd+=("$dash"); i=$((j-1)); ws=1; continue
             fi ;;
        $'\n') for ((k=0; k<${#pend[@]}; k++)); do
                 body=""
                 while [ "$i" -lt "$n" ]; do
                   t=${s:i+1}; t=${t%%$'\n'*}; i=$((i+1+${#t}))
                   w=$t; [ "${pd[k]}" = 1 ] && while [ "${w:0:1}" = $'\t' ]; do w=${w:1}; done
                   [ "$w" = "${pend[k]}" ] && break
                   body+=$t$'\n'
                 done
                 [ "${pq[k]}" = 1 ] && { WQ+=("$body"); HF+=(1); }   # E0dc22-hd
               done
               pend=(); pq=(); pd=() ;;
      esac
      O[lv]+=$ch
      case $ch in ' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>'|'('|')') ws=1 ;; *) ws=0 ;; esac
    done
    while [ "$lv" -gt 0 ]; do SB+=("${O[lv]}"); lv=$((lv-1)); done   # a pair the text does not close
    [ "$hd" = 1 ] || SB+=("${O[0]}")
  done
}
dyn_subst_check() {
  case $cmd in *'$('*|*'`'*) ;; *) return 0 ;; esac
  local t; local -a SB
  dyn_subst "$cmd"
  [ "${#SB[@]}" -gt 1 ] || return 0
  for t in "${SB[@]}"; do
    dyn_walk "$t" 0   # E0dc24-subst: every part (PR #361's security lens L1: cla""ude inside a pair; finding #347: a shell fed code inside one)
  done
}

# ── E0d-closeout-5 (PR #90's security lens F1): route 2 of the harness-write wall. A helper agent's Bash WRITE
#    SHAPES that name Claude Code's own configuration (route 1, the file tools, lives in guard-secrets.sh).
#    It reads only the shapes it can see: W1 a redirect target; W2 tee; W3 the destination of cp/install/
#    rsync; W4 sed/perl in place; W5 any argument of mv/rename/rm/rmdir/unlink/truncate/touch/chmod/chown/
#    shred/ln/mkdir, and dd of=; W6 git checkout/restore. Each path is judged by is_harness_path against the
#    effective cwd: the payload's, moved by a literal cd/pushd (with a stack and cd -) and by git -C. It
#    reads HW_INPUT: QA_MARKED when the command is data-only (a quoted > is then data), else QA_STRIPPED
#    (heredoc bodies gone). What passes it (programs, interpreters, run-time paths, other git writers, ...)
#    is HARNESS.md section 5, H1-H16.
# hw_hit also judges the path with every backslash removed (bash drops an unquoted `\`, so `.cl\aude` = .claude).
hw_hit() {
  e44_alias "$1" && deny_plain "$MSG_ALIAS44"   # E0dc44a-K (finding #513): a kernel alias names a second path for a folder or a descriptor
  is_harness_path "$1" "$2" && deny "$MSG_WRITE_HARNESS"
  { is_git_path "$1" "$2" || is_gitconfig_path "$1" "$2"; } && deny "$MSG_WRITE_GITCTL"   # E0dc34-gitctl: git's control files, in every write shape this wall reads (488's matchers; W5's deleters and mv included)
  local nb=${1//\\/}; [ "$nb" != "$1" ] && is_harness_path "$nb" "$2" && deny "$MSG_WRITE_HARNESS"
  [ "$nb" != "$1" ] && { is_git_path "$nb" "$2" || is_gitconfig_path "$nb" "$2"; } && deny "$MSG_WRITE_GITCTL"   # E0dc34-gitctl
  return 0
}
hw_join() {   # $1 base ("" = unknown) $2 dir; sets HW_J ("" = unknown)
  case $2 in
    ''|*'$'*|*$'\x07'*) HW_J="" ;;
    /*|\\*|\~*|[A-Za-z]:*) HW_J=$2 ;;
    *) if [ -n "$1" ]; then HW_J="$1/$2"; else HW_J=""; fi ;;
  esac
}
# ── E0d-closeout-44a (findings #510 and #513): rules U, E, T, X, K and W, a helper's only (harness_bash_check runs behind
#    subagent, and hw_hit only from it); each only refuses. U: an archive's member names (an extracting tar read by an allow-list
#    of its plain words; unzip, 7z and patch need a destination; cpio only creates and lists). E: no TAR_OPTIONS or UNZIP beside
#    tar or unzip. T: git init, clone, submodule, svn and gh repo take no template. X: the program xargs or find -exec runs only
#    reads (HM_READ but mkdir); find does not -delete, -fprint or -fls; parallel is refused. K: a write target or a cd that names a
#    kernel alias (/proc, /dev/fd, /dev/std*, ~+ ~- ~N). W: after a wrapper, every later word that names one of these programs.
#    What it does not read: HARNESS.md, section E0d-closeout-44a.
# HM_READ is R-HM's reader list (below); it stands here so rule X reads it on the first call of harness_bash_check.
HM_READ=" cat head tail wc grep egrep fgrep jq cut tr nl diff cmp comm ls stat sha256sum sha1sum sha512sum md5sum cksum b2sum base64 od tac basename dirname readlink realpath pwd echo printf test [ [[ true false : cd pushd popd mkdir shellcheck read wait sleep exit return set local export declare readonly unset shift break continue for select in done fi esac } date seq paste column "
E44_PROGS=" gh tar bsdtar gtar unzip bsdunzip 7z 7za 7zr 7zz patch cpio bsdcpio xargs find parallel "
e44_name() {   # $1 a word; sets E44N, its program name: backslashes as /, the last part, lowercased, .exe, a . suffix and a -<digit> suffix cut
  local t=${1//\\//}; t=${t##*/}; t=${t,,}; t=${t%.exe}; t=${t%%.*}; E44N=${t%%-[0-9]*}
}
e44_rd() { e44_name "$1"; [ "$E44N" != mkdir ] && case $HM_READ in *" $E44N "*) return 0 ;; esac; return 1; }   # rule X: a program that only reads
e44_alias() {   # rule K: true when the path word names a kernel alias (a segment proc, dev then fd/stdin/stdout/stderr, or ~+ ~- ~N)
  local t=${1//\\//} s prev=""; local -a P=()
  t=${t,,}
  [[ $t =~ ^~[-+0-9] ]] && return 0
  IFS=/ read -ra P <<<"$t"
  for s in "${P[@]}"; do
    case $s in ''|.) continue ;; esac
    [ "$s" = proc ] && return 0
    [ "$prev" = dev ] && case $s in fd|stdin|stdout|stderr) return 0 ;; esac
    prev=$s
  done
  return 1
}
e44_dest() {   # rule U: true when the word is a literal absolute temp or scratch folder outside every checkout
  local w=$1 t d s; local -a P=()
  case $w in ''|*'$'*|*'*'*|*'?'*|*'['*|*'~'*|*'`'*) return 1 ;; esac
  t=${w//\\//}; t=${t,,}
  [[ $t == [a-z]:* && $hwcwd != [A-Za-z]:* ]] && return 1   # E0dc44b-L: a drive letter roots a path on Windows only, where the payload's cwd starts with one
  IFS=/ read -ra P <<<"$t"
  for s in "${P[@]}"; do case $s in .|..) return 1 ;; esac; done
  [[ $t =~ ^/(var/)?tmp/. ]] || [[ $t =~ ^[a-z]:/users/[^/]+/appdata/local/temp/[^/] ]] || is_scratch_path "$w" "" || return 1
  is_harness_path "$w" "" && return 1
  is_git_path "$w" "" && return 1
  is_gitconfig_path "$w" "" && return 1
  token_names_secret "$w" && return 1
  e44_alias "$w" && return 1
  d=${w//\\//}
  while :; do   # no folder from the word up to its first segment holds .git (the walk ends when no / is left)
    [ -e "$d/.git" ] && return 1
    case $d in */*) d=${d%/*} ;; *) break ;; esac
  done
  return 0
}
e44_tar() {   # $1 the index of tar in W: true when it does not extract, or extracts with plain words to stdout or into destinations
  local k=$1 j t l c x=0 o=0 dir=0 opnd=0; local -a Q=()
  for ((j=k+1; j<n; j++)); do
    t=${W[j]}
    case $t in
      --?*) l=${t#--}; l=${l%%=*}; [ -n "$l" ] && { [[ extract == "$l"* || get == "$l"* ]] && x=1; } ;;
      -?*) l=${t#-}; l=${l%%[fCbgHKLNTVXIF]*}; [[ $l == *x* ]] && x=1 ;;
      *) [ "$j" = "$((k+1))" ] && [[ $t =~ ^[A-Za-z]+$ ]] && [[ $t == *x* ]] && x=1 ;;
    esac
  done
  [ "$x" = 1 ] || return 0
  for ((j=k+1; j<n; j++)); do
    t=${W[j]}
    if [ "${#Q[@]}" -gt 0 ]; then   # the bundle's f and C take the following words in order
      c=${Q[0]}; Q=("${Q[@]:1}")
      [ "$c" = C ] && { [ "$opnd$dir" != 10 ] && e44_dest "$t" || return 1; dir=1; }
      continue
    fi
    case $t in
      --extract|--get|--verbose|--gzip|--gunzip|--ungzip|--bzip2|--xz|--zstd|--lzip|--lzma|--auto-compress|--keep-old-files|--skip-old-files|--keep-newer-files|--overwrite|--no-same-owner|--no-same-permissions|--touch|--wildcards|--no-wildcards) ;;
      --to-stdout) o=1 ;;
      --file=*|--strip-components=*|--exclude=*) ;;
      --file) j=$((j+1)) ;;
      --directory=*) [ "$opnd$dir" != 10 ] && e44_dest "${t#*=}" || return 1; dir=1 ;;
      --directory) [ "$opnd$dir" != 10 ] && e44_dest "${W[j+1]:-}" || return 1; dir=1; j=$((j+1)) ;;
      --*|-) return 1 ;;
      -*) l=${t#-}
          while [ -n "$l" ]; do
            c=${l:0:1}; l=${l:1}
            case $c in
              f|C) if [ -z "$l" ]; then l=${W[j+1]:-}; j=$((j+1)); fi
                   [ "$c" = C ] && { [ "$opnd$dir" != 10 ] && e44_dest "$l" || return 1; dir=1; }
                   break ;;
              O) o=1 ;;
              [xvzjJakmo]) ;;
              *) return 1 ;;
            esac
          done ;;
      *) if [ "$j" = "$((k+1))" ] && [[ $t =~ ^[A-Za-z]+$ ]]; then   # the old-style bundle
           for ((l=0; l<${#t}; l++)); do
             c=${t:l:1}
             case $c in f|C) Q+=("$c") ;; O) o=1 ;; [xvzjJakmo]) ;; *) return 1 ;; esac
           done
         else opnd=1; fi ;;
    esac
  done
  [ "$o" = 1 ] || [ "$dir" = 1 ]
}
e44_unzip() {   # $1 the index of unzip in W: true for a list, test or print mode, or plain letters and a destination -d
  local k=$1 j t v d=0
  case ${W[k+1]:-} in -l|-t|-v|-Z|-p|-c|-z)   # E0dc44b-P: a mode with no other option word (Info-ZIP's --l un-sets -l)
    for ((j=k+2; j<n; j++)); do [[ ${W[j]} == -* ]] && return 1; done; return 0 ;; esac
  for ((j=k+1; j<n; j++)); do
    t=${W[j]}
    case $t in
      -) return 1 ;;
      -*) [[ $t =~ ^-[oqnufjaCLDT]*(d(.*))?$ ]] || return 1
          if [ -n "${BASH_REMATCH[1]}" ]; then
            v=${BASH_REMATCH[2]}; [ -n "$v" ] || { v=${W[j+1]:-}; j=$((j+1)); }
            e44_dest "$v" || return 1; d=1
          fi ;;
    esac
  done
  [ "$d" = 1 ]
}
e44_7z() {   # $1 the index of 7z in W: x or e needs -o<dir>, each a destination
  local k=$1 j t c="" d=0
  for ((j=k+1; j<n; j++)); do [[ ${W[j]} == -* ]] || { c=${W[j],,}; break; }; done
  case $c in x|e) ;; *) return 0 ;; esac
  for ((j=k+1; j<n; j++)); do t=${W[j]}; case $t in --) break ;; -[oO]*) e44_dest "${t:2}" || return 1; d=1 ;; esac; done   # E0dc44b-P: after -- a word is a name
  [ "$d" = 1 ]
}
e44_patch() {   # $1 the index of patch in W: only the listed words, and a -d destination or --dry-run
  local k=$1 j t d=0
  for ((j=k+1; j<n; j++)); do
    t=${W[j]}
    case $t in
      --dry|--dry-|--dry-r|--dry-ru|--dry-run) d=1 ;;   # E0dc44b-P: an option word of its own; a listed option's value is skipped, an unlisted option refuses
      -d) e44_dest "${W[j+1]:-}" || return 1; d=1; j=$((j+1)) ;;
      --directory=*) e44_dest "${t#*=}" || return 1; d=1 ;;
      -d?*) e44_dest "${t#-d}" || return 1; d=1 ;;
      -p|-i) j=$((j+1)) ;;
      -p?*|-i?*|-N|-R|-s|-t|-f|-E|-l|--forward|--reverse|--silent|--quiet|--batch|--force) ;;
      *) return 1 ;;
    esac
  done
  [ "$d" = 1 ]
}
e44_cpio() { local t=${W[$1+1]:-}; [[ $t =~ ^-[A-Za-z0-9]+$ && $t == *[ot]* && $t != *[ip]* ]]; }   # create or list only
e44_xargs() {   # $1 the index of xargs in W: true when the program it runs only reads (GNU xargs's option table)
  local k=$1 j t l c
  for ((j=k+1; j<n; j++)); do
    t=${W[j]}
    case $t in
      --) j=$((j+1)); break ;;
      --*=*) ;;
      --?*) l=${t#--}
            for c in arg-file delimiter max-args max-procs max-chars process-slot-var; do [[ $c == "$l"* ]] && { j=$((j+1)); break; }; done ;;
      -?*) l=${t#-}
           while [ -n "$l" ]; do
             c=${l:0:1}; l=${l:1}
             case $c in
               [adEILnPs]) [ -n "$l" ] || j=$((j+1)); break ;;
               [eil]) break ;;
             esac
           done ;;
      *) break ;;
    esac
  done
  [ "$j" -lt "$n" ] || return 0   # no program: xargs runs echo
  e44_rd "${W[j]}"
}
e44_find() {   # $1 the index of find in W: true when each -exec, -execdir, -ok, -okdir runs a reader and no action writes
  local j
  for ((j=$1+1; j<n; j++)); do
    case ${W[j]} in
      -exec|-execdir|-ok|-okdir) e44_rd "${W[j+1]:-}" || return 1 ;;
      -delete|-fprint|-fprint0|-fprintf|-fls) return 1 ;;
    esac
  done
}
e44_text() { local t=${cmd//[\'\"\\]/}; [[ $t == *"$1"* ]]; }   # the command's text, its quotes and backslashes removed, holds $1
e44_tpl() {   # rule T, in the W6 git arm: $1 the subcommand
  local j t l
  case $1 in init|clone|submodule|svn) ;; *) return 0 ;; esac
  local cmd=${cmd,,}; e44_text template && deny_plain "$MSG_UNPACK44"
  for ((j=p+1; j<n; j++)); do
    t=${W[j]}
    case $t in --?*) l=${t#--}; l=${l%%=*}; [ -n "$l" ] && [[ template == "$l"* ]] && deny_plain "$MSG_UNPACK44" ;; esac
  done
  return 0
}
e44_seg() {   # rules U, E, X, W and T's gh arm, in harness_bash_check's scope (W n p e44w), modes 0 and 1
  local j
  [ -n "$e44w" ] || { e44_one "$p"; return 0; }
  for ((j=e44w+1; j<n; j++)); do   # W: after a wrapper, EVERY later word whose name is one of these programs (E0dc44b-V: an option's value can be one)
    e44_name "${W[j]}"; case $E44_PROGS in *" $E44N "*) e44_one "$j" ;; esac
  done
  return 0
}
e44_one() {   # $1 the index in W of a program on E44_PROGS
  local k=$1 j
  e44_name "${W[k]}"
  case $E44N in
    tar|bsdtar|gtar|unzip|bsdunzip) { e44_text TAR_OPTIONS || e44_text UNZIP; } && deny_plain "$MSG_UNPACK44" ;;   # rule E
  esac
  case $E44N in
    tar|bsdtar|gtar) e44_tar "$k" || deny_plain "$MSG_UNPACK44" ;;
    unzip|bsdunzip) e44_unzip "$k" || deny_plain "$MSG_UNPACK44" ;;
    7z|7za|7zr|7zz) e44_7z "$k" || deny_plain "$MSG_UNPACK44" ;;
    patch) e44_patch "$k" || deny_plain "$MSG_UNPACK44" ;;
    cpio|bsdcpio) e44_cpio "$k" || deny_plain "$MSG_UNPACK44" ;;
    xargs) e44_xargs "$k" || deny_plain "$MSG_UNPACK44" ;;
    find) e44_find "$k" || deny_plain "$MSG_UNPACK44" ;;
    parallel) deny_plain "$MSG_UNPACK44" ;;
    gh) for ((j=k+1; j<n; j++)); do [ "${W[j]}" = repo ] && { local cmd=${cmd,,}; e44_text template && deny_plain "$MSG_UNPACK44"; break; }; done ;;
  esac
  return 0
}
harness_bash_check() {
  local c=$HW_INPUT cwd=$hwcwd prevcwd="" seg w t b q a s i k n p gb sub hasd hasi cl ip sp cc ci pre src bn lbn dstdir linkmode wr e44w e44c e44h
  local -a raw HT W pos dstk=() HT_Q=() W_Q=() HT_R=() W_R=()   # E0dc43b-S: HT_R and W_R, each word as written (rule S's literal test)
  c=${c//'&>>'/$'\x01'}; c=${c//'&>'/$'\x02'}; c=${c//'>>'/$'\x03'}; c=${c//'>|'/$'\x04'}; c=${c//'>&'/$'\x05'}; c=${c//'<>'/$'\x06'}
  c=${c//'$('/ $'\x07'$'\n'}; c=${c//'`'/ $'\x07'$'\n'}
  for s in ';' '&&' '||' '|' '&' '(' ')'; do c=${c//"$s"/$'\n'}; done
  for s in $'\x01' $'\x02' $'\x03' $'\x04' $'\x05' $'\x06' '>' '<'; do c=${c//"$s"/ $s }; done
  while IFS= read -r seg; do
    [ -z "${seg//[[:space:]]/}" ] && continue
    raw=(); read -ra raw <<<"$seg"
    HT=(); HT_Q=(); HT_R=()
    for w in "${raw[@]}"; do
      [ "$R2" = 0 ] && [[ $w == '#'* ]] && break   # E0d-closeout-19: the second reading's text holds no comment
      ci=0
      if [ "${1:-}" = 2 ] && [ "${#w}" -ge 2 ] && [[ ${w:0:1} == "'" && ${w: -1} == "'" ]]; then
        t=${w:1:${#w}-2}; [[ $t != *"'"* && $t != *'"'* ]] && ci=1
      fi
      wr=$w
      w=${w//\'/}; w=${w//\"/}                    # unquote; KEEP the backslashes for the path function (M3)
      [ -n "$w" ] && { HT+=("$w"); HT_Q+=("$ci"); HT_R+=("$wr"); }
    done
    n=${#HT[@]}; W=(); W_Q=(); W_R=(); i=0
    while [ "$i" -lt "$n" ]; do
      t=${HT[i]}
      case $t in
        $'\x01'|$'\x02'|$'\x03'|$'\x04'|$'\x05'|$'\x06'|'>'|'<')
          # an all-digit word right before the operator is its fd number (2>/dev/null), not an argument
          if [ "${#W[@]}" -gt 0 ] && [[ ${W[${#W[@]}-1]} =~ ^[0-9]+$ ]]; then unset "W[${#W[@]}-1]" "W_Q[${#W_Q[@]}-1]" "W_R[${#W_R[@]}-1]"; fi
          q=${HT[i+1]:-}; i=$((i+2))
          [ -n "$q" ] || continue
          # E0d-closeout-21 (finding #340): the quotes are gone here, so a quoted > and a real one are the same token. A
          # target that reads as an operator is judged as the word it is (W1 below, as before), and so is the word after it.
          case $q in
            $'\x01'|$'\x02'|$'\x03'|$'\x04'|$'\x05'|$'\x06'|'>') a=${HT[i]:-}   # E0dc21-optarget
              [ -z "$a" ] || { [ "$q" = $'\x05' ] && [[ $a =~ ^([0-9]+|-)$ ]]; } || hw_hit "$a" "$cwd" ;;
          esac
          [ "$t" = '<' ] && continue                                          # an input redirect writes nothing
          # >&N and >&- duplicate or close a descriptor; >&word is bash's &>word (M1)
          if [ "$t" = $'\x05' ] && { [[ $q =~ ^[0-9]+$ ]] || [ "$q" = - ]; }; then continue; fi
          hw_hit "$q" "$cwd" ;;                                               # W1
        *) W+=("$t"); W_Q+=("${HT_Q[i]}"); W_R+=("${HT_R[i]}"); i=$((i+1)) ;;
      esac
    done
    n=${#W[@]}; [ "$n" -gt 0 ] || continue
    p=0; e44w=""; e44c=""; e44h=""   # E0dc49-C: e44h, an assignment or a wrapper was hopped in this segment (a later time is then a program)
    while [ "$p" -lt "$n" ]; do                                               # hop assignments, keywords, plain wrappers
      w=${W[p]}
      [ "${1:-}" = 2 ] && [[ $w =~ ^[A-Za-z_][A-Za-z0-9_]*\+?= ]] && ! hm_env_ok "${w%%=*}" && deny "$HM_MSG"   # E0dc43b-K3a: in R-HM an assignment binds a listed name only (E0dc49-R1: NAME+= is one too; NAME+ is no listed name)
      if [[ $w =~ ^[A-Za-z_][A-Za-z0-9_]*\+?= ]]; then e44h=1; p=$((p+1)); continue; fi   # E0dc49-R1: bash reads NAME+=value as an assignment
      b=${w//\\//}; b=${b##*/}; b=${b,,}; b=${b%.exe}
      case $b in
        env|sudo|doas|command|builtin|exec|nohup|time|timeout|nice|stdbuf|setsid|ionice|busybox)
          [ "${1:-}" = 3 ] && [ "$b" = busybox ] && break   # E0dc44a-W: rule S reads busybox sed as E0d-closeout-43b has it
          [ "${1:-}" = 2 ] && { [ "$b" = command ] && case ${W[p+1]:-} in -v|-V) continue 2 ;; esac; deny "$HM_MSG"; }   # E0dc24-hm: a wrapper is no reader (command -v runs nothing)
          case ${1:-} in ''|1) [ -n "$e44w" ] || e44w=$p ;; esac   # E0dc44a-W: the first wrapper's index, modes 0 and 1
          case $b in   # E0dc44b-C: a wrapper that runs its program in a child sets e44c. E0dc49-C (PR 525's lens F4): only command and builtin
            command|builtin) [ "$w" = "$b" ] || e44c=1 ;;   # written as those words (quotes removed), and the plain reserved word time with no
            time) { [ "${W_R[p]}" = time ] && [ -z "$e44h" ]; } || e44c=1 ;;   # assignment or wrapper before it, are the shell's;
            *) e44c=1 ;;   # a keyword hopped below does not count, so ! time cd keeps the reserved word
          esac
          e44h=1
          p=$((p+1))
          while [ "$p" -lt "$n" ]; do
            if [[ ${W[p]} =~ ^[A-Za-z_][A-Za-z0-9_]*\+?= ]]; then
              # E0dc49-F1: command and builtin take this word as the program, so a later cd cannot move the shell.
              case $b in command|builtin) e44c=1 ;; esac
            elif [[ ${W[p]} != -* ]]; then
              break
            fi
            p=$((p+1))
          done
          continue ;;
        '{'|'!'|if|then|elif|else|do|while|until) p=$((p+1)); continue ;;
      esac
      break
    done
    [ "$p" -lt "$n" ] || continue
    if [ "${1:-}" = 3 ]; then   # E0dc43b-S: rule S reads every segment for a sed, and refuses nothing else
      if [ "$b" = sed ]; then hm_sed_ok "$p" || deny "$MSG_SED_E"
      elif ! hm_reader; then   # a program that is no reader may run the sed it is handed (xargs, find -exec, timeout 5, busybox)
        for ((k=p+1; k<n; k++)); do
          t=${W[k]//\\//}; t=${t##*/}; t=${t,,}; t=${t%.exe}
          [ "$t" = sed ] && case ${W[k+1]:-} in --sandbox|--version|--help) ;; *) deny "$MSG_SED_E" ;; esac
        done
      fi
      continue
    fi
    [ "${1:-}" = 2 ] && { hm_reader || deny "$HM_MSG"; continue; }   # E0dc24-hm
    e44_seg   # E0dc44a (findings #510 and #513): rules U, E, X, W and T's gh arm, modes 0 and 1
    # E0d-closeout-21: in the word reading the script of sed, perl or rename is text, not a path, when it holds a quoted
    # operator or blank (E0dc21-script): the word after an -e, or, for sed and rename, the first word when no option gives a
    # script or a script file. Every other word is judged.
    if [ "${1:-}" = 1 ]; then case $b in sed|perl|rename)
      a=0; q=0; [ "$b" = perl ] && a=-1
      for ((k=p+1; k<n; k++)); do
        t=${W[k]}
        case $t in
          --e*=*|--fi*) a=-1 ;;
          --e*) a=-1; q=1 ;;
          --*) ;;
          -*) [ "$b" = sed ] || t=${t//E/e}
              w=${t%%[efimM]*}; t=${t:${#w}}
              case $t in e) a=-1; q=1 ;; e*|f*) a=-1 ;; esac ;;
          *) if [ "$q" = 1 ]; then q=0; [[ $t == *["$QA_OP$QA_WS"]* ]] && W[k]=-   # E0dc21-eword
             elif [ "$a" = 0 ]; then a=$k; fi ;;
        esac
      done
      [ "$a" -gt 0 ] && [[ ${W[a]} == *["$QA_OP$QA_WS"]* ]] && W[a]=- ;; esac; fi   # E0dc21-first
    case $b in
      cd|pushd)                                                              # E0d-closeout-6 (D7): cwd stack + cd -
        [ -z "$e44c" ] || deny_plain "$MSG_CWD44"   # E0dc44b-C: behind a wrapper the cd runs in a child or not at all, so the shell's folder stays
        [ "$b" = cd ] || { [ "$n" = "$((p+2))" ] && [[ ${W[p+1]} != [-+]* ]]; } || deny_plain "$MSG_CWD44"   # E0dc44b-C: a pushd with one folder
        for ((k=p+1; k<n; k++)); do e44_alias "${W[k]}/x" && deny_plain "$MSG_ALIAS44"; done   # E0dc44a-K: a cd into a kernel alias
        a=""
        for ((k=p+1; k<n; k++)); do { [[ ${W[k]} == -* ]] && [ "${W[k]}" != - ]; } && continue; a=${W[k]}; break; done
        if [ "$b" = pushd ]; then
          dstk=("$cwd" "${dstk[@]}"); prevcwd=$cwd
          case $a in
            ''|+[0-9]*|-[0-9]*) cwd="" ;;                                     # rotate / no-arg: cwd unknown
            \$*) [ "${a//[!$]/}" = '$' ] && cwd=$a || cwd="" ;;              # single $var root kept opaque
            *) hw_join "$cwd" "$a"; cwd=$HW_J ;;
          esac
        else
          case $a in
            '')  prevcwd=$cwd; cwd='~' ;;                                     # a bare cd goes home
            -)   t=$cwd; cwd=$prevcwd; prevcwd=$t ;;                          # cd - swaps with the previous dir
            \$*) prevcwd=$cwd; [ "${a//[!$]/}" = '$' ] && cwd=$a || cwd="" ;;
            *)   prevcwd=$cwd; hw_join "$cwd" "$a"; cwd=$HW_J ;;
          esac
        fi ;;
      popd) { [ -z "$e44c" ] && [ "$n" = "$((p+1))" ]; } || deny_plain "$MSG_CWD44"   # E0dc44b-C: a popd alone
            if [ "${#dstk[@]}" -gt 0 ]; then prevcwd=$cwd; cwd=${dstk[0]}; dstk=("${dstk[@]:1}"); fi ;;  # empty: keep cwd
      tee)                                                                    # W2
        for ((k=p+1; k<n; k++)); do [[ ${W[k]} == -* ]] || hw_hit "${W[k]}" "$cwd"; done ;;
      cp|install|rsync)                                                       # W3 + D7 (link source, .claude source)
        pos=(); linkmode=0; hasd=0; dstdir=""
        for ((k=p+1; k<n; k++)); do
          t=${W[k]}
          case $t in
            -t|--target-directory) dstdir=${W[k+1]:-}; k=$((k+1)); hasd=1; [ -n "$dstdir" ] && hw_hit "$dstdir" "$cwd"; continue ;;
            --target-directory=*)  dstdir=${t#*=}; hasd=1; hw_hit "$dstdir" "$cwd"; continue ;;
            -t?*)                  dstdir=${t#-t}; hasd=1; hw_hit "$dstdir" "$cwd"; continue ;;
            --link|--symbolic-link) linkmode=1; continue ;;
            -*) if [ "$b" = cp ] && [[ $t =~ ^-[A-Za-z]*[ls] ]]; then pre=${t%%[tS]*}; [[ $pre == *l* || $pre == *s* ]] && linkmode=1; fi; continue ;;
          esac
          pos+=("$t")
        done
        if [ "$hasd" = 0 ] && [ "${#pos[@]}" -gt 0 ]; then
          dstdir=${pos[${#pos[@]}-1]}; hw_hit "$dstdir" "$cwd"; unset "pos[${#pos[@]}-1]"
        fi
        [ "$linkmode" = 1 ] && for src in "${pos[@]}"; do hw_hit "$src" "$cwd"; done
        for src in "${pos[@]}"; do                                           # a source named .claude(.json) → dest/<name>
          bn=${src//\\//}; bn=${bn%/}; bn=${bn##*/}; lbn=${bn,,}
          case $lbn in
            .claude|.claude.json|claude~[0-9]*) [ -n "$dstdir" ] && { hw_join "$dstdir" "$bn"; [ -n "$HW_J" ] && hw_hit "$HW_J" "$cwd"; } ;;
          esac
        done ;;
      sed|perl)                                                               # W4 (perl -i refined, D7)
        hasi=0
        for ((k=p+1; k<n; k++)); do
          t=${W[k]}
          case $t in
            --in-place|--in-place=*) hasi=1 ;;
            --*) ;;
            -?*) if [ "$b" = perl ]; then
                   cl=${t#-}; ip=-1; sp=-1
                   for ((cc=0; cc<${#cl}; cc++)); do ci=${cl:cc:1}
                     [ "$ci" = i ] && [ "$ip" -lt 0 ] && ip=$cc
                     case $ci in M|m|e|E|I|x|d|D|F|C) [ "$sp" -lt 0 ] && sp=$cc ;; esac
                   done
                   [ "$ip" -ge 0 ] && { [ "$sp" -lt 0 ] || [ "$ip" -lt "$sp" ]; } && hasi=1
                 else
                   [[ $t == *i* ]] && hasi=1
                 fi ;;
          esac
        done
        if [ "$hasi" = 1 ]; then for ((k=p+1; k<n; k++)); do [[ ${W[k]} == -* ]] || hw_hit "${W[k]}" "$cwd"; done; fi ;;
      mv|rename|rm|rmdir|unlink|truncate|touch|chmod|chown|shred|ln|mkdir)    # W5 (+ -t target-dir, D7); E0dc41-mkdir (finding #444)
        for ((k=p+1; k<n; k++)); do
          t=${W[k]}
          case $t in
            -t|--target-directory) q=${W[k+1]:-}; [ -n "$q" ] && hw_hit "$q" "$cwd"; k=$((k+1)); continue ;;
            --target-directory=*)  hw_hit "${t#*=}" "$cwd"; continue ;;
            -t?*)                  hw_hit "${t#-t}" "$cwd"; continue ;;
            -*)                    continue ;;
          esac
          hw_hit "$t" "$cwd"
        done ;;
      claude)                                                                # D7: the claude CLI config/mcp/plugin
        for ((k=p+1; k<n; k++)); do t=${W[k]}; [[ $t == -* ]] && continue; case ${t,,} in config|mcp|plugin|plugins) deny "$MSG_WRITE_HARNESS" ;; esac; break; done ;;
      dd)
        for ((k=p+1; k<n; k++)); do [[ ${W[k]} == of=* ]] && hw_hit "${W[k]#of=}" "$cwd"; done ;;
      git)                                                                    # W6
        gb=$cwd; sub=""; k=$((p+1))
        while [ "$k" -lt "$n" ]; do
          t=${W[k]}
          case $t in
            -C) hw_join "$gb" "${W[k+1]:-}"; gb=$HW_J; k=$((k+2)); continue ;;
            -c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--exec-path) k=$((k+2)); continue ;;
            -*) k=$((k+1)); continue ;;
          esac
          sub=${t,,}; k=$((k+1)); break
        done
        e44_tpl "$sub"   # E0dc44a-T (finding #510): git init, clone, submodule and svn take no template
        for ((a=p+1; a<n; a++)); do   # E0dc34-gitctl (R2): --output, whole or shortened, glued or spaced, for every subcommand
          t=${W[a]}
          case $t in
            --ou=*|--out=*|--outp=*|--outpu=*|--output=*) hw_hit "${t#*=}" "$gb" ;;
            --ou|--out|--outp|--outpu|--output) [ -n "${W[a+1]:-}" ] && hw_hit "${W[a+1]}" "$gb" ;;
          esac
        done
        case $sub in
          checkout|restore)
            for ((; k<n; k++)); do
              t=${W[k]}; [[ $t == -* ]] && continue
              hw_hit "$t" "$gb"
              [[ $t == *=* ]] && hw_hit "${t##*=}" "$gb"
              [[ $t == *:* ]] && hw_hit "${t##*:}" "$gb"
            done ;;
        esac ;;
    esac
  done <<<"$c"
}

exact_merge_shape() {   # token-only check of the ONE allowed shape, read from $work (separators already
  local -a E; read -ra E <<<"$work"   # newlines, line-continuations already joined); sets EPR/ESHA
  [ "$WRAPPED" = 1 ] || return 1  # E0dc29-merge: bare gh cannot use the stored write login
  [ "${#E[@]}" -eq 7 ] || return 1
  [ "${E[0]}" = gh ] && [ "${E[1]}" = pr ] && [ "${E[2]}" = merge ] || return 1
  [[ ${E[3]} =~ ^[1-9][0-9]*$ ]] || return 1
  [ "${E[4]}" = --merge ] && [ "${E[5]}" = --match-head-commit ] || return 1
  [[ ${E[6]} =~ ^[0-9a-f]{40}$ ]] || return 1
  EPR=${E[3]}; ESHA=${E[6]}
}

# ── policy 24 (A2): a helper agent may run only a command whose program name is spelled out literally.
#    Placed here, after every function is defined, so the call resolves (a bash function exists only once
#    its definition statement has executed). ──────────────────────────────────────────────────────────
# E0d-closeout-6 (D3): the policy 24 walk is skipped for a data-only command (its program words are all
# allowlisted literals, by D2); the write rule still runs (it judges a real redirect).
subagent && [ "$QA_DATA" = 0 ] && dyn_subagent_check
# E0d-closeout-37 (F-B): dyn_walk reads no program word behind a subshell's ( , a group's { , a function body or coproc
# (measured: a helper's  ( ssh host id )  passed it). e0dc37_ssh reads those seats for ssh, scp and sftp only: every ; & | ( )
# { } backtick < > and newline starts a command, an assignment and a reserved word are hopped, and a wrapper is hopped by
# dyn_wrap (which still refuses env -S; command -p is hopped like command). It reads the word-marked text, where a quoted operator belongs to its word, when
# dyn_subagent_check would trust that text, and the stripped text otherwise. A $ * ? [ is read as _ : no such word is ssh.
e0dc37_ssh() {
  local re=$'(^|[[:space:];&|()<>])#' c=$QA_STRIPPED s t b; local -a TOK=(); local n i=0 expect=1
  [ "$QA_OPEN" = 0 ] && [ "$QA_LIVE" = 0 ] && ! [[ $QA_WORDMARKED =~ $re ]] && c=$QA_WORDMARKED
  c=${c//[\'\"\\]/}; c=${c//[\$*?[]/_}
  # fix round 1 of PR 488 (L-1): every redirect operator becomes one < or > with its target as the next word (2>&1, >&2, <&-,
  # 2>&-, &>f, &>>f, >|f, <>f, >>f, <<<w), before the & and | that belong to one are read as separators.
  for s in '<<<' '<<' '<>' '<&'; do c=${c//"$s"/'< '}; done
  for s in '&>>' '&>' '>>' '>&' '>|'; do c=${c//"$s"/'> '}; done
  for s in $'\n' ';' '&' '|' '(' ')' '{' '}' '`'; do c=${c//"$s"/ ; }; done
  c=${c//'<'/ < }; c=${c//'>'/ > }
  read -ra TOK <<<"$c"; n=${#TOK[@]}
  while [ "$i" -lt "$n" ]; do
    t=${TOK[i]}
    case $t in
      ';') expect=1; i=$((i+1)); continue ;;
      '<'|'>') i=$((i+1)); [ "${TOK[i]:-;}" = ';' ] || i=$((i+1)); continue ;;   # a redirect and its target
    esac
    [ "$expect" = 1 ] || { i=$((i+1)); continue; }
    [[ $t =~ ^[0-9]+$ ]] && case ${TOK[i+1]:-} in '<'|'>') i=$((i+1)); continue ;; esac   # E0dc37-fd: a redirect's fd number
    [[ $t =~ ^[A-Za-z_][A-Za-z0-9_]*\+?= ]] && { i=$((i+1)); continue; }
    case $t in
      if|then|elif|else|while|until|do|'!'|time|coproc|function) i=$((i+1)); continue ;;
      env|sudo|doas|command|nohup|xargs|timeout|nice|stdbuf|setsid|ionice|exec|builtin) dyn_wrap "$t"; continue ;;
    esac
    b=${t##*/}; b=${b,,}; case $b in *.exe|*.cmd|*.bat|*.ps1|*.com) b=${b%.*} ;; esac
    case $b in ssh|scp|sftp) E37_SM=$MSG_SSH; return 0 ;; rsync) E37_SM=$MSG_RSYNC; return 0 ;; esac   # E0dc37-rsync (fix round 2)
    expect=0; i=$((i+1))
  done
  return 1
}
subagent && [ "$agent_type" != lead-ops ] && e0dc37_ssh && deny_plain "$E37_SM"   # E0dc37-ssh, the second reading
subagent && harness_bash_check
# E0d-closeout-21 (finding #340): that reading drops the quotes, so a quoted ; & | ( ) or blank ends a word and a quoted < or >
# is an operator (`cd .claude && echo x > ';'` and `sed -i 's|a|b|' .claude/settings.json` passed). The same check then reads
# the word-marked text, where a quoted or escaped operator and blank belong to their word, so a redirect's target or a writer's
# argument is judged as the word it is. The first reading is unchanged, so the second can only refuse more; a command with no
# quote and no backslash has no second reading.
hw_words() {
  local sep
  HW_INPUT=${QA_WORDMARKED//'\ '/$QA_WS}   # E0dc21-blank
  HW_INPUT=${HW_INPUT//$'\\\t'/$QA_WS}   # E0dc22-tab
  for sep in \' \"; do HW_INPUT=${HW_INPUT//"\$$sep"/$sep}; done   # E0dc21-ansi: $'…' and $"…" are quotes too
  harness_bash_check 1
}
subagent && case $cmd in *[\'\"\\]*) hw_words ;; esac   # E0dc21-words

# ── E0d-closeout-24 (findings #342 and #345): R-HM. The write wall above reads write SHAPES, and each review found one more (bash -c,
#    an editor, python -c, a pipe into bash, a variable path, a glob). A helper's command that NAMES Claude Code's own configuration
#    runs only programs that read. Names: a piece of the text between characters a path cannot hold, its quotes removed, read with
#    and without its backslashes, that is_harness_path takes against the payload's cwd (against none when the text holds cd, pushd,
#    popd or ' -C '), or a glob segment that starts with . or [ and matches .claude or .claude.json; a heredoc body and a -c string
#    count. Programs: each segment's program in every part dyn_subst gives (each $( ) and backtick body, and the command with each
#    pair as one word), read by harness_bash_check in the word reading (mode 2). It runs last and only when the text holds claude or
#    a dot and a glob character, so every other rule keeps its message, and it can only refuse. What it does not read: HARNESS.md 5.
#    Its reader list, HM_READ, stands above harness_bash_check (E0d-closeout-44a moved it there, unchanged, for rule X).
HM_A='([0-9]+|\$|/([^/\\]|\\[^/])*/)'   # E0dc43b-S (finding #508 O2): a regex address holds no backslash before a slash
HM_SED="^[$QA_WS]*($HM_A(,$HM_A)?)?[$QA_WS]*[pdq=]([$QA_WS$QA_OP]+($HM_A(,$HM_A)?)?[$QA_WS]*[pdq=])*[$QA_WS$QA_OP]*\$"
HM_SUB='^s/([^/\\]|\\[^\\])*/([^/\\]|\\[^\\])*/[gpI0-9]*$'
# E0d-closeout-43b, K3 (finding #509 F3): in a command R-HM reads, bash binds a variable only under one of these names, whose
# values are data to every reader (row E0dc32 A49); any other name can hand git, the loader, the shell or python a program or a file.
HM_ENV='LC_[A-Z]+|LANG|LANGUAGE|TZ|NO_COLOR|TERM|COLUMNS|GIT_TERMINAL_PROMPT|GIT_OPTIONAL_LOCKS|MSYS2_ARG_CONV_EXCL|MSYS_NO_PATHCONV'
hm_env_ok() { [[ $1 =~ ^($HM_ENV)$ ]]; }
hm_lit() { case $1 in ''|-*|*'$'*|*'*'*|*'?'*|*'['*|/dev/*|/proc/*|*"$QA_OP"*|*"$QA_WS"*) return 1 ;; esac; return 0; }   # a script file named literally
e0dc42_output_target() {
  local target=${1#--output=}
  case $target in /*|[A-Za-z]:/*) ;; *) return 1 ;; esac
  hm_lit "$target" || return 1
  [[ $target != *\\* && $target != *..* ]] || return 1
  is_harness_path "$target" '' && return 1
  is_git_path "$target" '' && return 1
  is_gitconfig_path "$target" '' && return 1
  return 0
}
hm_reader() {   # in harness_bash_check's scope (W n p b): true when the segment's program only reads
  local k t j gsub e=0 f="" fq=0; local -a S=() S_Q=()
  case $b in   # E0dc43b-K3b and K5a: a builtin that binds a variable or evaluates arithmetic is no reader
    export|unset|read) j=0
      for ((k=p+1; k<n; k++)); do
        t=${W[k]}
        case $t in
          [-+]*) if [ "$b" = read ]; then [[ $t =~ ^-[rs]+$ ]] || return 1; else [[ $t =~ ^[-+][A-Za-z]+$ ]] || return 1; fi ;;
          *) hm_env_ok "${t%%=*}" || return 1; j=1 ;;
        esac
      done
      [ "$b" != read ] || [ "$j" = 1 ] || return 1 ;;
    declare|local|readonly) for ((k=p+1; k<n; k++)); do [[ ${W[k]} =~ ^[-+][A-Za-z]+$ ]] || return 1; done ;;
    for|select) return 1 ;;
    set) for ((k=p+1; k<n; k++)); do case ${W[k]} in -*[ak]*|allexport|keyword) return 1 ;; esac; done ;;
    printf) case ${W[p+1]:-} in --) ;; -*) return 1 ;; esac ;;
    wait) for ((k=p+1; k<n; k++)); do case ${W[k]} in -*p*) return 1 ;; esac; done ;;
    test|'['|'[[') for ((k=p+1; k<n; k++)); do case ${W[k]} in -eq|-ne|-lt|-le|-gt|-ge|-v|-R) return 1 ;; esac; done
      [ "$b" != '[[' ] || [ "${W[n-1]}" = ']]' ] || return 1 ;;   # a [[ that the walker cut at && || ( ) does not close in its segment
  esac
  case $HM_READ in *" $b "*) return 0 ;; esac
  case $b in
    rg)   for ((k=p+1; k<n; k++)); do case ${W[k]} in --pre*) return 1 ;; esac; done ;;
    find) for ((k=p+1; k<n; k++)); do case ${W[k]} in -exec*|-ok*|-delete|-fprint*|-fls) return 1 ;; esac; done ;;
    gh)   for ((k=p+1; k<n; k++)); do case ${W[k]} in checkout|clone|download|develop) return 1 ;; esac; done ;;
    git)  k=$((p+1))
          while [ "$k" -lt "$n" ]; do
            case ${W[k]} in
              -C) k=$((k+2)) ;;
              --no-pager|-P) k=$((k+1)) ;;
              -c) case ${W[k+1]:-} in core.autocrlf=*|core.quotepath=*|core.safecrlf=*|color.ui=*) k=$((k+2)) ;; *) return 1 ;; esac ;;
              *) break ;;
            esac
          done
          gsub=${W[k]:-}
          case $gsub in show|diff|log|status|ls-files|ls-tree|rev-parse|rev-list|cat-file|merge-base|blame|describe|shortlog|for-each-ref|grep|add|commit|hash-object|show-ref|name-rev|diff-tree|diff-index|diff-files|check-ignore|check-attr|var|version|count-objects|range-diff|whatchanged|fetch|push|branch|tag|remote|ls-remote|annotate|symbolic-ref) ;; *) return 1 ;; esac
          for ((j=k+1; j<n; j++)); do case ${W[j]} in --?*) t=${W[j]#--}; t=${t%%=*}   # E0dc43b-K3d: git takes a leading part of an option's name
            [ -z "$t" ] || { [[ upload-pack != "$t"* && receive-pack != "$t"* && exec != "$t"* ]] || return 1; } ;; esac; done
          for ((k=k+1; k<n; k++)); do case ${W[k]} in
            --output=*) [ "$gsub" = diff ] && e0dc42_output_target "${W[k]}" || return 1 ;;
            --output*|--ext*|--textc*|--fil*|--e|--ex|--t|--te|--tex*|--f|--fi|-O*|--open*) return 1 ;;
          esac; done ;;
    sed)  for ((k=p+1; k<n; k++)); do
            t=${W[k]}
            case $t in
              -e|--expression) S+=("${W[k+1]:-}"); S_Q+=("${W_Q[k+1]:-0}"); e=1; k=$((k+1)) ;;
              --expression=*) S+=("${t#*=}"); S_Q+=(0); e=1 ;;
              --quiet|--silent|--regexp-extended|--posix|--sandbox|--debug|--separate|--unbuffered|--null-data|--zero-terminated) ;;
              -*) [[ $t =~ ^-[nrEsuz]*e?$ ]] || return 1
                  [[ $t == *e ]] && { S+=("${W[k+1]:-}"); S_Q+=("${W_Q[k+1]:-0}"); e=1; k=$((k+1)); } ;;
              *) if [ -z "$f" ]; then f=$t; fq=${W_Q[k]:-0}; fi ;;
            esac
          done
          [ "$e" = 1 ] || { S=("$f"); S_Q=("$fq"); }
          for ((j=0; j<${#S[@]}; j++)); do
            t=${S[j]}
            if [[ $t =~ $HM_SED ]] && { [ "$E42_C1_PAIR" != 1 ] || [ "${S_Q[j]}" = 1 ]; }; then continue; fi
            [ "${S_Q[j]}" = 1 ] && [[ $t =~ $HM_SUB ]] && ! e0dc42_high_before_slash "$t" || return 1
          done ;;
    python|python3) k=$((p+1))
          while [ "$k" -lt "$n" ]; do case ${W[k]} in -[IEsSBuqO]|-OO) k=$((k+1)) ;; -X) case ${W[k+1]:-} in utf8|utf8=[01]|dev) k=$((k+2)) ;; *) return 1 ;; esac ;; -W) hm_lit "${W[k+1]:-}" || return 1; k=$((k+2)) ;; *) break ;; esac; done
          hm_lit "${W[k]:-}" ;;
    bash|sh|dash) for ((k=p+1; k<n; k++)); do [[ ${W[k]} =~ ^-[euxvn]+$ ]] || break; [[ ${W[k]} == *n* ]] && return 0; done
          hm_lit "${W[k]:-}" ;;
    *) return 1 ;;
  esac
}
hm_esc() { local k; for ((k=0; k<${#1}; k++)); do HU+="\\${1:k:1}"; done; }
hm_unq() {   # $1 a word of the word-marked text. Sets HU, the word as a pattern (each quoted or escaped character escaped), and HG
  local w=$1 c q re=$'^"(([^"\\\\]|\\\\.)*)"(.*)$'   # (1 when an unquoted * ? or [ is in it: bash expands only those)
  HU=""; HG=0
  while [ -n "$w" ]; do
    c=${w:0:1}
    case $c in
      "'") w=${w:1}; case $w in *"'"*) q=${w%%"'"*}; w=${w#*"'"} ;; *) q=$w; w="" ;; esac; hm_esc "$q" ;;
      '"') if [[ $w =~ $re ]]; then q=${BASH_REMATCH[1]}; w=${BASH_REMATCH[3]}; else q=${w:1}; w=""; fi; hm_esc "$q" ;;
      '\') HU+=${w:0:2}; w=${w:2} ;;
      *) HU+=$c; w=${w:1}; case $c in '*'|'?'|'[') HG=1 ;; esac ;;
    esac
  done
}
hm_named() {   # true when the command names a harness path (see above)
  local t u p s c=$hwcwd; local -a P S
  t=${cmd//[\'\"]/}; t=${t//$'\n'/ }
  if [[ $t =~ (^|[^[:alnum:]_.-])(cd|pushd|popd)([^[:alnum:]_.-]|$) ]] || [[ $cmd == *' -C '* ]]; then c=""; fi
  for u in "$t" "${t//\\/}"; do
    IFS=$' \t;&|<>()=:,{}`' read -ra P <<<"$u"
    for p in "${P[@]}"; do
      case ${p,,} in *claude*) is_harness_path "$p" "$c" && return 0 ;; esac
      case ${p,,} in
        *.git*|*git~[0-9]*)
          # A glued option may end just before an 8.3 name, whose letters the greedy cut consumes.
          if is_git_path "$p" "" ||
             { [[ $p =~ ^-[A-Za-z]+(.+)$ ]] && is_git_path "${BASH_REMATCH[1]}" ""; } ||
             { [[ $p =~ ^-[A-Za-z](.+)$ ]] && is_git_path "${BASH_REMATCH[1]}" ""; }; then
            HM_MSG=$MSG_GITDIR_READ; return 0
          fi ;;
      esac
    done
  done
  if is_git_path "$hwcwd" ""; then HM_MSG=$MSG_GITDIR_READ; return 0; fi
  # a glob bash expands (outside quotes) whose segment starts with a dot and matches .claude or .claude.json
  case $cmd in *'*'*|*'?'*|*'['*) ;; *) return 1 ;; esac
  qa_scan "$cmd"
  IFS=$' \t\n;&|<>()' read -rd '' -a P <<<"$QA_WORDMARKED"
  for p in "${P[@]}"; do
    case $p in *'*'*|*'?'*|*'['*) ;; *) continue ;; esac
    hm_unq "$p"; [ "$HG" = 1 ] || continue
    IFS='/=:,' read -ra S <<<"$HU"
    for s in "${S[@]}"; do case $s in .*|'\.'*|'[.'*)
      { [[ .claude == $s ]] || [[ .claude.json == $s ]]; } && return 0
      # shellcheck disable=SC2053 # The segment is a glob, just as for .claude above.
      if [[ .git == $s ]]; then HM_MSG=$MSG_GITDIR_READ; return 0; fi ;;
    esac; done
  done
  return 1
}
hm_check() {
  local t sep R2=0 HM_MSG=$MSG_HARNESS_READ re='\{[A-Za-z_][A-Za-z0-9_]*\}[<>]'; local -a SB
  t=${lc//[\'\"]/}
  case $t in
    *claude*|*.git*|*git~[0-9]*) ;;
    *.*) case $lc in *'*'*|*'?'*|*'['*) ;; *) is_git_path "$hwcwd" "" || return 0 ;; esac ;;
    *) is_git_path "$hwcwd" "" || return 0 ;;
  esac
  hm_named || return 0
  dyn_subst "$cmd"
  for t in "${SB[@]}"; do
    qa_scan "$t"
    HW_INPUT=${QA_WORDMARKED//'\ '/$QA_WS}; HW_INPUT=${HW_INPUT//$'\\\t'/$QA_WS}
    for sep in \' \"; do HW_INPUT=${HW_INPUT//"\$$sep"/$sep}; done
    [[ $HW_INPUT =~ $re ]] && deny "$HM_MSG"   # E0dc43b-K3c: a {NAME} redirection binds NAME (a quoted one is a mark)
    [[ $HW_INPUT == *'(('* ]] && deny "$HM_MSG"   # E0dc43b-K5b: (( )) evaluates its words, a listed name included
    HW_INPUT=${HW_INPUT//')'/ }   # a ) ends a subshell or a <( ); the words after it belong to the command around it
    harness_bash_check 2
  done
}

# ── E0d-closeout-43b, rule S (findings #508 and #509 F1): every helper sed. GNU sed runs a command only through its e command
#    and the e flag of s, both the byte e in the script it is handed, and --sandbox makes sed itself refuse e, r and w. So a helper's
#    sed passes with --sandbox (or --version, --help) as its first argument, or when each script word is literal (L1 one single-quoted
#    span, L2 one double-quoted span with no $ ` \ or a plain word of [A-Za-z0-9_,/=.:^+-], L3 one double-quoted span with no $ `,
#    no quote character inside any), 42's byte test finds nothing in it, and it holds no e or (L1, L2) is HM_SED or HM_SUB. A runner
#    that is no reader (xargs, find -exec, timeout 5, busybox) passes a later sed only with --sandbox, --version or --help after it.
#    It reads each part dyn_subst gives in harness_bash_check's mode 3, without turning $' into ', and refuses nothing else.
hm_sed_ok() {   # $1 the index of sed in W (harness_bash_check's scope): true when this sed passes rule S
  local k=$1 t r a="" s=0 f=0 c j; local -a S=()
  local l1="^'[^'\"]*'\$" l2="^\"[^\"'\$\`\\\\]*\"\$" lp='^[A-Za-z0-9_,/=.:^+-]+$' l3="^\"[^\"'\$\`]*\"\$"
  case ${W[k+1]:-} in --sandbox|--version|--help) return 0 ;; esac
  for ((k=k+1; k<n; k++)); do
    t=${W[k]}
    case $t in
      -e|--expression) S+=("$((k+1))"); s=1; k=$((k+1)) ;;
      -f|--file) f=1; k=$((k+1)) ;;
      --file=*) f=1 ;;
      --quiet|--silent|--regexp-extended|--posix|--debug|--separate|--unbuffered|--null-data|--zero-terminated|--in-place|--follow-symlinks) ;;
      -) [ -n "$a" ] || a=$k ;;
      -*) if [[ $t =~ ^-[nrEsuz]*e$ ]]; then S+=("$((k+1))"); s=1; k=$((k+1))
          elif ! [[ $t =~ ^-[nrEsuz]*i?$ ]]; then return 1; fi ;;   # an abbreviated or glued option, -i.bak, -l, --
      *) [ -n "$a" ] || a=$k ;;
    esac
  done
  if [ "$s$f" = 00 ]; then [ -n "$a" ] || return 1; S=("$a"); fi
  for j in "${S[@]}"; do
    [ "$j" -lt "$n" ] || return 1
    r=${W_R[j]}; t=${W[j]}
    if [[ $r =~ $l1 ]]; then c=1; elif [[ $r =~ $l2 || $r =~ $lp ]]; then c=2; elif [[ $r =~ $l3 ]]; then c=3; else return 1; fi
    e0dc42_high_before_slash "$r" && return 1
    [[ $t == *e* ]] || continue
    [ "$c" != 3 ] && { [[ $t =~ $HM_SED ]] || [[ $t =~ $HM_SUB ]]; } && continue
    return 1
  done
  return 0
}
hm_sed_check() {   # rule S, once per command; R-HM's reading of the parts, in mode 3
  local t R2=0 HW_INPUT QA_STRIPPED QA_MARKED QA_WORDMARKED QA_LIVE QA_OPEN QA_UHD QA_BODY; local -a SB
  t=${lc//[\'\"]/}
  case $t in *sed*) ;; *) return 0 ;; esac
  [ "$QA_DATA" = 0 ] || return 0
  dyn_subst "$cmd"
  for t in "${SB[@]}"; do
    qa_scan "$t"
    HW_INPUT=${QA_WORDMARKED//'\ '/$QA_WS}; HW_INPUT=${HW_INPUT//$'\\\t'/$QA_WS}
    HW_INPUT=${HW_INPUT//')'/ }
    harness_bash_check 3
  done
}

# E0d-closeout-46 (findings #490, #491): a helper names no git ext transport or ext allow setting, and its curl reads no config file; data-only commands pass.
hm_xcfg_check() {
  local t w c=0 rx='(^|[=.])ext::|(^|=|^-[a-z]*c)protocol\.(ext\.)?allow(=|$)|^git_allow_protocol\+?=|(^|/)(git-)?remote-ext(\.exe)?$' rk='^-[012346aBfgGhiIjJklLMnNOpqRsSvVZ#:]*K'; local -a W
  [ "$QA_DATA" = 0 ] || return 0
  t=${cmd//\$[\'\"]/}; t=${t//[\'\"\\]/}; t=${t//[$'\n\r\t;&|<>()`']/ }
  read -ra W <<<"$t"
  for w in "${W[@]}"; do
    [[ ${w,,} =~ $rx ]] && deny_plain "$MSG_EXT"
    [[ ${w,,} =~ (^|/)curl(\.exe)?$ ]] && c=1
  done
  [ "$c" = 1 ] || return 0
  for w in "${W[@]}"; do
    [[ $w =~ $rk || ${w,,} =~ ^--(expand-)?conf(i|ig)?$ ]] && deny_plain "$MSG_CURL_K"
  done
}

# ── NORMALIZE: canonical token list per segment, then walk (no branch reads the raw string) ──────────
# E0d-closeout-6 (D3): a data-only command is split on the MARKED text, so a quoted operator no longer
# splits a segment (the inner words still surface — e.g. `gh pr view … --jq '… ; gh pr merge …'` keeps
# the inner `gh pr merge`), while every gh/git/preflight/findings token is still read.
BS=$'\\'                                          # a single backslash as a strip pattern (${w//\\/} strips / — a bash trap)
VER_SFX='0-9._'   # E0dc28-ver (R28-7, R3-3): the bytes of a version suffix after a program's name (gh2, gh-2.1, git2, git-push2.1), written once: ver_strip and RE_GNAME take them from here
ver_strip() { VS=$1; while [[ $VS == *[$VER_SFX-] ]]; do VS=${VS%?}; done; }   # E0dc28-ver: VS is $1 without its version suffix, a dash among its bytes, as R-LIT's lit_base reads LV
# ── E0d-closeout-33 (its WO check's H2 and H3): what the removed line rule alone refused of a helper's GitHub writes and token reads whose program
# word the guard cannot read as gh, git or an HTTP client. Seven readings of main_walk's text and words, a helper's only; each one only
# refuses. (pair) the pin's rule-6 pairs and pr merge, wherever the two words stand side by side: g? pr comment, 'g'+'h pr merge', a
# name awk or a shell joins, x='pr merge 5'. (opaque) after a word that holds a run-time part or a glob, or is find's {}: api is
# read as gh api, push as git push, and words that hold a github.com address as an HTTP client's. (api) the word api right after
# the command word is read as gh api, whatever the program is called. (env) a word that expands or names a variable named for a
# token, a secret, a password or a key, or names the environment as a language reads it (awk's ENVIRON, os.environ, getenv,
# process.env, %ENV, ENV, .NET's GetEnvironmentVariable), PowerShell's env: drive. (jq) jq's env and $ENV in a command that runs jq
# or gh with --jq. (dump) guard-secrets.sh's env_dump (E0d-closeout-25), asked where that rule reads no command: printenv
# anywhere, a value glued to a name, a segment a quoted ; & or | opens, and the words after -c, -exec or cmd's /c. Not read: a
# data-only command that runs no python (grep, git log, git commit -m: qa_data_only) and a plain git grep (hid_grep), whose
# words are data. Two readings are read there too: (jq), jq being a data program, and (live), read once on the data-only
# command's marked text in main_walk: a variable named for a token that the shell expands there, outside single quotes and not
# after a backslash (hid_live), because the data program gets the value (cat <<< "$GH_TOKEN"). The readings run on the command's own
# text and on the second reading's, not on G's words (HID_OFF in lit_walk, which does not keep the data-only fact). What they
# cannot see is HARNESS.md's L1: code that joins the words, and a script file (E0d-closeout-29 closes it at the credential).
HID_OFF=0
HID_PAIR=" pr.merge pr.comment pr.close pr.review pr.edit pr.ready pr.reopen pr.lock pr.unlock issue.create issue.close issue.comment issue.edit issue.reopen issue.delete issue.transfer issue.lock issue.unlock issue.pin issue.unpin label.create label.edit label.delete label.clone "
RE_TOKVAR='[$][{]?[!#]?[A-Za-z0-9_]*(TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|PRIVATE_?KEY)'
RE_TOKNAME='^%?[A-Z0-9_]*(TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*%?$'
RE_ENVT='(^|[^A-Za-z0-9_])(ENVIRON|environb?|Environ|[Gg]etenv|ENV|_ENV|GetEnvironmentVariables?)([^A-Za-z0-9_]|$)|process[.]env|Deno[.]env'
RE_JQENV='(^|-q|[^A-Za-z0-9_$.])(env|[$]ENV)([^A-Za-z0-9_]|$)'
RE_JQ='[ /](jq(\.exe)? |gh(\.exe)? (.* )?(--jq|-q))'
MSG_HID="BLOCKED (E0d-closeout-33, rule 6): this helper command holds the two words of a GitHub write side by side (pr merge, pr comment, pr review, issue create, label clone and the rest of rule 6's pairs: HID_PAIR in guard-git.sh), outside a command that only reads data. A program whose name the guard cannot read (a glob, a name put together at run time, code another program runs) would take them as its arguments, so a merge or a write on the owner's GitHub identity can hide there. If the words are data, search them with grep or a plain git grep, and give a text that holds them through a file (git commit -F, --body-file). This refusal ends this action: never retry it or reach it another way. A lead-merger stops at any refusal; any other helper continues the rest of its task and reports this one."
MSG_ENVW="BLOCKED by CLAUDE.md §6 / policy 17 (E0d-closeout-33, finding #351): a helper agent does not expand or name a variable named for a token, a secret, a password or a key, and does not name the environment as a language reads it (awk's ENVIRON, os.environ, getenv, process.env, %ENV, ENV), jq's env or \$ENV, or PowerShell's env: drive, because the value would be printed or handed on. Ask the lead for a boolean, a length or a hash of the value you need. This refusal ends this action: never retry it or reach it another way. A lead-merger stops at any refusal; any other helper continues the rest of its task and reports this one."
MSG_HGIT="BLOCKED (E0d-closeout-33): a helper agent does not run git send-pack (push with git push, which the push rule reads) or git credential (it prints or changes a stored credential). This refusal ends this action: never retry it or reach it another way. A lead-merger stops at any refusal; any other helper continues the rest of its task and reports this one."
hid_walk() {   # $1 the index of a word in T (main_walk's words of one segment)
  local w=${T[$1]} n=${T[$1+1]:-} r
  if [[ $w =~ $RE_JQENV ]]; then r=${work//$'\n'/ }; r=${r//[\'\"]/}; if [[ " $r " =~ $RE_JQ ]]; then deny "$MSG_ENVW"; fi; fi   # E0dc33-hid (jq): jq's env and $ENV in a command that runs jq or gh with --jq; read before the data-only rule because jq is a data program
  [ "$QA_DATA" = 1 ] && [ "$QA_PY" = 0 ] && return 0   # E0dc33-hid: not read in a data-only command that runs no python
  r=${w##*=}; [[ $HID_PAIR != *" ${r,,}.${n,,} "* ]] || deny "$MSG_HID"   # E0dc33-hid (pair): the first word is read by what follows its last = (x='pr merge 5', --exec=pr)
  case $w in *'$'*|*[*?[]*|'{}')   # E0dc33-hid (opaque)
    r=${T[*]:$(($1+1))}
    if [ "${n,,}" = api ]; then api_walk $(($1+1)); elif [ "${n,,}" = push ]; then git_walk $(($1+1)); elif [[ ${r,,} == *github.com* ]]; then http_walk $(($1+1)); fi ;;
  esac
  if [ "$1" = "$((h+1))" ] && [ "${w,,}" = api ]; then api_walk "$1"; fi   # E0dc33-hid (api): the word after the command word (main_walk's h), whatever the program is called (a copy of gh, hub)
  if [[ $w =~ $RE_TOKVAR || ${w##*=} =~ $RE_TOKNAME || $w =~ $RE_ENVT || ${w,,} == env:* || ${w,,} == *'$env:'* || ${w,,} == *'${env:'* ]]; then deny "$MSG_ENVW"; fi   # E0dc33-hid (env): a token's name expanded ($NAME, cmd's %NAME%) or bare, and the environment's own names in awk, python, node, perl, ruby, go, .NET and PowerShell
  r=${w##*=}; r=${r#!}   # E0dc33-hid (dump): guard-secrets.sh's env_dump, asked where it reads no command: printenv anywhere, a value glued to a name, a segment's words (a quoted ; & or | opens one), and the words after an option that ends in c (-c, -lc, -exec) or after cmd's /c
  if [[ ${r##*/} == printenv?(.exe) ]] || { [ "$r" != "$w" ] && QA_OPEN=1 env_dump "$r"; } || { { [ "$1" = 0 ] || { [ "$1" -gt 0 ] && [[ ${T[$1-1]} == @(-*c|/c|//c|/C|//C) ]]; }; } && QA_OPEN=1 env_dump "${T[*]:$1}"; }; then deny "$MSG_ENV"; fi
  return 0
}
hid_live() {   # $1 a data-only command's marked text: true when it expands a variable named for a token outside single quotes and not after a backslash
  local s=$1 o="" p dq=0
  while [ -n "$s" ]; do
    if [ "$dq" = 1 ]; then p=${s%%[\"\\]*}; else p=${s%%[\'\"\\]*}; fi
    o+=$p; s=${s:${#p}}
    case ${s:0:1} in
      "$BS") o+=' '; s=${s:2} ;;   # a byte after a backslash expands nothing
      '"') dq=$((1-dq)); o+=' '; s=${s:1} ;;
      "'") o+=' '; s=${s:1}; s=${s#*\'} ;;   # a single-quoted span is data
    esac
  done
  [[ $o =~ $RE_TOKVAR ]]
}
hid_grep() {   # true when the segment is a plain search: git [-C <dir>] [--no-pager] grep with no pager option (-O runs a program)
  local k=1
  [ "${T[0]}" = git ] || return 1   # E0dc33-hid: the search a helper is told to use; its patterns are data
  while :; do case ${T[k]:-} in -C) k=$((k+2)) ;; --no-pager) k=$((k+1)) ;; *) break ;; esac; done
  [ "${T[k]:-}" = grep ] || return 1
  for ((k=k+1; k<NT; k++)); do case ${T[k]} in -O*|-[!-]*O*|--op*) return 1 ;; esac; done
  return 0
}
main_walk() {   # $1 the text: the command, or the second reading's (E0d-closeout-19); sets work, nseg, GH_MERGE
if [ "$QA_DATA" = 1 ]; then work=$QA_MARKED; else work=${1//$'\\'$'\n'/ }; fi
if subagent && [ "$HID_OFF" = 0 ] && [ "$QA_DATA" = 1 ] && [[ $work == *'$'* ]] && hid_live "${work//$QA_OP/}"; then deny "$MSG_ENVW"; fi   # E0dc33-hid (live): a data-only command hands the value to a data program (cat <<< "$GH_TOKEN", git commit -m "$GH_TOKEN"); the marks of a quoted { and } are dropped first, so "${GH_TOKEN}" reads as written
for sep in ';' '&&' '||' '|' '&' '$(' '`' '(' ')'; do work=${work//"$sep"/$'\n'}; done
nseg=0
while IFS= read -r seg; do
  [ -z "${seg//[[:space:]]/}" ] && continue
  T=(); read -ra raw <<<"$seg"
  for w in "${raw[@]}"; do
    [ "$R2" = 0 ] && [[ $w == '#'* ]] && break    # an unquoted word starting with # opens a comment (the second reading's text holds none)
    w=${w//\'/}; w=${w//\"/}; w=${w//"$BS"/}       # unquote and de-escape; KEEP case
    [ -n "$w" ] && T+=("$w")
  done
  NT=${#T[@]}
  [ "$NT" -eq 0 ] && continue
  nseg=$((nseg+1))

  # ── dynamic PROGRAM word (E0d extra round, PR #65) ─────────────────────────────────────────────────
  # The command word of this segment is the first token that is not a NAME=value assignment, hopping one
  # wrapper (env/sudo/…). If it STILL carries a variable reference — $IFS / ${IFS} used to word-split, or a
  # fused gh$X / g${x}h — it cannot be resolved to a literal name, so the basename dispatch below never
  # matches it and the REAL gh/git command runs UNSEEN (the sec-65b / sec65c probes: gh$IFS api …/merge,
  # gh${IFS}pr${IFS}merge …). Deny the CLASS at program position: a $-bearing program word whose de-noised
  # skeleton begins with a guarded program, or one sitting in front of a guarded verb. This is exactly the
  # promise in MSG_DYNAMIC. A $ in a later FIELD VALUE (a graphql read's $variables) is data and is never in
  # program position, so the graphql-read control stays ALLOW.
  h=0
  while [ "$h" -lt "$NT" ] && [[ ${T[h]} =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; do h=$((h+1)); done
  case ${T[h]:-} in
    env|sudo|doas|command|nohup|xargs|time|timeout|nice|stdbuf|setsid|ionice)
      h=$((h+1))
      while [ "$h" -lt "$NT" ] && { [[ ${T[h]:-} == -* ]] || [[ ${T[h]:-} =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; }; do h=$((h+1)); done ;;
  esac
  if [ "$R2" = 1 ]; then   # E0d-closeout-19 (finding #236): the brace rule, on the second reading's words only
    bw=0; gp=0
    for ((i=0; i<NT; i++)); do
      if [[ ${T[i]} =~ $RE_BRACE ]]; then [ "$i" = "$h" ] && deny "$MSG_BRACE"; bw=1; fi
      b=${T[i]##*/}; b=${b%.exe}; b=${b,,}
      case $b in gh?*|git?*) ver_strip "${b%.exe}"; b=$VS; [[ $b != git-?* ]] || b=git ;; esac   # E0dc28-ver (R28-7): the same two readings for the brace rule
      case $b in gh|git|curl|wget|http|https|xh|merge-preflight.sh|findings.sh) gp=1 ;; esac
    done
    [ "$bw" = 1 ] && [ "$gp" = 1 ] && deny "$MSG_BRACE"
  fi
  if [ "$h" -lt "$NT" ] && [[ ${T[h]} == *'$'* ]]; then
    skel=${T[h]//'$'/}; skel=${skel//'{'/}; skel=${skel//'}'/}; skel=${skel##*/}; skel=${skel,,}
    case $skel in gh*|git*) deny "$MSG_DYNAMIC" ;; esac
    for ((i=h+1; i<NT; i++)); do
      case ${T[i],,} in pr|issue|label|api|push|merge|comment|review|graphql|alias|extension|ext)
        deny "$MSG_DYNAMIC" ;;
      esac
    done
  fi

  # a dynamic program ($x / g$h) immediately before a gh verb → unresolvable (belt & suspenders). i starts
  # at 1 so the predecessor is read only when it exists: at index 0 a negative index would wrap to the LAST
  # token (the ${T[-1]} trap that over-blocked a plain `pr -t file$x`).
  for ((i=1; i<NT; i++)); do
    case ${T[i],,} in pr|issue|label) [[ ${T[i-1]} == *'$'* ]] && deny "$MSG_DYNAMIC" ;; esac
  done
  for ((i=0; i<NT; i++)); do
    b=${T[i]##*[/=]}; b=${b#!}; b=${b%.exe}; b=${b,,}   # E0dc33-glue: a name glued to NAME= or to an option's = is read as the path form is (GIT_PAGER=gh, --exec=gh), and the ! of git's credential.helper is dropped
    if subagent && [ "$HID_OFF" = 0 ] && ! hid_grep; then hid_walk "$i"; fi   # E0dc33-hid: a helper's words behind a program the guard cannot read
    case $b in gh?*|git?*) ver_strip "${b%.exe}"; b=$VS ;; esac   # E0dc28-ver (R28-7): gh2, GH2.EXE, gh-2.1 and git2 are gh and git, as R-LIT's lit_base reads them
    case $b in
      gh)                 gh_walk $((i+1)) ;;
      git)                git_walk $((i+1)) ;;
      git-?*)             b=${b%.exe}; T=("${T[@]:0:i}" git "${b#git-}" "${T[@]:i+1}"); NT=${#T[@]}; git_walk $((i+1)) ;;   # E0dc28-sub (R28-7): git's subcommand binary (git-push, by any path) is git <subcommand>
      curl|wget|http|https|xh) http_walk $((i+1)) ;;
      merge-preflight.sh) pf_walk "$i" ;;
      findings.sh)        fs_walk $((i+1)) ;;
    esac
  done
done <<<"$work"
dyn_client   # fix round 2 (PR #327): the one rule for a client whose words the text does not show
}
main_walk "$cmd"

# ── Rule 4 — the one allowed merge shape; every other `gh pr merge` route denied ─────────────────────
if [ "$GH_MERGE" = 1 ]; then
  IS_MERGE=1
  [ "$DEGRADED" = 1 ] && deny "BLOCKED (degraded): jq is unavailable or the payload did not parse, so no merge route is allowed. Restore jq, then run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>' and the one allowed shape."
  subagent && ! merger && deny "BLOCKED by policy 12 limit 1, as amended by E0d-closeout-20: only the laptop lead session or a dispatched lead-merger merges, never another subagent. Return the PR to the lead, which dispatches a fresh lead-merger to run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>' and the one allowed shape."
  { [ "$nseg" -eq 1 ] && exact_merge_shape; } || deny "$MSG_MERGESHAPE"
  [ "$E0DC29_RAW_CMD" = "bash scripts/gh-write.sh gh pr merge $EPR --merge --match-head-commit $ESHA" ] || deny "$MSG_MERGESHAPE" # E0dc29-merge: single spaces for main too
  [[ $cmd == *'#'* ]] && deny "$MSG_MERGESHAPE"   # E0d-closeout-19 (#227): a comment line beside the shape can hide the next line
  pr=$EPR; sha=$ESHA
  root=""; cd -P -- "${BASH_SOURCE[0]%/*}/../.." 2>/dev/null && root=$PWD
  tok="$root/.git/mail-app-merge/$pr"
  { [ -n "$root" ] && IFS= read -r line < "$tok"; } 2>/dev/null \
    || deny "BLOCKED (no merge token): run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh $pr $sha' first — it writes a 120 s single-use token this hook reads. A worktree-rooted session cannot hold one; merge from the lead's main checkout."
  if [[ $line =~ ^([1-9][0-9]*)\ ([0-9a-f]{40})\ ([0-9]+)$ ]]; then
    tpr=${BASH_REMATCH[1]}; tsha=${BASH_REMATCH[2]}; tep=${BASH_REMATCH[3]}
  else
    deny "BLOCKED (malformed merge token): the token for PR #$pr is not '<pr> <40-hex> <epoch>'. Re-run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh $pr $sha'."
  fi
  { [ "$tpr" = "$pr" ] && [ "$tsha" = "$sha" ]; } \
    || deny "BLOCKED (token for another PR or head): re-run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh $pr $sha' for this exact head."
  printf -v now '%(%s)T' -1
  age=$(( now - tep ))
  [ "$age" -lt 0 ]   && deny "BLOCKED (token from the future): the token epoch is ahead of now — re-run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh $pr $sha'."
  [ "$age" -gt 120 ] && deny "BLOCKED (token stale): the 120 s window has passed — re-run 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh $pr $sha'."
  : > "$tok"
  DECIDED=1
  exit 0
fi

# ── E0d-closeout-19 (findings #233, #227, #236, #325): the second reading, the shell's own. The first reading above
#    runs as on main; this one reads the text sh_view leaves (each comment the shell skips removed, each
#    backslash-newline removed as bash removes it, each quoted or escaped # { } hidden) through the same checks, plus
#    the brace rule. It runs only when the first reading can differ from the shell's (a # outside a heredoc body, an
#    unquoted brace word, or a backslash-newline), after the merge allow above, and it ends in a refusal or in nothing:
#    it never allows.
if [[ $QA_STRIPPED == *'#'* || $QA_MARKED =~ $RE_BRACE || $cmd == *$'\\'$'\n'* ]]; then
  R2=1
  sh_view "$cmd"
  qa_scan "$SH_TEXT"
  if qa_data_only; then QA_DATA=1; else QA_DATA=0; fi
  if [ "$QA_DATA" = 1 ]; then HW_INPUT=$QA_MARKED; else HW_INPUT=$QA_STRIPPED; fi
  subagent && [ "$QA_DATA" = 0 ] && dyn_subagent_check
  subagent && harness_bash_check
  subagent && case $cmd in *[\'\"\\]*) hw_words ;; esac   # E0dc22-r2words
  GH_MERGE=0
  main_walk "$SH_TEXT"
  [ "$GH_MERGE" = 1 ] && deny "$MSG_MERGESHAPE"
fi

subagent && dyn_subst_check   # E0d-closeout-22 (finding #344): last, so every other rule keeps its own message
subagent && hm_sed_check   # E0d-closeout-43b (findings #508, #509): rule S, every helper sed
subagent && hm_xcfg_check   # E0d-closeout-46 (findings #490, #491): X and K, before R-HM
subagent && hm_check   # E0d-closeout-24 (findings #342, #345): R-HM, after every other rule
# E0dc33-mark: R-MARK is removed. The lead's ledger append and its ci-host slot log line, matched whole, still skip R-LIT (lit_g).
RE_MK_LEDGER="^cd 'D:/src/Mail-App' && python -X utf8 -I [.]claude/skills/lead-orchestrator/scripts/ledger[.]py --ledger '[^']*' append( (('[^']*'|\\\\')+|[-A-Za-z0-9_.:=/]+))+\$"   # E0dc25-ledger
RE_MK_SLOT="^printf '%s(\\\\n)?' ('[^']*'|\\\\')+ >> C:/t/agent-runs/HOST-CI-ONE-AT-A-TIME[.]log\$"   # E0dc25-slot
# ── E0d-closeout-26 (findings #382, #253, #329, #129, #380, #351, #391), revision 5: R-LIT, read or refused, and one reader. Last, so
#    every other rule keeps
#    its message; it only refuses. Twenty-five rounds read a merge, a push or a GitHub write by its spelling, and revisions 1 and 2 of
#    this rule read a command with a hand-written reader for which each WO check found one more spelling bash accepts (a redirection
#    before the program word, a # after a redirection, the three-character here-string, an escaped backslash before a newline, a
#    quoted ; in a prefix, a glued here-string, an empty expansion before the program word, a program path holding a blank). So this
#    rule reads a command only in a grammar it models exactly, and what falls outside that grammar is refused, not read:
#    1. Trigger (lit_w): the text, lower case, read three ways (quotes removed and each backslash removed; each backslash read as a
#       /; each quote and backslash read as a blank), names gh, git, curl, wget, http, https or xh, or for a helper an interpreter on
#       CODE_INT, as a word, as a path's last part or glued behind an option's letters (env -Sgh, su -c"git ..."), a version or .exe
#       allowed, and followed by a blank, an operator, a dot, the end or (fix round 1, F2) a dollar sign or a comma, so a run-time
#       part or a brace list glued after the name (curl$x, {wget,--method=PUT,...}) is parsed and refused; or by a glob byte, * ? or
#       [ (fix round 1: curl*, and /mingw64/bin/curl?exe or curl[.]exe, which bash expands to curl.exe). In every text it parses
#       (GG=1, fix round 2), G also reads * ? [ ] inside a word: such a word is refused where it can
#       become a program (a program word, a runner's word, the word after find's -exec), and elsewhere placement (3) decides it
#       (data in a LIT_DATA line, ls docs/git*). The trigger only decides whether, and how, the text is parsed; every decision
#       below is made on G's words.
#    2. G, the grammar (g_parse, g_word, g_dq, g_dollar, g_psub, g_hd, g_body): words of letters, digits, _ . / : = , @ % + ~ ^ ! -
#       and bytes over 127; a lone [ or ], single or doubled; '...' spans, and $'...' spans with no backslash; "..." spans whose
#       backslash escapes only a dollar sign, a backtick, a quote, a backslash or a newline; a backslash before any byte outside
#       quotes, and a line continuation; {x} with no comma and no ..; the run-time words $NAME, ${NAME} and ${NAME[n]}, the exit code $?, a dollar sign
#       before a blank, an operator or the end (a literal byte), and a command substitution $( ) or a process substitution <( ) >( )
#       read as commands of G; the operators ; | || |& && & and a newline; a ( ) subshell and a { ; } group; ! if then else elif do
#       while until fi done before a command; a comment from a # at the text's start or after a blank; the redirections
#       [n|{name}]> >> < >| <> >& <& and &> &>> <<< with a target word of G; and a heredoc whose delimiter is quoted and ends the
#       word, whose body is data. Anything else is not read and a watched command that holds it is refused (MSG_LITU): a backtick,
#       $(( )), $'...' holding a backslash, $"...", another dollar form, an unquoted glob or bracket inside a word, a # inside a word or
#       after a redirection, an unquoted heredoc, a heredoc across a $( ), case and a function.
#    3. Placement: each word that names a watched program is a program word that is plain (G's word bytes only: no quote, escape or
#       run-time part) and whose own last path part is the watched name (so a name glued into a runner's option, env -Sgh, is refused,
#       revision 4, F-I), where a program word is the first word of a simple command past its assignments and reserved words, any word
#       after a runner on LIT_RUN, the word after find's -exec, or a plain word whose last path part is the watched name itself in a
#       line that also runs a program off LIT_DATA and LIT_CLI; or it is data in a line whose every program is on LIT_DATA or LIT_CLI
#       (where a quoted span holding a dollar sign or a backtick is refused too in a git or gh command, gh api aside, since git rebase
#       -x, git -c alias or gh alias set can hand it to a shell). Anything else is refused, and so is a watched name among a shell's
#       -c arguments. The code of a shell's -c (a bare -c or c in a cluster such as -lc), of eval and of trap, when it holds no
#       run-time part, is read as a command on its own, three deep, whether or not it names a watched program; with a run-time part,
#       or deeper, it is refused (in a text that names a watched program).
#    4. Reads, on G's exact words (lit_g): a program word holding a run-time part is refused, and so is a runner's word that holds one
#       before the watched program; gh and git with a run-time part in a word of their command run only a listed read (LIT_GH,
#       LIT_GIT; a -C, --git-dir or --work-tree directory may hold one); a word fed in by xargs, parallel or find -exec reaches gh or
#       git only as a listed read and an HTTP client never; curl's URL holding [ or { needs -g; a helper's interpreter runs only a
#       script file named literally (lit_code).
#    5. One reader (revision 5; the fourth WO check's F-J and F-K, finding #391): main's walks (main_walk, with the gh, git, push, API
#       and HTTP-client walks it calls) read G's words as well as the raw text. lit_gt writes them as a text: each simple command on its
#       own line (the commands of a $( ), <( ) or >( ) each on theirs), each word as its value after quote removal, every byte outside
#       G's word bytes read as _ and a run-time part as $V, so a word stays one word whatever it holds; the redirections, their targets
#       and the heredoc bodies are not in it, because G split them off where bash does. lit_walk runs main_walk on that text, so a write
#       the walks refuse when it is written plainly is refused however a redirection, a heredoc or a quote surrounds its words; a gh pr
#       merge found there is refused, since the one allowed shape returned before this rule. Revisions 1 to 4 each met one more spelling
#       where the raw-text walks and bash read a command apart (a redirection between, glued to or after a word; a heredoc body line
#       ending in a backslash); on G's words there is no second reading to disagree with, and revision 4's redirection rule is gone.
#    Not read (HARNESS.md section 5): a literal command's own method, route and data off a protected route (the walks above own them;
#    on one, R-ROUTE reads them: E0d-closeout-28), what a script file does once it runs, an interpreter in the main session, a program word built at run time
#    with no watched name in the text (policy 24's rule for a helper, MSG_DYNAMIC on main), a program copied or linked under another
#    name, and a program option that runs a command (git -c core.pager, git rebase -x) when written literally. The ledger append and
#    the slot log line are matched whole and skip it.
MSG_LITU="BLOCKED (E0d-closeout-26 R-LIT, findings #382, #253, #329 and #129): a command that names gh, git, curl, wget, httpie or xh (for a helper also an interpreter such as node or python3) is read only when it is written in the plain shell the guard models exactly, and this one is not. Outside it are a backtick, an arithmetic \$(( )), an ANSI-C \$'...' string holding a backslash, a dollar form other than \$NAME, \${NAME}, \$? and \$( ), an unquoted glob or bracket inside a word, a # inside a word or after a redirection, an unquoted heredoc, case and a function; so is a program word built at run time, a word naming such a program that is quoted, escaped, built at run time or stored in a variable, and code handed as text with a run-time part (a shell's -c string, eval, trap, ssh, a pipe into a shell). The guard cannot tell what such a command runs, so a merge, a push or a GitHub write can hide in it. Write it plainly: spell the program word out, compute a value first and paste it, quote a pattern, use \$( ) instead of a backtick, give a text through a file or a quoted heredoc, and run a loop or a long script from a script file."
MSG_LIT="BLOCKED (E0d-closeout-26, findings #382, #253, #329 and #129): a gh or git command whose words hold a run-time part (\$NAME, \${NAME} or \$( )) runs only a listed read, for every actor, and a word fed in by xargs, parallel or find -exec reaches gh or git only as a listed read and an HTTP client never; curl's URL holding [ or { needs -g. The listed reads are the gh pairs on LIT_GH (pr view, list, diff, checks, status; issue view, list; run view, list; repo view; search and the rest) and git's subcommands on LIT_GIT (log, show, diff, status, rev-parse, add, commit and the rest; not push, fetch, pull, config, grep). The guard cannot tell what such a command runs, so a merge, a push or a GitHub write can hide in it. Spell every word of a write out: compute a value first and paste it, and give a text through a file (--body-file, -F <file>)."
MSG_CODE="BLOCKED (E0d-closeout-26, findings #380 and #351): a helper agent runs an interpreter (python, python3, py, node, perl, ruby, php, lua and the rest of CODE_INT in guard-git.sh, by any path, case or version) only on a script file named literally. Code given as text is refused: -c, -e, -m (but python's -m py_compile and -m json.tool), no script word (code read from a pipe, a heredoc or a here-string), - or /dev/stdin, an option before the script other than python's -I -E -s -S -B -u -q -O -OO -X <v> -W <v>, a script word that starts with a run-time part (it can hold -c) or holds < > | ; or &; deno, bun, irb, jshell, jrunscript and mshta are always refused. The guard cannot read code an interpreter is given as text, so a GitHub write or a print of the environment can hide in it. Write the script to a file in your scratch folder and run the file, use jq for JSON and sed for an edit, or return the job to the lead."
LIT_GH=" pr:view pr:list pr:diff pr:checks pr:status issue:view issue:list issue:status run:view run:list run:watch repo:view release:view release:list workflow:view workflow:list label:list search:issues search:prs search:repos search:code search:commits ruleset:view ruleset:list ruleset:check auth:status "
LIT_GIT=" log show diff status rev-parse rev-list merge-base cat-file ls-files ls-tree show-ref for-each-ref describe name-rev hash-object count-objects blame shortlog diff-tree diff-index diff-files range-diff cherry check-ignore check-attr var version add commit restore switch checkout reset stash branch tag worktree mv rm init merge apply format-patch reflog symbolic-ref update-ref "
LIT_CLI=" gh git curl wget http https xh "
CODE_INT=" python pythonw py pypy node nodejs deno bun perl ruby irb jruby php lua luajit tclsh wish expect rscript julia osascript groovy jshell jrunscript cscript wscript mshta "
LIT_RUN=" command builtin exec nohup setsid nice timeout stdbuf coproc winpty start env sudo doas time ionice chrt taskset flock xargs parallel "
LIT_DATA=" echo cat head tail wc cut tr grep egrep fgrep uniq jq ls pwd true false date basename dirname sha256sum sha1sum md5sum diff cmp tee mkdir touch base64 sleep mktemp cp mv rm ln stat column nl paste fold od realpath readlink cd which type "
LIT_SHC=" sh bash dash zsh ksh ash mksh "
LIT_RES=" ! if then else elif do while until fi done "
LIT_WRE_M='(^|[[:space:];&|()<>{}=/,`$:])(-[a-z]+)?(gh|git|curl|wget|https|http|xh)[0-9._-]*(\.exe)?($|[[:space:];&|()<>{}.`$,*?[])'
LIT_WRE_S='(^|[[:space:];&|()<>{}=/,`$:])(-[a-z]+)?(gh|git|curl|wget|https|http|xh|pythonw|python|pypy|py|nodejs|node|deno|bun|perl|ruby|irb|jruby|php|luajit|lua|tclsh|wish|expect|rscript|julia|osascript|groovy|jshell|jrunscript|cscript|wscript|mshta)[0-9._-]*(\.exe)?($|[[:space:];&|()<>{}.`$,*?[])'
RE_GNAME="git-[a-z][a-z0-9-]*[$VER_SFX]*"   # E0dc28-sub (R28-7, R3-3): the name of git's subcommand binary, a version suffix included (git-push, git-push2); the two expressions below are built from it
LIT_WRE_G='(^|[[:space:];&|()<>{}=/,`$:])(-[a-z]+)?'$RE_GNAME'(\.exe)?($|[[:space:];&|()<>{}`$,*?[])'   # E0dc28-sub (R28-7): git's subcommand binary as a word or a path's last part (git-push, git-core/git-push.exe, git-push2)
RE_GSUB="^$RE_GNAME\$"   # E0dc28-sub: lit_base's LB of such a binary
lit_ws() { local WRE=$LIT_WRE_G; lit_w "$1"; }   # E0dc28-sub: lit_w's three readings, with that expression
GSAFE='A-Za-z0-9_./:=,@%+~^!'$'\x80''-'$'\xff''-'   # G's word bytes; a byte over 127 is never shell syntax
GDQS='["$`\\]'   # the bytes that end a literal run inside "..."
GSQS='[$`]'      # a dollar sign or a backtick
GTAB=$'\t'
RE_GRD='^([0-9]*|[{][A-Za-z_][A-Za-z0-9_]*[}]|&)(>>|>&|>[|]|>|<<<|<<|<&|<>|<)'
RE_GHD="^(-?)[[:blank:]]*('([A-Za-z0-9_]+)'|\"([A-Za-z0-9_]+)\"|\\\\([A-Za-z0-9_]+))"
RE_GDL='^[$]([{][A-Za-z_][A-Za-z0-9_]*([[][0-9]+[]])?[}]|[A-Za-z_][A-Za-z0-9_]*)'
RE_GAS='^[A-Za-z_][A-Za-z0-9_]*[+]?='
RE_LIT_LEDGER="^(cd 'D:/src/Mail-App' && )?python -X utf8 -I (D:/src/Mail-App/)?[.]claude/skills/lead-orchestrator/scripts/ledger[.]py --ledger ('[^']*'|[-A-Za-z0-9_.:/]+) append( ([-A-Za-z0-9_.:=/]|'[^']*'|\\\\')+)+\$"   # E0dc26-ledger
lit_w() {   # 0 when $1 names a watched program (WRE, in lit_g's scope): read with quotes removed, a backslash as a /, and quotes as blanks
  local t=${1,,} u
  u=${t//[\'\"]/ }; u=${u//"$BS"/ }
  t=${t//\'/}; t=${t//\"/}
  [[ ${t//"$BS"/} =~ $WRE ]] || [[ ${t//"$BS"//} =~ $WRE ]] || [[ $u =~ $WRE ]]
}
lit_gt() {   # in lit_g's scope (CW, LGT): G's words as a text for main's walks: a simple command a line, each word its value, a byte
  local c i v t="" x=$'\x01'   # outside G's word bytes as _, a run-time part as $V, an empty word as _ (one reader, revision 5);
  for c in "${!CW[@]}"; do   # a trailing .exe in any case is written .exe, which the walks drop before they lower-case (fix round 1, F1)
    for i in ${CW[$c]}; do v=${GW_V[i]//[!$x$GSAFE]/_}; v=${v//"$x"/'$V'}; [[ $v != *.[Ee][Xx][Ee] ]] || v=${v%????}.exe; t+=" ${v:-_}"; done
    t+=$'\n'
  done
  LGT=$t
}
lit_walk() {   # $1 lit_gt's text: main's walks read it, as they read the raw text, and only refuse (E0dc26-one)
  local cmd=$1 QA_DATA=0 QA_WORDMARKED="" R2=0 HID_OFF=1 GH_MERGE=0 work="" nseg=0 sep="" seg="" w="" h=0 i=0 b="" bw=0 gp=0 skel="" NT=0
  local -a T=() raw=()
  main_walk "$1"
  [ "$GH_MERGE" = 0 ] || deny "$MSG_MERGESHAPE"   # E0dc26-one: a gh pr merge in G's words (the allowed shape returned before R-LIT)
}
lit_base() { LB=${1//"$BS"//}; LB=${LB,,}; LB=${LB##*/}; LB=${LB%.exe}; LV=$LB; while [[ $LV == *[0-9._-] ]]; do LV=${LV%?}; done; }
g_end() { GRS=1; [ "$CURN" -gt 0 ] || return 0; GCUR=$GNC; GNC=$((GNC+1)); CURN=0; CURW=0; }
g_add() { GW_C[GK]=$GCUR; GW_K[GK]=$1; GW_P[GK]=$CURW; CURN=$((CURN+1)); [ "$1" != w ] || CURW=$((CURW+1)); }
g_dollar() {   # in g_word's scope (v o e q): a dollar sign at GI; $1 1 inside "..."
  local t=${GS:GI:160} sc=$GCUR sn=$CURN sw=$CURW sr=$GRS hb=$GHB nx
  nx=${t:1:1}
  case $nx in
    [A-Za-z0-9_{\(?@*#\$!-]) ;;
    "'") [ "$1" != 1 ] || { v+='$'; o+='$'; GI=$((GI+1)); return 0; }
         t=${GS:GI+2:8192}; [[ $t == *"'"* ]] || t=${GS:GI+2}; [[ $t == *"'"* ]] || { GU='an unclosed quote'; return 1; }
         t=${t%%"'"*}; [[ $t != *'\'* ]] || { GU='an ANSI-C escape'; return 1; }
         v+=$t; o+="\$'$t'"; q=1; GI=$((GI+${#t}+3)); return 0 ;;
    '"') [ "$1" = 1 ] || { GU='a locale string'; return 1; }; v+='$'; o+='$'; GI=$((GI+1)); return 0 ;;
    *) v+='$'; o+='$'; GI=$((GI+1)); return 0 ;;   # a dollar sign before a blank, an operator or the end is a literal byte
  esac
  case $t in
    '$(('*) GU='$(( ))'; return 1 ;;
    '$('*) GI=$((GI+2)); GCUR=$GNC; GNC=$((GNC+1)); CURN=0; CURW=0; GRS=1; GHB=${#GP_D[@]}
           g_parse 1 || return 1
           GCUR=$sc; CURN=$sn; CURW=$sw; GRS=$sr; GHB=$hb; e=1; v+=$'\x01'; o+='$()'; return 0 ;;
    '$?'*) GI=$((GI+2)); v+=0; o+='$?'; return 0 ;;
  esac
  [[ $t =~ $RE_GDL ]] || { GU='a dollar form'; return 1; }
  e=1; v+=$'\x01'; o+=${BASH_REMATCH[0]}; GI=$((GI+${#BASH_REMATCH[0]}))
}
g_dq() {   # in g_word's scope (v o e): a "..." span from GI to its closing quote
  local c nx t
  while :; do
    t=${GS:GI:4096}; t=${t%%$GDQS*}; v+=$t; o+=$t; GI=$((GI+${#t}))
    [ "$GI" -lt "$GL" ] || { GU='an unclosed quote'; return 1; }
    c=${GS:GI:1}
    case $c in
      '"') o+='"'; GI=$((GI+1)); return 0 ;;
      '`') GU='a backtick'; return 1 ;;
      '\') nx=${GS:GI+1:1}
           case $nx in
             '') GU='an unclosed quote'; return 1 ;;
             $'\n') o+=$c$nx; GI=$((GI+2)) ;;
             '$'|'`'|'"'|'\') v+=$nx; o+=$c$nx; GI=$((GI+2)) ;;
             *) v+=$c; o+=$c; GI=$((GI+1)) ;;
           esac ;;
      '$') g_dollar 1 || return 1 ;;
    esac
  done
}
g_word() {   # $1 1 when a ) ends the word: one word of G from GI (its id in GK); returns 1 when it leaves G
  local in=$1 st=$GI k=$GN c nx t v="" o="" e=0 q=0 gb=0
  GN=$((GN+1))
  while [ "$GI" -lt "$GL" ]; do
    c=${GS:GI:1}
    case $c in
      [$GSAFE]) t=${GS:GI:512}; t=${t%%[!$GSAFE]*}; v+=$t; o+=$t; GI=$((GI+${#t})); continue ;;
      '\') nx=${GS:GI+1:1}; [ -n "$nx" ] || { GU='a backslash at the end'; return 1; }
           q=1; o+=$c$nx; [ "$nx" = $'\n' ] || v+=$nx; GI=$((GI+2)); continue ;;
      '{') t=${GS:GI+1:512}; [[ $t == *'}'* ]] || { GU='a brace'; return 1; }; t=${t%%'}'*}
           [[ $t != *[!$GSAFE]* && $t != *,* && $t != *..* ]] || { GU='a brace'; return 1; }
           v+="{$t}"; o+="{$t}"; GI=$((GI+${#t}+2)); continue ;;
      "'") t=${GS:GI+1:8192}; [[ $t == *"'"* ]] || t=${GS:GI+1}; [[ $t == *"'"* ]] || { GU='an unclosed quote'; return 1; }
           t=${t%%"'"*}; v+=$t; o+="'$t'"; q=1; GI=$((GI+${#t}+2)); continue ;;
      '"') q=1; o+='"'; GI=$((GI+1)); g_dq || return 1; continue ;;
      '$') g_dollar 0 || return 1; continue ;;
      '['|']') if [ "$GI" = "$st" ]; then   # a lone [ or ], single or doubled
             t=$c; [ "${GS:GI+1:1}" != "$c" ] || t=$c$c
             case ${GS:GI+${#t}:1} in ''|' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>'|')') v+=$t; o+=$t; GI=$((GI+${#t})); continue ;; esac
           fi ;;
      ' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>') break ;;
      ')') [ "$in" != 1 ] || break ;;
    esac
    [ "$GG" = 1 ] && [[ $c == [][*?] ]] && { v+=$c; o+=$c; gb=1; GI=$((GI+1)); continue; }   # fix round 1: a glob byte, in a GG text
    GU='a byte the guard does not model'; return 1
  done
  [ "$GI" -gt "$st" ] || { GU='an empty word'; return 1; }
  GK=$k; GW_V[k]=$v; GW_R[k]=$o; GW_E[k]=$e; GW_Q[k]=$q; GW_G[k]=$gb; GW_S[k]=0; [[ $v != *$GSQS* ]] || GW_S[k]=1
  GW_L[k]=0; [ "${o:0:1}" != '$' ] && [ "${o:0:2}" != '"$' ] || GW_L[k]=1
}
g_hd() {   # after <<: a heredoc whose delimiter is quoted and ends the word; its body is read at the next newline
  local t=${GS:GI:80}
  [[ $t =~ $RE_GHD ]] || { GU='an unquoted heredoc'; return 1; }
  GI=$((GI+${#BASH_REMATCH[0]}))
  case ${GS:GI:1} in ''|' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>'|')') ;; *) GU='a heredoc delimiter'; return 1 ;; esac
  GK=$GN; GN=$((GN+1)); GW_V[GK]=""; GW_R[GK]="<<${BASH_REMATCH[0]}"; GW_E[GK]=0; GW_Q[GK]=1; GW_S[GK]=0; GW_L[GK]=0
  GP_D+=("${BASH_REMATCH[3]}${BASH_REMATCH[4]}${BASH_REMATCH[5]}"); GP_X+=("${BASH_REMATCH[1]}"); GP_K+=("$GK")
  g_add r
}
g_psub() {   # a process substitution <( ) or >( ) at GI, its commands read as G's: one word (its id in GK), a run-time part
  local k=$GN sc=$GCUR sn=$CURN sw=$CURW sr=$GRS hb=$GHB
  GN=$((GN+1)); GI=$((GI+2)); GCUR=$GNC; GNC=$((GNC+1)); CURN=0; CURW=0; GRS=1; GHB=${#GP_D[@]}
  g_parse 1 || return 1
  GCUR=$sc; CURN=$sn; CURW=$sw; GRS=$sr; GHB=$hb
  case ${GS:GI:1} in ''|' '|$'\t'|$'\n'|';'|'&'|'|'|'<'|'>'|')') ;; *) GU='a process substitution glued to a word'; return 1 ;; esac
  GK=$k; GW_V[k]=$'\x01'; GW_R[k]='<()'; GW_E[k]=1; GW_Q[k]=0; GW_S[k]=0; GW_L[k]=1
}
g_body() {   # each pending heredoc's body, line by line, to its delimiter line (data: its program reads it on stdin)
  local j k d x l t b
  for ((j=0; j<${#GP_D[@]}; j++)); do
    d=${GP_D[j]}; x=${GP_X[j]}; k=${GP_K[j]}; b=""
    while :; do
      [ "$GI" -lt "$GL" ] || { GU='a heredoc with no end line'; return 1; }
      l=${GS:GI:4096}; [[ $l == *$'\n'* ]] || l=${GS:GI}; l=${l%%$'\n'*}; GI=$((GI+${#l}+1))
      t=$l; if [ "$x" = - ]; then while [[ $t == "$GTAB"* ]]; do t=${t#"$GTAB"}; done; fi
      [ "$t" != "$d" ] || break
      b+=$l$'\n'
    done
    GW_V[k]=$b; GW_R[k]+=$'\n'$b
  done
  GP_D=(); GP_X=(); GP_K=()
}
g_parse() {   # $1 1 inside $( ): the commands of G from GI to the end, or to the closing ); returns 1 when the text leaves G (GU names the form)
  local in=$1 c nx t d=0 op
  while [ "$GI" -lt "$GL" ]; do
    c=${GS:GI:1}; nx=${GS:GI+1:1}
    case $c in
      ' '|$'\t') GI=$((GI+1)); continue ;;
      $'\n') g_end; GI=$((GI+1))
             if [ "${#GP_D[@]}" != 0 ]; then
               { [ "$in" != 1 ] || [ "$GHB" = 0 ]; } || { GU='a heredoc across $( )'; return 1; }
               g_body || return 1
             fi
             continue ;;
      ';') g_end; GI=$((GI+1)); continue ;;
      '&') if [ "$nx" = '&' ]; then g_end; GI=$((GI+2)); continue; fi
           if [ "$nx" != '>' ]; then g_end; GI=$((GI+1)); continue; fi ;;
      '|') g_end; GI=$((GI+1)); case $nx in '|'|'&') GI=$((GI+1)) ;; esac; continue ;;   # | || and |&, a pipe of stdout and stderr
      '(') [ "$CURN" = 0 ] || { GU='('; return 1; }; d=$((d+1)); GI=$((GI+1)); continue ;;
      ')') if [ "$d" -gt 0 ]; then d=$((d-1)); g_end; GI=$((GI+1)); continue; fi
           if [ "$in" = 1 ]; then
             [ "${#GP_D[@]}" = "$GHB" ] || { GU='a heredoc across $( )'; return 1; }
             g_end; GI=$((GI+1)); return 0
           fi
           GU=')'; return 1 ;;
      '{') if [ "$CURN" = 0 ]; then case $nx in ' '|$'\t'|$'\n') GI=$((GI+1)); continue ;; esac; fi ;;
      '}') if [ "$CURN" = 0 ]; then case $nx in ''|' '|$'\t'|$'\n'|';'|'&'|'|'|')'|'<'|'>') GI=$((GI+1)); continue ;; esac; fi ;;
      '!') if [ "$CURN" = 0 ]; then case $nx in ' '|$'\t') GI=$((GI+1)); continue ;; esac; fi ;;
      '#') if [ "$GI" = 0 ]; then t=x; else t=${GS:GI-1:1}; fi
           case $t in x|' '|$'\t'|$'\n') t=${GS:GI:4096}; [[ $t == *$'\n'* ]] || t=${GS:GI}; t=${t%%$'\n'*}; GI=$((GI+${#t})); continue ;; esac
           GU='#'; return 1 ;;
      '\') if [ "$nx" = $'\n' ]; then GI=$((GI+2)); continue; fi ;;
    esac
    if [ "$nx" = '(' ] && { [ "$c" = '<' ] || [ "$c" = '>' ]; }; then g_psub || return 1; g_add w; GRS=0; continue; fi
    t=${GS:GI:48}
    if [[ $t =~ $RE_GRD ]]; then
      op=${BASH_REMATCH[2]}
      if [ "${BASH_REMATCH[1]}" = '&' ] && [ "$op" != '>' ] && [ "$op" != '>>' ]; then GU='&<'; return 1; fi
      GI=$((GI+${#BASH_REMATCH[0]}))
      if [ "$op" = '<<' ]; then g_hd || return 1; continue; fi
      [ "${GS:GI:1}" != '(' ] || { GU='<( )'; return 1; }
      while :; do case ${GS:GI:1} in ' '|$'\t') GI=$((GI+1)) ;; *) break ;; esac; done
      case ${GS:GI:2} in '<('|'>(') g_psub || return 1; g_add r; continue ;; esac
      case ${GS:GI:1} in ''|$'\n'|';'|'&'|'|'|'<'|'>'|'('|')'|'#') GU='a redirection with no target'; return 1 ;; esac
      g_word 0 || return 1; g_add r; continue
    fi
    if [ "$in" = 1 ] || [ "$d" -gt 0 ]; then g_word 1 || return 1; else g_word 0 || return 1; fi
    if [ "$CURW" = 0 ] && [[ ${GW_R[GK]} =~ $RE_GAS ]]; then g_add a; continue; fi
    if [ "$GRS" = 1 ]; then
      [ "${GW_R[GK]}" != case ] || { GU='case'; return 1; }
      [[ $LIT_RES == *" ${GW_R[GK]} "* ]] || GRS=0
    fi
    g_add w
  done
  [ "$in" != 1 ] || { GU='an unclosed $( )'; return 1; }
  [ "$d" = 0 ] || { GU='an unclosed ( )'; return 1; }
  [ "${#GP_D[@]}" = 0 ] || { GU='a heredoc with no end line'; return 1; }
  g_end
}
lit_code() {   # $1 the interpreter's name; $2 the index in P after it. 0 when its words name a script file literally (in lit_g's scope)
  local j=$2 n=${#P[@]} t w
  case " deno bun irb jshell jrunscript mshta " in *" $1 "*) return 1 ;; esac
  if [ "$j" -lt "$n" ] && [ $((j+1)) = "$n" ]; then
    t=${GW_V[P[j]]}
    case $1:$t in python*:--version|py:--version|pypy:--version|python*:-V|py:-V|pypy:-V|node*:--version|perl:--version|ruby:--version|php:--version) return 0 ;; esac
  fi
  case $1 in
    python|pythonw|py|pypy)
      while [ "$j" -lt "$n" ]; do
        w=${P[j]}; t=${GW_V[w]}
        [ "${GW_E[w]}" = 0 ] || return 1
        case $t in
          -I|-E|-s|-S|-B|-u|-q|-O|-OO) j=$((j+1)) ;;
          -X|-W) [ $((j+1)) -lt "$n" ] || return 1; w=${P[j+1]}; [ "${GW_E[w]}" = 0 ] || return 1; [[ ${GW_V[w]} != -* ]] || return 1; j=$((j+2)) ;;
          -[23]|-[23].[0-9]|-[23].[0-9][0-9]) [ "$1" = py ] || return 1; j=$((j+1)) ;;
          -m) [ $((j+1)) -lt "$n" ] || return 1; case ${GW_V[P[j+1]]} in py_compile|json.tool) return 0 ;; esac; return 1 ;;
          *) break ;;
        esac
      done ;;
  esac
  [ "$j" -lt "$n" ] || return 1
  w=${P[j]}; t=${GW_V[w]}
  [ "${GW_L[w]}" = 0 ] || return 1   # a script word that starts with a run-time part can hold -c
  case $t in -*|$'\x01'*|/dev/*|/proc/*|*[\<\>\|\;\&]*) return 1 ;; esac
  return 0
}
# ── E0d-closeout-28 R-ROUTE (findings #339 and #125; the lead's rulings R28-0, R28-1, R28-6 and R28-8): a literal write to a protected
#    route is read by its route, for every actor, on G's words (lit_g's P and GW_V; no second parser). A gh api, curl, wget, httpie or
#    xh command whose own words name the merge route, a rulesets route or a branch-protection route (branches/<one or more
#    segments>/protection; any word, a value among them; percent escapes decoded, a backslash read as a slash, // and /./ squeezed,
#    /seg/../ resolved, a run-time part read as one digit) runs only as a plain read: every option word is in that client's own tables
#    (DCN_, DCV_, DCD_: E0d-closeout-19) and is no data, field, form, upload or config option, and a method option's value is GET or
#    HEAD. Nothing neutralises a write option (-G beside -d, a later -X GET) and no word is skipped as a value slot (finding #339's
#    forms), so the reading of literal words is closed: a form this reader cannot read as a GET fails closed, a read among them (an
#    option the tables do not hold, httpie or xh with any word beyond <client> GET|HEAD <one word>); each such read is a recorded cost
#    (HARNESS.md section 5). A review, comment, label or status route binds a helper only (rule 6). It only refuses, and it decides
#    nothing when no word names such a route, so the reads the agents use stay allowed (gh pr view and checks, gh api GET with its read
#    options, curl GET with -s -S -I -o -w -H; merge-guard rows C01, C02, C12, C28 and C32). Not read (HARNESS.md section 5): an
#    option word that is a run-time part (curl $x <route>: the main session's, rows E0dc28 N05 to N07), a route that only a run-time
#    part, a config file, a script, ~/.curlrc or wget -i holds, a method-override header, graphql, an interpreter's own client.
MSG_ROUTE="BLOCKED (E0d-closeout-28 R-ROUTE, findings #339 and #125): a gh api, curl, wget, httpie or xh command whose own words name the merge route (pulls/<n>/merge, /merges), a rulesets route or a branch-protection route runs only as a plain read, for every actor: each option from that client's own read tables, the method GET or HEAD, and no data, field, form, upload or config option (httpie and xh: only GET or HEAD and the URL). A merge runs only as 'bash scripts/gh-write.sh bash scripts/merge-preflight.sh <pr> <sha>', then 'bash scripts/gh-write.sh gh pr merge <n> --merge --match-head-commit <40-hex>'. The protect-main ruleset is the wall behind every merge, so no agent session writes it by such a command; the owner changes it in his own shell (policy 119). A read stays allowed: gh api -X GET repos/<owner>/<repo>/pulls/<n>/merge, gh api -X GET repos/<owner>/<repo>/rulesets/<id>, curl -s <url>. If a field's text or a file path only names such a route, put the text in a file whose path does not."
rr_get() { case ${1,,} in get|head) return 0 ;; esac; return 1; }
rr_route() {   # $1 a word's value; sets RR_K: merge, ruleset, a rule-6 route or ""
  local p=${1,,} s=/ q=0
  p=${p//"$BS"/$s}; p=${p//%00/_}; p=${p//$'\x01'/0}   # a run-time part reads as one digit: pulls/$N/merge is the merge route
  [[ $p != *%* ]] || { printf -v p '%b' "${p//%/\\x}"; p=${p,,}; }
  while [[ $p == *"$s$s"* ]]; do p=${p//"$s$s"/$s}; done
  while [[ $p == *"$s.$s"* ]]; do p=${p//"$s.$s"/$s}; done
  p=$s$p
  while [ "$q" -lt 200 ] && [[ $p =~ /([^/.][^/]*|[.][^/.][^/]*|[.][.][^/]+)/[.][.](/|$) ]]; do p=${p/"${BASH_REMATCH[0]}"/$s}; q=$((q+1)); done
  route_kind "$p"; RR_K=$ROUTE
  [ "$q" -lt 200 ] || RR_K=merge   # more dot segments than this reader resolves: read as the merge route
  [ "$RR_K" = merge ] || ! [[ $p =~ (^|/)rulesets([/?#]|$) || $p =~ branches/.+/protection ]] || RR_K=ruleset   # R28-6: a branch name may hold a slash (release/1, feature%2Fx)
}
rr_read() {   # in lit_g's scope (P n hp, G's words): $1 api or an HTTP client's name, $2 the index in P after the program word. Refuses or returns 0
  local cl=$1 j i w o c v nx k="" tab="" nt="" wl="" ok=1
  for ((j=$2; j<n; j++)); do   # the route: every word after the program word, a value among them
    rr_route "${GW_V[P[j]]}"
    case $RR_K in merge) k=merge; break ;; ruleset) k=ruleset ;; ?*) [ -n "$k" ] || k=$RR_K ;; esac
  done
  if [ "$hp" = 1 ]; then   # E0dc33-write: a helper's gh api command, and its HTTP client's on a route this reader knows or to a github.com address, hold literal words only (a run-time part can carry a method or a field)
    v=$k; [ "$cl" = api ] && v=api
    for ((j=$2; j<n; j++)); do [[ ${GW_V[P[j]],,} == *github.com* ]] && v=${v:-host}; done
    if [ -n "$v" ]; then for ((j=$2; j<n; j++)); do [ "${GW_E[P[j]]}" = 0 ] && continue; case $k in merge|ruleset) deny "$MSG_ROUTE" ;; *) deny "$MSG_RULE6" ;; esac; done; fi
  fi
  case $k in "") return 0 ;; merge|ruleset) ;; *) [ "$hp" = 1 ] || return 0 ;; esac   # a rule-6 route binds a helper only
  case $cl in
    api)  nt=$DCN_API;  tab=$DCN_API$DCV_API$DCD_API;       wl=" -F --field -f --raw-field --input " ;;
    curl) nt=$DCN_CURL; tab=$DCN_CURL$DCV_CURL$DCD_CURL;    wl="$DCV_BODY -K --config --variable -T --upload-file " ;;
    wget) nt=$DCN_WGET; tab="$DCN_WGET$DCV_WGET --method "; wl=" --post-data --post-file " ;;
  esac
  if [ -z "$tab" ]; then   # httpie and xh: no table, so only <client> GET|HEAD <one word>
    { [ $((n-$2)) = 2 ] && rr_get "${GW_V[P[$2]]}" && [[ ${GW_V[P[$2+1]]} != -* ]]; } || ok=0
  else
    for ((j=$2; j<n; j++)); do   # a plain read: every option word, wherever it stands
      w=${GW_V[P[j]]}; nx=""; [ $((j+1)) -ge "$n" ] || nx=${GW_V[P[j+1]]}
      [[ $w == -?* && $w != -- ]] || continue
      if [[ $w == --* ]]; then
        o=${w%%=*}
        { [[ $tab == *" $o "* ]] && [[ $wl != *" $o "* ]]; } || { ok=0; break; }
        if [[ $w == *=* ]]; then [ "$cl" != curl ] || { ok=0; break; }; nx=${w#*=}; fi   # curl has no --name=value form
        case $o in --request|--method) rr_get "$nx" || { ok=0; break; } ;; esac
      else
        for ((i=1; i<${#w}; i++)); do   # a cluster of short options, letter by letter, to the first one that takes a value
          c=-${w:i:1}
          { [[ $tab == *" $c "* ]] && [[ $wl != *" $c "* ]]; } || { ok=0; break 2; }
          if [ "$c" = -X ]; then v=${w:i+1}; v=${v#=}; [ -n "$v" ] || v=$nx; rr_get "$v" || ok=0; break; fi
          [[ $nt == *" $c "* ]] || break
        done
        [ "$ok" = 1 ] || break
      fi
    done
  fi
  [ "$ok" = 0 ] || return 0
  case $k in merge|ruleset) deny "$MSG_ROUTE" ;; *) deny "$MSG_RULE6" ;; esac   # E0dc28-route
}
lit_g() {   # R-LIT: $1 the text, $2 1 for a helper, $3 the depth. Refuses (deny) or returns 0
  local LC_ALL=C hp=$2 dp=$3 WRE i j k m c n b t w w0 fw data=1 anyx xr pos a1 a2 sub bad nm LB LV LGT GG=1   # fix round 3 (F5): G reads a glob byte in every text
  local -a CW=() P=() INNER=() A=()
  local -A ISP=() INN=() XR=() NAMES=() POS=() SQX=()
  if [ "$hp" = 1 ]; then WRE=$LIT_WRE_S; else WRE=$LIT_WRE_M; fi
  if [ "$dp" = 0 ]; then   # code read from a shell's -c, eval or trap of a watched text is read whether or not it names one
    lit_w "$1" || lit_ws "$1" || return 0   # E0dc28-sub: a text that names git's subcommand binary is read too
    { [[ $1 =~ $RE_MK_LEDGER ]] || [[ $1 =~ $RE_MK_SLOT ]] || [[ $1 =~ $RE_LIT_LEDGER ]]; } && return 0
  fi
  GS=$1; GL=${#1}; GI=0; GU=""; GN=0; GCUR=0; GNC=1; CURN=0; CURW=0; GRS=1; GHB=0
  GW_V=(); GW_R=(); GW_E=(); GW_Q=(); GW_G=(); GW_S=(); GW_L=(); GW_C=(); GW_K=(); GW_P=(); GP_D=(); GP_X=(); GP_K=()
  g_parse 0 || deny "$MSG_LITU"   # E0dc26-g: a watched command outside G
  for ((i=0; i<GN; i++)); do [ "${GW_K[i]}" != w ] || CW[GW_C[i]]+=" $i"; done
  for c in "${!CW[@]}"; do   # each simple command: its program word, the line's data flag, a runner's words, find's -exec, code as text
    read -ra P <<<"${CW[c]}"; n=${#P[@]}; k=0
    while [ "$k" -lt "$n" ] && [ "${GW_Q[P[k]]}" = 0 ] && [ "${GW_E[P[k]]}" = 0 ] && [[ $LIT_RES == *" ${GW_V[P[k]]} "* ]]; do k=$((k+1)); done
    [ "$k" -lt "$n" ] || continue
    w0=${P[k]}
    [ "${GW_E[w0]}" = 0 ] || deny "$MSG_LITU"   # E0dc26-g: a program word built at run time, in a watched command
    ISP[$w0]=1
    for ((j=k+1; j<n; j++)); do
      case ${GW_V[P[j]]} in -exec|-execdir|-ok|-okdir) [ $((j+1)) -ge "$n" ] || { [ "${GW_E[P[j+1]]}" = 0 ] || deny "$MSG_LITU"; ISP[${P[j+1]}]=1; XR[${P[j+1]}]=1; } ;; esac
    done
    for ((j=k; j<n; j++)); do   # code as text: a shell's -c (its later words are positional), eval, trap
      w=${P[j]}; [ "${GW_E[w]}" = 0 ] && [ "${GW_Q[w]}" = 0 ] || continue
      lit_base "${GW_V[w]}"
      case $LB in
        eval) t=""
              for ((m=j+1; m<n; m++)); do { [ "${GW_E[P[m]]}" = 0 ] && [ "$dp" -lt 3 ]; } || deny "$MSG_LITU"; INN[${P[m]}]=1; t+="${GW_V[P[m]]} "; done
              INNER+=("$t"); break ;;
        trap) m=$((j+1)); [ "$m" -ge "$n" ] || [ "${GW_V[P[m]]}" != -- ] || m=$((m+1))
              if [ "$m" -lt "$n" ]; then { [ "${GW_E[P[m]]}" = 0 ] && [ "$dp" -lt 3 ]; } || deny "$MSG_LITU"; INN[${P[m]}]=1; INNER+=("${GW_V[P[m]]}"); fi
              break ;;
      esac
      [[ $LIT_SHC == *" $LB "* ]] || continue
      for ((m=j+1; m<n; m++)); do
        t=${GW_V[P[m]]}
        case $t in -o|+o|-O|+O|--rcfile|--init-file) m=$((m+1)); continue ;; esac
        [ "${GW_E[P[m]]}" = 0 ] && [[ $t == [-+]* ]] || break
        if [[ $t == -* && $t != --* && $t == *c* ]]; then   # -c, or c in a cluster of short options (-lc, -ec)
          for ((m=m+1; m<n; m++)); do [ "${GW_E[P[m]]}" = 0 ] && [[ ${GW_V[P[m]]} == [-+]* ]] || break; done
          if [ "$m" -lt "$n" ]; then
            { [ "${GW_E[P[m]]}" = 0 ] && [ "$dp" -lt 3 ]; } || deny "$MSG_LITU"   # E0dc26-g: a shell's code built at run time
            INN[${P[m]}]=1; INNER+=("${GW_V[P[m]]}")
            for ((m=m+1; m<n; m++)); do POS[${P[m]}]=1; done
          fi
          break
        fi
      done
    done
    if [ "${GW_Q[w0]}" = 1 ]; then data=0; continue; fi
    lit_base "${GW_V[w0]}"
    if [ "$LB" = command ] && [ $((k+1)) -lt "$n" ] && [[ ${GW_V[P[k+1]]} == -[vV] ]]; then NAMES[$c]=1; continue; fi
    [ "$LB" != which ] && [ "$LB" != type ] || NAMES[$c]=1
    [[ $LIT_DATA == *" $LB "* || $LIT_CLI == *" $LV "* ]] || { [ "$LB" = find ] && [[ " ${GW_V[*]} " != *" -exec"[\ d]* && " ${GW_V[*]} " != *" -ok"[\ d]* ]]; } || data=0   # fix round 3 (F5): a find with no -exec is data
    if [ "$LV" = git ]; then SQX[$c]=1   # git and gh (gh api aside) can hand a quoted word to a shell: rebase -x, -c alias, alias set
    elif [ "$LV" = gh ]; then
      for ((j=k+1; j<n; j++)); do case ${GW_V[P[j]]} in -R|--repo|--hostname) j=$((j+1)) ;; -*) ;; api) break ;; *) SQX[$c]=1; break ;; esac; done
    fi
    if [[ $LIT_RUN == *" $LB "* ]]; then   # every word after a runner may be its program; one built at run time before a watched name is refused
      fw=0
      for ((j=k+1; j<n; j++)); do
        w=${P[j]}; ISP[$w]=1; case $LB in xargs|parallel) XR[$w]=1 ;; esac
        [ "$fw" = 0 ] || continue
        if [ "${GW_E[w]}" = 0 ]; then lit_w "${GW_R[w]}" && fw=1
        elif ! [[ ${GW_R[w]} =~ $RE_GAS ]]; then deny "$MSG_LITU"   # E0dc26-g: a runner's program built at run time
        fi
      done
    fi
  done
  for i in "${!ISP[@]}"; do [ "${GW_G[i]}" = 0 ] || deny "$MSG_LITU"; done   # fix round 1: a glob in a word that can become a program
  for ((i=0; i<GN; i++)); do   # placement: each word naming a watched program
    [ -z "${INN[$i]:-}" ] || continue
    if ! lit_w "${GW_R[i]}"; then   # E0dc28-sub (R28-7): a word that names git's subcommand binary, and no program watched above, is placed by a copy of the rules below for a word that names git. These lines only refuse, or mark the word for the reads
      lit_ws "${GW_R[i]}" || continue
      [ -z "${POS[$i]:-}" ] || deny "$MSG_LITU"
      lit_base "${GW_V[i]}"
      if [ -n "${ISP[$i]:-}" ]; then { [[ ${GW_R[i]} != *[!$GSAFE]* ]] && [[ $LB =~ $RE_GSUB ]]; } || deny "$MSG_LITU"; continue; fi
      if [ "$data" = 1 ]; then [ "${GW_S[i]}" = 0 ] || [ "${GW_K[i]}" = r ] || [ -z "${SQX[${GW_C[i]}]:-}" ] || deny "$MSG_LITU"; continue; fi
      { [ "${GW_K[i]}" = w ] && [[ ${GW_R[i]} != *[!$GSAFE]* ]]; } || deny "$MSG_LITU"
      [ -z "${NAMES[${GW_C[i]}]:-}" ] || continue
      [[ $LB =~ $RE_GSUB ]] || deny "$MSG_LITU"
      ISP[$i]=1; continue
    fi
    [ -z "${POS[$i]:-}" ] || deny "$MSG_LITU"   # E0dc26-g: a watched name handed to a shell's -c code
    if [ -n "${ISP[$i]:-}" ]; then
      [[ ${GW_R[i]} != *[!$GSAFE]* ]] || deny "$MSG_LITU"   # E0dc26-g: a watched program word that is not plain
      lit_base "${GW_V[i]}"
      [[ $LIT_CLI == *" $LV "* ]] || { [ "$hp" = 1 ] && [[ $CODE_INT == *" $LB "* || $CODE_INT == *" $LV "* ]]; } || deny "$MSG_LITU"   # E0dc26-g: a watched name glued into a runner's option (env -Sgh)
      continue
    fi
    if [ "$data" = 1 ]; then [ "${GW_S[i]}" = 0 ] || [ "${GW_K[i]}" = r ] || [ -z "${SQX[${GW_C[i]}]:-}" ] || deny "$MSG_LITU"; continue; fi
    if [ "${GW_K[i]}" = w ] && [[ ${GW_R[i]} != *[!$GSAFE]* ]]; then
      [ -z "${NAMES[${GW_C[i]}]:-}" ] || continue
      lit_base "${GW_V[i]}"
      if [[ $LIT_CLI == *" $LV "* ]] || { [ "$hp" = 1 ] && [[ $CODE_INT == *" $LB "* || $CODE_INT == *" $LV "* ]]; }; then ISP[$i]=1; continue; fi
    fi
    deny "$MSG_LITU"   # E0dc26-g: a watched name the guard cannot place
  done
  for i in "${!ISP[@]}"; do   # reads, on G's exact words
    [ "${GW_E[i]}" = 0 ] && [ "${GW_Q[i]}" = 0 ] && [ "${GW_K[i]}" = w ] || continue
    lit_base "${GW_V[i]}"; b=$LB; [[ $LIT_CLI != *" $LV "* ]] || b=$LV; [[ ! $LB =~ $RE_GSUB ]] || b=git   # E0dc28-sub: git's subcommand binary is read as git
    case " $b " in " gh "|" git "|" curl "|" wget "|" http "|" https "|" xh ") ;; *) [ "$hp" = 1 ] || continue ;; esac
    c=${GW_C[i]}; read -ra P <<<"${CW[c]}"; n=${#P[@]}; pos=0; anyx=0
    for ((j=0; j<n; j++)); do [ "${P[j]}" != "$i" ] || pos=$j; [ "${GW_E[P[j]]}" = 0 ] || anyx=1; done
    xr=0; [ -z "${XR[$i]:-}" ] || xr=1
    case $b in
      gh)
        A=(); j=$((pos+1))
        while [ "$j" -lt "$n" ] && [ "${#A[@]}" -lt 2 ]; do
          case ${GW_V[P[j]]} in -R|--repo|--hostname) j=$((j+2)); continue ;; -*) j=$((j+1)); continue ;; esac
          A+=("${P[j]}"); j=$((j+1))
        done
        a1=""; a2=""; [ "${#A[@]}" -lt 1 ] || a1=${GW_V[A[0]],,}; [ "${#A[@]}" -lt 2 ] || a2=${GW_V[A[1]],,}
        # gh api: its method, route and fields are api_walk's (E0d-closeout-19, #129), which passes a read on purpose
        if [ "$a1" = api ] && [ "${GW_E[A[0]]}" = 0 ]; then [ "$xr" = 0 ] || deny "$MSG_LIT"; rr_read api $((pos+1)); continue; fi   # E0dc26-lit, E0dc28-route
        bad=1; [ "${#A[@]}" = 2 ] && [ "${GW_E[A[0]]}" = 0 ] && [ "${GW_E[A[1]]}" = 0 ] && [[ $LIT_GH == *" $a1:$a2 "* ]] && bad=0
        { [ "$bad" = 1 ] && { [ "$xr" = 1 ] || [ "$anyx" = 1 ]; }; } && deny "$MSG_LIT"   # E0dc26-lit
        ;;
      git)
        sub=""; bad=0; anyx=0; j=$((pos+1))
        [[ ! $LB =~ $RE_GSUB ]] || { ver_strip "${LB#git-}"; sub=$VS; j=$n; for ((m=pos+1; m<n; m++)); do [ "${GW_E[P[m]]}" = 0 ] || anyx=1; done; }   # E0dc28-sub: the binary's own name holds the subcommand
        while [ "$j" -lt "$n" ]; do
          case ${GW_V[P[j]]} in
            -C|--git-dir|--work-tree) j=$((j+2)); continue ;;   # a directory chosen at run time changes no subcommand
            -c|--namespace|--super-prefix|--config-env|--exec-path) [ $((j+1)) -ge "$n" ] || [ "${GW_E[P[j+1]]}" = 0 ] || bad=1; j=$((j+2)); continue ;;
          esac
          [ "${GW_E[P[j]]}" = 0 ] || { bad=1; break; }
          case ${GW_V[P[j]]} in -*) j=$((j+1)); continue ;; esac
          sub=${GW_V[P[j]],,}; break
        done
        for ((m=j+1; m<n; m++)); do [ "${GW_E[P[m]]}" = 0 ] || anyx=1; done
        { [ "$bad" = 0 ] && [ -n "$sub" ] && [[ $LIT_GIT == *" $sub "* ]]; } && continue
        { [ "$bad" = 0 ] && [ "$anyx" = 0 ] && [ "$xr" = 0 ]; } || deny "$MSG_LIT"   # E0dc26-lit
        ;;
      curl|wget|http|https|xh)   # their method, route and a run-time URL are http_walk's; R-LIT adds a word fed in and curl's URL glob
        [ "$xr" = 0 ] || deny "$MSG_LIT"   # E0dc26-lit
        rr_read "$b" $((pos+1))   # E0dc28-route
        if [ "$b" = curl ]; then
          bad=0
          for ((j=pos+1; j<n; j++)); do
            case ${GW_V[P[j]]} in -g|--globoff) bad=0; break ;; *://*|*api.github.com*|/repos/*) case ${GW_V[P[j]]} in *[[{]*) bad=1 ;; esac ;; esac
          done
          [ "$bad" = 0 ] || deny "$MSG_LIT"   # E0dc26-lit: curl's URL glob (#329)
        fi ;;
      *)
        nm=""; [[ $CODE_INT != *" $LB "* ]] || nm=$LB; [ -n "$nm" ] || [[ $CODE_INT != *" $LV "* ]] || nm=$LV
        [ -n "$nm" ] || continue
        [ -z "${NAMES[$c]:-}" ] || continue
        lit_code "$nm" $((pos+1)) || deny "$MSG_CODE"   # E0dc26-code
        ;;
    esac
  done
  lit_gt; lit_walk "$LGT"   # E0dc26-one: main's walks on G's words (one reader, revision 5), before the code as text resets G's arrays
  for t in "${INNER[@]}"; do lit_g "$t" "$hp" $((dp+1)); done   # code as text, read on its own
  return 0
}
# E0dc37 fix round 3: a heredoc reader is not a safe authority for hiding
# command lines. Read each physical line as a command too. This is a refusal
# pass only; it never grants a command that an earlier reading refused.
e0dc37_all_lines() {
  local line cmd QA_STRIPPED QA_MARKED QA_WORDMARKED QA_BODY QA_LIVE QA_OPEN QA_UHD QA_DATA HW_INPUT
  local R2=1 GH_MERGE=0 work="" nseg=0 seg="" w="" h=0 i=0 b="" bw=0 gp=0 skel="" NT=0 sep
  local -a T=() raw=()
  while IFS= read -r line; do
    cmd=$line
    qa_scan "$line"
    QA_DATA=0; HW_INPUT=$QA_STRIPPED; GH_MERGE=0
    if subagent; then
      case $line in *'>'*|*cp*|*mv*|*ln*|*install*|*tee*)
        case $line in *['$`*?[{']*) e0dc37_wdyn "$line" && deny_plain "$E37_M" ;; esac ;;
      esac
      # The line pass targets Claude and remote program words, not every
      # dynamic program name in a quoted body (merge-guard rows mr1 and M24).
      case ${line,,} in *claude*|*aude*) dyn_subagent_check ;; esac
      harness_bash_check
      hw_words
      [ "$agent_type" = lead-ops ] || { e0dc37_ssh && deny_plain "$E37_SM"; }
    fi
    main_walk "$line"
    [ "$GH_MERGE" = 0 ] || deny "$MSG_MERGESHAPE"
  done <<<"$1"
}
case $cmd in *$'\n'*) e0dc37_all_lines "$cmd" ;; esac
if subagent; then lit_g "$cmd" 1 0; else lit_g "$cmd" 0 0; fi
exit 0
