#!/usr/bin/env bash
# Rebuild a reviewed PR on main (git, gh and Python 3 stdlib only).
# REBUILD_COAUTHOR='Name <email>' bash scripts/rebuild-on-main.sh <pr> [--reviewed <40-char-sha>]
# bash scripts/rebuild-on-main.sh <original-reviewed-pr> --verify <new-sha> --reviewed <40-char-sha>
# Build requires a clean checkout; verify uses fetched objects without changing refs.
# Review must cover the original head printed in the rebuilt commit. Never pushes.
# Needs git >= 2.39: V6 calls `git patch-id --verbatim`, which older git rejects (the script then stops).
set -euo pipefail
python3 - "$@" <<'PY'
import argparse
import collections
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


def run(*args, data=None):
    return subprocess.check_output(args, input=data)


def git(*args, data=None):
    return run('git', '--literal-pathspecs', *args, data=data)


def text(value):
    return value.decode('utf-8', 'surrogateescape')


def refuse(reason, code=3):
    print(reason, file=sys.stderr)
    sys.exit(code)


def paths(a, b):
    return set(filter(None, git('diff', '--no-color', '--no-ext-diff', '--no-textconv',
                               '--no-renames', '--name-only', '-z', a, b).split(b'\0')))


def entry(sha, path):
    # ls-tree includes both the object id and its executable/symlink mode.
    found = git('ls-tree', '-z', sha, '--', text(path))
    return b'' if found.startswith(b'040000 tree ') else found


def lines(sha, path):
    parts = git('show', sha + ':' + path).split(b'\n')
    return [line + b'\n' for line in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def additions(a, b, path):
    stat = git('diff', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames',
               '--numstat', a, b, '--', path)
    added = 0
    for row in filter(None, stat.split(b'\n')):
        counts = row.split(b'\t')
        if counts[1] != b'0' or not counts[0].isdigit():
            raise ValueError(path + ': deletions or binary records')
        added += int(counts[0])
    patch = git('diff', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames',
                '--unified=0', a, b, '--', path)
    groups = []
    for line in patch.split(b'\n'):
        match = re.match(rb'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', line)
        if match:
            groups.append((int(match[1]), int(match[3]) - 1, []))
        elif groups and line.startswith(b'+'):
            groups[-1][2].append(line[1:] + b'\n')
        elif line.startswith(b'\\ No newline'):
            raise ValueError(path + ': records must end with a newline')
    if sum(len(block) for _, _, block in groups) != added:
        raise ValueError(path + ': parsed added-line count differs from numstat')
    return groups


def trailers(sha):
    body = git('show', '--no-color', '-s', '--format=%B', sha)
    parsed = git('interpret-trailers', '--parse', data=body)
    result = []
    for line in text(parsed).splitlines():
        key, value = line.split(':', 1)
        result.append((key.lower(), value.strip()))
    return result


def patch_id(a, b):
    # The hub's pathspec exclusions must not inherit git()'s literal-pathspecs flag.
    patch = run('git', 'diff', '--no-color', '--no-ext-diff', '--no-textconv',
                '--binary', a, b, '--', '.', ':!LAB-LOG.md', ':!PHASES.md')
    # --verbatim keeps whitespace in the id: --stable would carry a review across an indent-only change.
    result = git('patch-id', '--verbatim', data=patch).split()
    return text(result[0]) if result else '(empty)'


def verify(new, main, head, base, changed, phase, authors):
    print('new head: ' + new)
    checks = []
    checks.append((paths(main, new) == changed, 'net path set differs'))
    checks.append((all(entry(new, p) == entry(head, p) for p in changed - RECORDS),
                   'non-records blob or mode differs'))
    try:
        for p in RECORDS:
            if entry(new, p).split(b' ', 1)[0] != entry(main, p).split(b' ', 1)[0]:
                raise ValueError(text(p) + ': records-file mode differs from origin/main')
            expected = collections.Counter(line for _, _, block in additions(base, head, text(p)) for line in block)
            actual = collections.Counter(line for _, _, block in additions(main, new, text(p)) for line in block)
            if actual != expected:
                raise ValueError('added records lines differ')
        checks.append((True, ''))
    except ValueError as error:
        checks.append((False, str(error)))
    parents = git('rev-list', '--parents', '-n', '1', new).split()[1:]
    checks.append((parents == [main.encode()] and git('rev-list', '--count', main + '..' + new).strip() == b'1',
                   'expected one commit with origin/main as sole parent'))
    parsed = trailers(new)
    ancestor = subprocess.run(['git', 'merge-base', '--is-ancestor', new, head], check=False).returncode
    if ancestor not in (0, 1):
        raise ValueError('cannot establish rebuilt commit ancestry')
    body = text(git('show', '--no-color', '-s', '--format=%B', new))
    provenance = re.findall(r'\breviewed head ([0-9a-f]{40}) of #([1-9][0-9]*)\.', body)
    checks.append(([v for k, v in parsed if k == 'phase'] == [phase]
                   and set(authors) <= {v for k, v in parsed if k == 'co-authored-by'}
                   and ancestor == 1 and provenance == [(head, pr)],
                   'Phase, Co-Authored-By or reviewed-head provenance differs; use the original reviewed PR'))
    non_records = changed - RECORDS
    if non_records:
        reviewed_id = patch_id(base, head)
        new_id = patch_id(new + '^', new) if parents else '(no parent)'
        conflict = bool((changed & paths(base, main)) - RECORDS)
        empty = '(empty)' in (reviewed_id, new_id)
        checks.append((not conflict and not empty and reviewed_id == new_id,
                       'content conflict' if conflict else
                       'empty patch-id for non-records paths' if empty else 'non-records patch-id differs'))
    else:
        checks.append((True, ''))
    for i, (ok, reason) in enumerate(checks, 1):
        if i == 6 and not non_records:
            print('V6 skipped: no non-records paths (V1 covers)')
            continue
        detail = ' reviewed patch-id: ' + reviewed_id + ' new patch-id: ' + new_id if i == 6 else ''
        print('V%d %s%s' % (i, 'ok' if ok else 'FAIL ' + reason, detail))
    ok = all(ok for ok, _ in checks)
    print('rebuild-verify: ' + ('PASS' if ok else 'FAIL'))
    return 0 if ok else 1


RECORDS = {b'LAB-LOG.md', b'PHASES.md'}
try:
    parser = argparse.ArgumentParser(prog='rebuild-on-main.sh', allow_abbrev=False)
    parser.add_argument('pr')
    parser.add_argument('--verify', metavar='new-sha')
    parser.add_argument('--reviewed', metavar='40-char-sha')
    args = parser.parse_args()
    pr = args.pr
    verifying = args.verify is not None
    if not re.fullmatch(r'[1-9][0-9]*', pr):
        parser.error('pr must be a positive integer')
    if verifying and args.reviewed is None:
        parser.error('--reviewed is required in verify mode')
    if args.reviewed is not None and not re.fullmatch(r'[0-9a-f]{40}', args.reviewed):
        parser.error('--reviewed must be a 40-character SHA')
    coauthor = os.environ.get('REBUILD_COAUTHOR', '')
    if not verifying and (not coauthor.strip() or '\n' in coauthor or '\r' in coauthor):
        refuse('REBUILD_COAUTHOR is required and must be one line', 2)
    os.chdir(text(git('rev-parse', '--show-toplevel')).strip())
    if not verifying and git('status', '--porcelain', '--untracked-files=all'):
        refuse('build requires a clean checkout', 2)
    info = json.loads(run('gh', 'pr', 'view', pr, '--json', 'headRefOid,headRefName'))
    head = info['headRefOid']
    if not re.fullmatch(r'[0-9a-f]{40}', head):
        refuse('invalid PR head SHA', 2)
    reviewed_head = args.reviewed if args.reviewed is not None else head
    print('PR head: ' + head)
    print('reviewed head: ' + reviewed_head)
    if head != reviewed_head:
        refuse('the PR head is not the reviewed head', 3)
    if not verifying:
        git('fetch', 'origin')
        git('fetch', 'origin', 'pull/' + pr + '/head')
        if text(git('rev-parse', 'FETCH_HEAD')).strip() != head:
            refuse('PR head moved during fetch; retry', 2)
    main = text(git('rev-parse', 'origin/main')).strip()
    base = text(git('merge-base', main, head)).strip()
    changed = paths(base, head)
    phases, authors = [], []
    subject = None
    for commit in text(git('rev-list', '--reverse', base + '..' + head)).splitlines():
        if not verifying and subject is None:
            subject = text(git('show', '-s', '--format=%s', commit)).rstrip('\n')
            if not subject:
                refuse('first reviewed commit has an empty subject')
        for key, value in trailers(commit):
            if key == 'phase' and value not in phases:
                phases.append(value)
            if key == 'co-authored-by' and value not in authors:
                authors.append(value)
    if len(phases) != 1 or not phases[0]:
        refuse('expected one distinct Phase: value', 1 if verifying else 3)
    if verifying:
        new = text(git('rev-parse', '--verify', '--end-of-options', args.verify + '^{commit}')).strip()
        sys.exit(verify(new, main, head, base, changed, phases[0], authors))
    if (changed & paths(base, main)) - RECORDS:
        refuse('content conflict: needs a fix round, not a rebuild')

    # Prepare all record edits before creating a branch or changing the index.
    replacements = {}
    for path in sorted(RECORDS & changed):
        name = text(path)
        for sha in (base, head, main):
            if not entry(sha, path).startswith(b'100644 blob '):
                refuse(name + ': expected an existing regular records file')
        groups = additions(base, head, name)
        old, reviewed, current = lines(base, name), lines(head, name), lines(main, name)
        if name == 'LAB-LOG.md':
            anchors = [i for i, line in enumerate(reviewed) if line.rstrip(b'\r\n') == b'# Ledger']
            if len(groups) != 1 or len(anchors) != 1:
                refuse('LAB-LOG.md additions must be one contiguous block under # Ledger')
            _, start, block = groups[0]
            anchor = anchors[0] + 1
            if start < anchor or any(line.strip() for line in reviewed[anchor:start]):
                refuse('LAB-LOG.md additions must be directly under # Ledger')
            anchors = [i for i, line in enumerate(current) if line.rstrip(b'\r\n') == b'# Ledger']
            if len(anchors) != 1:
                refuse('origin/main LAB-LOG.md must have one # Ledger')
            insert = anchors[0] + 1
            # Preserve the exact added blank lines, placing the existing separator first if needed.
            if block and block[0].strip() and insert < len(current) and not current[insert].strip():
                insert += 1
            current[insert:insert] = block
        else:
            placements = []
            for before, _, block in groups:
                if not block or any(not line.startswith(b'| ') for line in block):
                    refuse('PHASES.md additions must be table rows')
                start = before - 1
                if start < 0 or not old[start].startswith(b'| '):
                    refuse('PHASES.md addition is not in an existing table')
                while start > 0 and old[start - 1].startswith(b'| '):
                    start -= 1
                signature = old[start:start + 2]
                matches = [i for i in range(len(current)) if current[i:i + 2] == signature]
                if len(matches) != 1:
                    refuse('PHASES.md table is missing or ambiguous on origin/main')
                end = matches[0]
                while end < len(current) and current[end].startswith(b'| '):
                    if b'*future*' in [cell.strip() for cell in current[end].split(b'|')]:
                        break
                    end += 1
                placements.append((end, block))
            for end, block in reversed(placements):
                current[end:end] = block
        replacements[name] = b''.join(current)

    remote = git('ls-remote', '--heads', 'origin')
    branches = {text(row.split(b'\t', 1)[1]) for row in remote.splitlines()}
    k = 2
    while 'refs/heads/' + info['headRefName'] + '-r' + str(k) in branches:
        k += 1
    branch = info['headRefName'] + '-r' + str(k)
    git('check-ref-format', '--branch', branch)
    git('switch', '-c', branch, main)
    # Remove old paths first so file/directory replacements can be replayed too.
    for path in sorted(changed - RECORDS):
        if not entry(head, path):
            git('rm', '--', text(path))
    for path in sorted(changed - RECORDS):
        mode = entry(head, path).split(b' ', 1)[0]
        if mode:
            git('checkout', head, '--', text(path))
            # Windows working-tree modes cannot preserve the reviewed executable bit.
            if mode in (b'100755', b'100644'):
                git('update-index', '--chmod=' + ('+x' if mode == b'100755' else '-x'), '--', text(path))
    for name, content in replacements.items():
        Path(name).write_bytes(content)
        git('add', '--', name)
    if coauthor not in authors:
        authors.append(coauthor)
    body = (subject + '\n\nRebuilt as one linear commit on origin/main ' + main
            + ' from the reviewed head ' + head + ' of #' + pr
            + '. Non-records files are byte-identical to ' + head
            + '; records are re-placed, not changed.\n\nPhase: ' + phases[0] + '\n'
            + ''.join('Co-Authored-By: ' + author + '\n' for author in authors))
    # A pathspec re-stages working-tree modes; the clean-start index contains only this rebuild.
    git('commit', '-F', '-', data=body.encode())
    new = text(git('rev-parse', 'HEAD')).strip()
    result = verify(new, main, head, base, changed, phases[0], authors)
    if result:
        sys.exit(result)
    print('git push -u origin ' + shlex.quote(branch))
    verify_command = ('bash scripts/rebuild-on-main.sh ' + pr + ' --verify ' + new
                      + ' --reviewed ' + reviewed_head)
    print('gh pr create --base main --head ' + shlex.quote(branch) + ' --fill --body '
          + shlex.quote(body + '\nVerify against the original reviewed PR:\n' + verify_command + '\n'))
except ValueError as error:
    refuse(str(error), 3)
except (subprocess.CalledProcessError, KeyError, OSError) as error:
    refuse('rebuild-on-main: ' + str(error), 1)
PY
