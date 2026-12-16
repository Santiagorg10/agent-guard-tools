#!/usr/bin/env bash
# Linux only: offline fixtures exercise the real rebuild script and Git objects.
# Optional arguments: <script-under-test> [T10 T11 ...] (for old-script regression proof).
set -euo pipefail
if [[ $(uname -s) != Linux ]]; then
  echo "rebuild-on-main selftest: SKIP (Linux only)"
  exit 2
fi
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
script_under_test=${1:-"$script_dir/rebuild-on-main.sh"}
if (( $# )); then shift; fi
exec python3 - "$script_under_test" "$@" <<'PY'
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

script = str(Path(sys.argv[1]).resolve())
selected = set(sys.argv[2:])
real_git = shutil.which('git')
base_env = os.environ.copy()
coauthor = 'Fixture Builder <fixture@example.invalid>'
runner = 'Fixture Rebuilder <rebuilder@example.invalid>'
message = 'feat(fixture): reviewed change\n\nPhase: P154\nCo-Authored-By: ' + coauthor
first_subject = 'P154: Preserve the reviewed first commit subject when the pull request title stops in the middle of a long description of rebuilding records'
base_log = '# Ledger\n\n## Old entry\n\n- Original line\n'
pr_block = '## PR entry\n\n- Reviewed addition\n\n'
main_block = '## Main entry\n\n- Concurrent addition\n\n'
base_phases = '# Phases\n\n| Phase | Status |\n| --- | --- |\n| P0 | old |\n\nFooter stays after table.\n'
pr_row = '| P154 | reviewed |\n'
main_row = '| P155 | concurrent |\n'
future_rows = '| P200 | *future* |\n| P201 | *future* |\n'
cr_block = pr_block.replace('Reviewed addition', 'Reviewed addition\rREVIEWED-SUFFIX')
logs = []


def run(args, cwd, env=None, check=True, data=None):
    result = subprocess.run(args, cwd=cwd, env=env or base_env, input=data,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and result.returncode:
        raise AssertionError(f'{args}: exit {result.returncode}\n{result.stdout}')
    return result


def git(repo, *args, data=None):
    return run([real_git, *args], repo, data=data).stdout.strip()


def write(repo, name, text):
    (repo / name).write_text(text)


def records(repo, blocks, rows, future=False):
    write(repo, 'LAB-LOG.md', base_log.replace('# Ledger\n\n', '# Ledger\n\n' + blocks))
    write(repo, 'PHASES.md', base_phases.replace('| P0 | old |\n', '| P0 | old |\n' + rows + (future_rows if future else '')))


def commit(repo, text=message):
    git(repo, 'add', '--', 'code.txt', 'LAB-LOG.md', 'PHASES.md')
    git(repo, 'commit', '-m', text)
    return git(repo, 'rev-parse', 'HEAD')


def fixture(root, name, variant='normal'):
    home = root / name
    home.mkdir()
    origin = home / 'origin.git'
    repo = home / 'work'
    git(home, 'init', '--bare', str(origin))
    git(home, 'init', '-b', 'main', str(repo))
    write(repo, 'code.txt', 'original\n' + ('stable\nmain original\n' if variant == 'disjoint' else ''))
    records(repo, '', '', variant == 'future')
    if variant == 'paths':
        write(repo, 'old name.txt', 'rename me\n')
        write(repo, 'removed.txt', 'delete me\n')
        git(repo, 'add', '--', 'old name.txt', 'removed.txt')
    if variant == 'windows':
        write(repo, 'was-executable.sh', '#!/bin/sh\necho before\n')
        write(repo, 'was-regular.sh', '#!/bin/sh\necho before\n')
        (repo / 'was-executable.sh').chmod(0o755)
        git(repo, 'add', '--', 'was-executable.sh', 'was-regular.sh')
    commit(repo, 'test(fixture): base\n\nPhase: P0\nCo-Authored-By: ' + coauthor)
    git(repo, 'remote', 'add', 'origin', str(origin))
    git(repo, 'switch', '-c', 'feat/reviewed')
    write(repo, 'code.txt', ('original\n' if variant == 'records' else 'reviewed\n') + ('stable\nmain original\n' if variant == 'disjoint' else ''))
    records(repo, cr_block if variant == 'cr' else pr_block, pr_row, variant == 'future')
    if variant == 'paths':
        git(repo, 'mv', '--', 'old name.txt', 'new name.txt')
        git(repo, 'rm', '--', 'removed.txt')
        (repo / 'code.txt').chmod(0o755)
    if variant == 'windows':
        for path, mode in [('added.sh', 0o755), ('was-executable.sh', 0o644), ('was-regular.sh', 0o755)]:
            write(repo, path, '#!/bin/sh\necho reviewed\n')
            (repo / path).chmod(mode)
            git(repo, 'add', '--', path)
        (repo / 'linked.sh').symlink_to('added.sh')
        git(repo, 'add', '--', 'linked.sh')
    if variant == 'delete':
        write(repo, 'LAB-LOG.md', (repo / 'LAB-LOG.md').read_text().replace('- Original line\n', ''))
    if variant == 'binary':
        (repo / 'blob.bin').write_bytes(b'\x00\x01A')
        git(repo, 'add', '--', 'blob.bin')
    if variant == 'empty_subject':
        git(repo, 'add', '--', 'code.txt', 'LAB-LOG.md', 'PHASES.md')
        git(repo, 'commit', '--allow-empty-message', '-m', '')
        head = git(repo, 'rev-parse', 'HEAD')
    else:
        head = commit(repo, first_subject + '\n\nPhase: P154\nCo-Authored-By: ' + coauthor if variant == 'subject' else message)
    if variant == 'subject':
        write(repo, 'code.txt', 'reviewed with fix round\n')
        head = commit(repo, 'fix(fixture): adjust the reviewed change\n\nPhase: P154\nCo-Authored-By: ' + coauthor)
    if variant == 'empty_subject':
        write(repo, 'code.txt', 'reviewed with fix round\n')
        head = commit(repo, message)
    if variant == 'phases':
        write(repo, 'code.txt', 'reviewed twice\n')
        head = commit(repo, message.replace('Phase: P154', 'Phase: P999'))
    git(repo, 'switch', 'main')
    records(repo, main_block, main_row, variant == 'future')
    if variant == 'disjoint':
        write(repo, 'code.txt', 'original\nstable\nmain changed\n')
    if variant == 'conflict':
        write(repo, 'code.txt', 'main changed code\n')
    main = commit(repo, 'test(fixture): main moves\n\nPhase: P155\nCo-Authored-By: ' + coauthor)
    if variant == 'merge':
        git(repo, 'switch', 'feat/reviewed')
        records(repo, pr_block + main_block, main_row + pr_row)
        git(repo, 'add', '--', 'LAB-LOG.md', 'PHASES.md')
        tree = git(repo, 'write-tree')
        head = git(repo, 'commit-tree', tree, '-p', head, '-p', main, data=message + '\n')
        git(repo, 'update-ref', 'refs/heads/feat/reviewed', head)
        git(repo, 'switch', 'main')
    git(repo, 'push', 'origin', 'main', head + ':refs/pull/1/head')
    # Reserve r2 remotely so branch selection must choose the next free suffix.
    git(repo, 'push', 'origin', main + ':refs/heads/feat/reviewed-r2')
    git(repo, 'fetch', 'origin')
    bindir = home / 'bin'
    bindir.mkdir()
    invocation_log = home / 'invocations.jsonl'
    logs.append(invocation_log)
    common = "#!/usr/bin/env python3\nimport json, os, sys\nwith open(os.environ['REBUILD_TEST_LOG'], 'a') as f:\n f.write(json.dumps([os.path.basename(sys.argv[0]), *sys.argv[1:]]) + '\\n')\n"
    (bindir / 'git').write_text(common + "if os.environ.get('REBUILD_TEST_EMPTY_PATCH_ID') == '1' and 'patch-id' in sys.argv[1:]: sys.exit(0)\nos.execv(os.environ['REBUILD_TEST_GIT'], [os.environ['REBUILD_TEST_GIT'], *sys.argv[1:]])\n")
    (bindir / 'gh').write_text(common + "assert sys.argv[1:3] == ['pr', 'view'] and sys.argv[3] == os.environ.get('REBUILD_TEST_PR_NUMBER', '1'), sys.argv\nprint(os.environ['REBUILD_TEST_PR'])\n")
    for path in bindir.iterdir():
        path.chmod(0o755)
    env = dict(base_env, PATH=str(bindir) + os.pathsep + base_env['PATH'],
               REBUILD_TEST_LOG=str(invocation_log), REBUILD_TEST_GIT=real_git,
               REBUILD_TEST_PR=json.dumps({'headRefOid': head, 'headRefName': 'feat/reviewed',
                                           'title': ('feat(fixture): ' + first_subject)[:120] if variant == 'subject' else 'feat(fixture): reviewed change'}),
               REBUILD_COAUTHOR=runner)
    return repo, env, head


def rebuild(repo, env, *args):
    if '--verify' in args and '--reviewed' not in args:
        args = (*args, '--reviewed', json.loads(env['REBUILD_TEST_PR'])['headRefOid'])
    return run(['bash', script, '1', *args], repo, env=env, check=False)


def successful(root, name, variant='normal'):
    repo, env, head = fixture(root, name, variant)
    result = rebuild(repo, env)
    assert result.returncode == 0, result.stdout
    assert 'rebuild-verify: PASS' in result.stdout, result.stdout
    new = git(repo, 'rev-parse', 'HEAD')
    assert git(repo, 'branch', '--show-current') == 'feat/reviewed-r3'
    assert git(repo, 'rev-parse', new + ':code.txt') == git(repo, 'rev-parse', head + ':code.txt')
    assert git(repo, 'rev-list', '--count', 'origin/main..HEAD') == '1'
    assert git(repo, 'rev-parse', 'HEAD^') == git(repo, 'rev-parse', 'origin/main')
    assert (repo / 'LAB-LOG.md').read_text() == base_log.replace('# Ledger\n\n', '# Ledger\n\n' + pr_block + main_block)
    assert (repo / 'PHASES.md').read_text() == base_phases.replace('| P0 | old |\n', '| P0 | old |\n' + main_row + pr_row + (future_rows if variant == 'future' else '')), 'phase row order differs:\n' + (repo / 'PHASES.md').read_text()
    invocation_log = Path(env['REBUILD_TEST_LOG'])
    before_verify = len(invocation_log.read_text().splitlines())
    verified = rebuild(repo, env, '--verify', new)
    assert verified.returncode == 0 and 'rebuild-verify: PASS' in verified.stdout, verified.stdout
    verify_calls = [json.loads(line) for line in invocation_log.read_text().splitlines()[before_verify:]]
    assert not any(call[0] == 'git' and 'fetch' in call[1:] for call in verify_calls), verify_calls
    trailers = git(repo, 'show', '-s', '--format=%B', new)
    assert coauthor in trailers and runner in trailers, trailers
    return repo, env, head, new


def rejection(root, name, variant, text):
    repo, env, _ = fixture(root, name, variant)
    before = git(repo, 'rev-parse', 'HEAD')
    result = rebuild(repo, env)
    assert result.returncode == 3, result.stdout
    if text:
        assert text in result.stdout, result.stdout
    assert git(repo, 'rev-parse', 'HEAD') == before


def mutants(root):
    repo, env, head, new = successful(root, 'T6')
    main = git(repo, 'rev-parse', 'origin/main')
    good_tree = git(repo, 'rev-parse', new + '^{tree}')
    for name, verifier in [('code', 'V2'), ('records', 'V3'), ('parents', 'V4')]:
        git(repo, 'read-tree', good_tree)
        if name != 'parents':
            path = 'code.txt' if name == 'code' else 'LAB-LOG.md'
            contents = git(repo, 'show', new + ':' + path) + '\n'
            contents = contents.replace('reviewed', 'Reviewed', 1) if name == 'code' else contents.replace('- Reviewed addition\n', '', 1)
            blob = git(repo, 'hash-object', '-w', '--stdin', data=contents)
            git(repo, 'update-index', '--cacheinfo', '100644,' + blob + ',' + path)
        tree = git(repo, 'write-tree')
        parents = ['-p', main] + (['-p', head] if name == 'parents' else [])
        mutant = git(repo, 'commit-tree', tree, *parents, data=provenance(head) + '\n')
        git(repo, 'read-tree', good_tree)
        result = rebuild(repo, env, '--verify', mutant)
        assert result.returncode == 1, result.stdout
        assert verifier + ' FAIL' in result.stdout, result.stdout
        assert 'rebuild-verify: FAIL' in result.stdout, result.stdout


def unset_coauthor(root):
    repo, env, _ = fixture(root, 'T7')
    env.pop('REBUILD_COAUTHOR')
    result = rebuild(repo, env)
    assert result.returncode == 2, result.stdout


def normalized(call):
    return [call[0], *[arg for arg in call[1:] if arg != '--literal-pathspecs']] if call[0] == 'git' else call


def forbidden(call):
    call = normalized(call)
    if (call[:2] in (['git', 'push'], ['git', 'merge']) or '--force' in call
            or call[:3] in (['gh', 'pr', 'merge'], ['gh', 'pr', 'close'])):
        return True
    if call[:2] == ['git', 'branch'] and any(arg in call for arg in ['-d', '-D', '--delete']):
        return True
    if call[:2] in (['git', 'checkout'], ['git', 'switch']):
        before_pathspec = call[2:call.index('--')] if '--' in call else call[2:]
        return 'feat/reviewed' in before_pathspec
    return False


def safe_invocations():
    # Positive controls prove the detector rejects unsafe calls despite global options.
    for call in [['git', 'push', 'origin'], ['git', 'checkout', 'feat/reviewed'],
                 ['git', '--literal-pathspecs', 'checkout', 'feat/reviewed'],
                 ['git', 'branch', '--force', 'x'], ['gh', 'pr', 'merge', '1']]:
        assert forbidden(call), 'detector missed positive control: ' + str(call)
    assert not forbidden(['git', '--literal-pathspecs', 'checkout', 'abc123', '--', 'feat/reviewed'])
    invocations = [normalized(json.loads(line)) for log in logs if log.exists() for line in log.read_text().splitlines()]
    assert any(call[:4] == ['gh', 'pr', 'view', '1'] for call in invocations), 'missing positive gh control'
    assert any(call[:2] == ['git', 'fetch'] for call in invocations), 'missing positive git control'
    for call in invocations:
        assert not forbidden(call), call


def unusual_paths(root):
    repo, _, head, new = successful(root, 'T9', 'paths')
    for path in ['code.txt', 'new name.txt']:
        assert git(repo, 'ls-tree', head, '--', path) == git(repo, 'ls-tree', new, '--', path)
    assert git(repo, 'ls-tree', new, '--', 'code.txt').startswith('100755 ')
    assert not (repo / 'old name.txt').exists()
    assert not (repo / 'removed.txt').exists()



def provenance(head, pr='1'):
    return ('feat(fixture): rebuilt change\n\nRebuilt from the reviewed head ' + head
            + ' of #' + pr + '.\n\nPhase: P154\nCo-Authored-By: ' + coauthor)


def copy_reviewed_files(repo, head):
    base = git(repo, 'merge-base', 'origin/main', head)
    for line in git(repo, 'diff-tree', '-r', '--no-renames', base, head).splitlines():
        meta, path = line.split('\t', 1)
        _, mode, _, blob, status = meta.split()
        if path in ('LAB-LOG.md', 'PHASES.md'):
            continue
        if status == 'D':
            git(repo, 'update-index', '--force-remove', '--', path)
        else:
            git(repo, 'update-index', '--add', '--cacheinfo', mode + ',' + blob + ',' + path)


def set_blob(repo, path, content, mode='100644'):
    blob = git(repo, 'hash-object', '-w', '--stdin', data=content)
    git(repo, 'update-index', '--add', '--cacheinfo', mode + ',' + blob + ',' + path)


def handmade(repo, head, log=None, modes=None, body=None, tweak=None):
    main = git(repo, 'rev-parse', 'origin/main')
    git(repo, 'read-tree', main)
    if tweak is None:
        git(repo, 'update-index', '--cacheinfo', '100644,' + git(repo, 'rev-parse', head + ':code.txt') + ',code.txt')
    else:
        copy_reviewed_files(repo, head)
        tweak(repo)
    contents = {
        'LAB-LOG.md': log if log is not None else base_log.replace('# Ledger\n\n', '# Ledger\n\n' + pr_block + main_block),
        'PHASES.md': base_phases.replace('| P0 | old |\n', '| P0 | old |\n' + main_row + pr_row),
    }
    for path, content in contents.items():
        blob = git(repo, 'hash-object', '-w', '--stdin', data=content)
        mode = (modes or {}).get(path, '100644')
        git(repo, 'update-index', '--cacheinfo', mode + ',' + blob + ',' + path)
    tree = git(repo, 'write-tree')
    new = git(repo, 'commit-tree', tree, '-p', main, data=(body or provenance(head)) + '\n')
    git(repo, 'read-tree', 'HEAD')
    return new


def assert_rejected(result, check):
    assert result.returncode == 1, result.stdout
    assert check + ' FAIL' in result.stdout, result.stdout
    assert 'rebuild-verify: FAIL' in result.stdout, result.stdout


def overlapping_content(root):
    repo, env, head = fixture(root, 'T10', 'disjoint')
    new = handmade(repo, head)
    result = rebuild(repo, env, '--verify', new)
    assert_rejected(result, 'V6')
    assert 'V6 FAIL content conflict' in result.stdout, result.stdout
    base = git(repo, 'merge-base', 'origin/main', head)
    ids = []
    for before, after in [(base, head), (new + '^', new)]:
        patch = git(repo, 'diff', '--no-color', '--no-ext-diff', '--no-textconv', '--binary', before, after, '--', '.', ':!LAB-LOG.md', ':!PHASES.md') + '\n'
        ids.append(git(repo, 'patch-id', '--verbatim', data=patch).split()[0])
    assert ids[0] != ids[1], ids
    line = next(line for line in result.stdout.splitlines() if line.startswith('V6 '))
    assert all(value in line for value in ids), result.stdout


def original_pr_binding(root):
    repo, env, head, new = successful(root, 'T11')
    failures = []
    own_env = dict(env, REBUILD_TEST_PR_NUMBER='2',
                   REBUILD_TEST_PR=json.dumps({'headRefOid': new, 'headRefName': 'feat/rebuilt',
                                               'title': 'unreviewed change'}))
    cases = [('own rebuilt PR', run(['bash', script, '2', '--verify', new, '--reviewed', new], repo, env=own_env, check=False)),
             ('ancestor of reviewed head', rebuild(repo, env, '--verify', git(repo, 'rev-parse', head + '^')))]
    for label, body in [('wrong head', provenance('f' * 40)), ('wrong PR', provenance(head, '2'))]:
        candidate = handmade(repo, head, body=body)
        cases.append((label, rebuild(repo, env, '--verify', candidate)))
    for label, result in cases:
        try:
            assert_rejected(result, 'V5')
        except AssertionError:
            failures.append(label + ':\n' + result.stdout)
    assert not failures, '\n'.join(failures)
    valid = rebuild(repo, env, '--verify', new)
    assert valid.returncode == 0, valid.stdout
    assert 'reviewed head: ' + head in valid.stdout, valid.stdout
    assert 'new head: ' + new in valid.stdout, valid.stdout


def colored_records(root):
    repo, env, head = fixture(root, 'T12')
    good = handmade(repo, head)
    colored = dict(env, GIT_CONFIG_PARAMETERS="'color.ui=always'")
    valid = rebuild(repo, colored, '--verify', good)
    assert valid.returncode == 0 and 'rebuild-verify: PASS' in valid.stdout, valid.stdout
    log = base_log.replace('# Ledger\n\n', '# Ledger\n\n' + pr_block + main_block)
    changed = handmade(repo, head, log=log.replace('Reviewed addition', 'Unreviewed addition'))
    assert_rejected(rebuild(repo, colored, '--verify', changed), 'V3')


def records_mode(root):
    repo, env, head = fixture(root, 'T13')
    for path in ['LAB-LOG.md', 'PHASES.md']:
        changed = handmade(repo, head, modes={path: '100755'})
        assert_rejected(rebuild(repo, env, '--verify', changed), 'V3')


def bare_cr_records(root):
    repo, env, head = fixture(root, 'T14', 'cr')
    log = base_log.replace('# Ledger\n\n', '# Ledger\n\n' + cr_block + main_block)
    good = handmade(repo, head, log=log)
    valid = rebuild(repo, env, '--verify', good)
    assert valid.returncode == 0 and 'rebuild-verify: PASS' in valid.stdout, valid.stdout
    changed = handmade(repo, head, log=log.replace('REVIEWED-SUFFIX', 'UNREVIEWED-SUFFIX'))
    assert_rejected(rebuild(repo, env, '--verify', changed), 'V3')
    built = rebuild(repo, env)
    assert built.returncode == 0, built.stdout
    assert (repo / 'LAB-LOG.md').read_bytes() == log.encode(), 'bare CR lost during build'


def future_phase_rows(root):
    repo, _, _, _ = successful(root, 'T15', 'future')
    content = (repo / 'PHASES.md').read_text()
    assert content.index(pr_row) < content.index(future_rows), content


def windows_modes(root):
    repo, env, head = fixture(root, 'T16', 'windows')
    git(repo, 'config', 'core.filemode', 'false')
    git(repo, 'config', 'core.autocrlf', 'true')
    assert git(repo, 'config', '--get', 'core.filemode') == 'false'
    assert git(repo, 'config', '--get', 'core.autocrlf') == 'true'
    # Build without --reviewed also exercises the pre-fix script's mode handling.
    result = rebuild(repo, env)
    assert result.returncode == 0 and 'rebuild-verify: PASS' in result.stdout, result.stdout
    for path, mode in [('added.sh', '100755'), ('was-executable.sh', '100644'),
                       ('was-regular.sh', '100755'), ('linked.sh', '120000')]:
        reviewed = git(repo, 'ls-tree', head, '--', path)
        rebuilt = git(repo, 'ls-tree', 'HEAD', '--', path)
        assert reviewed.startswith(mode + ' '), reviewed
        assert rebuilt == reviewed, f'{path}: reviewed {reviewed}; rebuilt {rebuilt}'


def external_diff(root):
    repo, env, head = fixture(root, 'T17')
    env['GIT_EXTERNAL_DIFF'] = '/bin/true'
    result = rebuild(repo, env)
    assert result.returncode == 0 and 'rebuild-verify: PASS' in result.stdout, result.stdout
    line = next(line for line in result.stdout.splitlines() if line.startswith('V6 '))
    ids = re.fullmatch(r'V6 ok reviewed patch-id: ([0-9a-f]{40}) new patch-id: ([0-9a-f]{40})', line)
    assert ids and ids[1] == ids[2], 'V6 must compare real, equal ids: ' + line
    good = git(repo, 'rev-parse', 'HEAD')
    blob = git(repo, 'hash-object', '-w', '--stdin', data='Reviewed\n')
    git(repo, 'update-index', '--cacheinfo', '100644,' + blob + ',code.txt')
    tree = git(repo, 'write-tree')
    mutant = git(repo, 'commit-tree', tree, '-p', 'origin/main', data=provenance(head) + '\n')
    git(repo, 'read-tree', good)
    result = rebuild(repo, env, '--verify', mutant)
    assert_rejected(result, 'V6')
    assert '(empty)' not in result.stdout, result.stdout
    # Inject empty patch-id output to prove the verifier fails closed for real changes.
    empty = rebuild(repo, dict(env, REBUILD_TEST_EMPTY_PATCH_ID='1'), '--verify', good)
    assert_rejected(empty, 'V6')
    assert 'V6 FAIL empty patch-id for non-records paths' in empty.stdout, empty.stdout
    assert 'reviewed patch-id: (empty) new patch-id: (empty)' in empty.stdout, empty.stdout


def records_only_patch_id(root):
    repo, env, head = fixture(root, 'T27', 'records')
    base = git(repo, 'merge-base', 'origin/main', head)
    changed = git(repo, 'diff', '--name-only', base, head).splitlines()
    assert sorted(changed) == ['LAB-LOG.md', 'PHASES.md'], changed
    new = handmade(repo, head)
    log = Path(env['REBUILD_TEST_LOG'])
    before = len(log.read_text().splitlines()) if log.exists() else 0
    result = rebuild(repo, dict(env, REBUILD_TEST_EMPTY_PATCH_ID='1'), '--verify', new)
    assert result.returncode == 0 and 'rebuild-verify: PASS' in result.stdout, result.stdout
    assert 'V6 skipped: no non-records paths (V1 covers)' in result.stdout, result.stdout
    calls = [json.loads(line) for line in log.read_text().splitlines()[before:]]
    assert not any(call[0] == 'git' and 'patch-id' in call[1:] for call in calls), calls
    # V2 and V6 check no paths here, so V1 alone must reject a rebuilt commit that adds a non-records change.
    code_blob = git(repo, 'rev-parse', head + ':code.txt')
    for label, tweak in [('new file', lambda r: set_blob(r, 'evil.txt', 'sneaked\n')),
                         ('mode only', lambda r: git(r, 'update-index', '--cacheinfo', '100755,' + code_blob + ',code.txt')),
                         ('content', lambda r: set_blob(r, 'code.txt', 'sneaked\n'))]:
        result = rebuild(repo, env, '--verify', handmade(repo, head, tweak=tweak))
        try:
            assert_rejected(result, 'V1')
        except AssertionError as error:
            raise AssertionError(label + ': ' + str(error))


def patch_ids(repo, base, head, new):
    ids = {}
    for mode in ['--stable', '--verbatim']:
        ids[mode] = []
        for before, after in [(base, head), (new + '^', new)]:
            # git() strips its output, which would eat a trailing space under test.
            patch = run([real_git, 'diff', '--no-color', '--no-ext-diff', '--no-textconv', before, after, '--', '.', ':!LAB-LOG.md', ':!PHASES.md'], repo).stdout
            ids[mode].append(git(repo, 'patch-id', mode, data=patch).split()[0])
    return ids


def faithful_control(repo, env, head):
    control = rebuild(repo, env, '--verify', handmade(repo, head, tweak=lambda r: None))
    assert control.returncode == 0 and 'rebuild-verify: PASS' in control.stdout, 'faithful copy must pass: ' + control.stdout


def whitespace_only(root, name, text):
    repo, env, head = fixture(root, name)
    faithful_control(repo, env, head)
    new = handmade(repo, head, tweak=lambda r: set_blob(r, 'code.txt', text))
    ids = patch_ids(repo, git(repo, 'merge-base', 'origin/main', head), head, new)
    assert ids['--stable'][0] == ids['--stable'][1], 'fixture must differ by whitespace only: ' + repr(ids)
    assert ids['--verbatim'][0] != ids['--verbatim'][1], ids
    result = rebuild(repo, env, '--verify', new)
    # V2 also fails (the blob differs); V6 must reject on its own, with the real ids on the line.
    assert_rejected(result, 'V2')
    assert_rejected(result, 'V6')
    line = next(line for line in result.stdout.splitlines() if line.startswith('V6 '))
    assert all(value in line for value in ids['--verbatim']), result.stdout


def trailing_space_patch_id(root):
    whitespace_only(root, 'T21', 'reviewed \n')


def indent_only_patch_id(root):
    whitespace_only(root, 'T25', '    reviewed\n')


def rebuilt_differs(root, name, variant, checks, tweak):
    repo, env, head = fixture(root, name, variant)
    faithful_control(repo, env, head)
    result = rebuild(repo, env, '--verify', handmade(repo, head, tweak=tweak))
    for check in checks:
        assert_rejected(result, check)


def renamed_file(root):
    def tweak(repo):
        mode, blob = git(repo, 'ls-files', '-s', '--', 'new name.txt').split()[:2]
        git(repo, 'update-index', '--force-remove', '--', 'new name.txt')
        git(repo, 'update-index', '--add', '--cacheinfo', mode + ',' + blob + ',moved name.txt')
    rebuilt_differs(root, 'T22', 'paths', ['V1', 'V6'], tweak)


def mode_only(root):
    # --cacheinfo keeps the blob: --chmod=+x would re-read the worktree file and change the content too.
    rebuilt_differs(root, 'T23', 'normal', ['V2'], lambda r: git(r, 'update-index', '--cacheinfo', '100755,' + git(r, 'rev-parse', ':code.txt') + ',code.txt'))


def binary_change(root):
    rebuilt_differs(root, 'T24', 'binary', ['V2', 'V6'], lambda r: set_blob(r, 'blob.bin', '\x00\x01B'))


def added_empty_file(root):
    rebuilt_differs(root, 'T26', 'normal', ['V1', 'V6'], lambda r: set_blob(r, 'empty.txt', ''))


def reviewed_binding(root):
    repo, env, head = fixture(root, 'T18')
    new = handmade(repo, head)
    stale = git(repo, 'rev-parse', head + '^')
    cases = [
        ('verify missing --reviewed', ['--verify', new], 2),
        ('verify stale --reviewed', ['--verify', new, '--reviewed', stale], 3),
        ('build stale --reviewed', ['--reviewed', stale], 3),
    ]
    failures = []
    before = git(repo, 'rev-parse', 'HEAD')
    for label, args, expected in cases:
        result = run(['bash', script, '1', *args], repo, env=env, check=False)
        if result.returncode != expected or (expected == 3 and 'the PR head is not the reviewed head' not in result.stdout):
            failures.append(f'{label}: expected exit {expected}, got {result.returncode}\n{result.stdout}')
        assert git(repo, 'rev-parse', 'HEAD') == before
    assert not failures, '\n'.join(failures)
    result = rebuild(repo, env, '--verify', new, '--reviewed', head)
    assert result.returncode == 0 and 'rebuild-verify: PASS' in result.stdout, result.stdout
    assert 'PR head: ' + head in result.stdout, result.stdout
    assert 'reviewed head: ' + head in result.stdout, result.stdout
    result = rebuild(repo, env, '--reviewed', head)
    assert result.returncode == 0 and 'rebuild-verify: PASS' in result.stdout, result.stdout
    rebuilt = git(repo, 'rev-parse', 'HEAD')
    assert 'gh pr create --base main' in result.stdout, result.stdout
    assert 'bash scripts/rebuild-on-main.sh 1 --verify ' + rebuilt + ' --reviewed ' + head in result.stdout, result.stdout


def first_commit_subject(root):
    repo, env, head = fixture(root, 'T19', 'subject')
    base = git(repo, 'merge-base', 'origin/main', head)
    commits = git(repo, 'rev-list', '--reverse', base + '..' + head).splitlines()
    assert len(commits) == 2, commits
    expected = git(repo, 'show', '-s', '--format=%s', commits[0])
    title = json.loads(env['REBUILD_TEST_PR'])['title']
    assert len(expected) > 120 and len(title) == 120 and expected != title
    result = rebuild(repo, env)
    assert result.returncode == 0, result.stdout
    actual = git(repo, 'show', '-s', '--format=%s', 'HEAD')
    assert actual == expected and actual != title, f'rebuilt subject differs: expected {expected!r}; got {actual!r}; PR title {title!r}'


def empty_first_commit_subject(root):
    repo, env, head = fixture(root, 'T20', 'empty_subject')
    base = git(repo, 'merge-base', 'origin/main', head)
    commits = git(repo, 'rev-list', '--reverse', base + '..' + head).splitlines()
    assert len(commits) == 2, commits
    assert git(repo, 'show', '-s', '--format=%s', commits[0]) == ''
    before = git(repo, 'rev-parse', 'HEAD')
    remote_branches = git(repo, 'ls-remote', '--heads', 'origin')
    result = rebuild(repo, env)
    assert result.returncode != 0, 'build succeeded despite empty first subject'
    assert 'empty subject' in result.stdout, result.stdout
    assert git(repo, 'rev-parse', 'HEAD') == before
    assert git(repo, 'branch', '--show-current') == 'main'
    assert git(repo, 'branch', '--list', 'feat/reviewed-r*') == ''
    assert git(repo, 'ls-remote', '--heads', 'origin') == remote_branches


with tempfile.TemporaryDirectory(prefix='rebuild-on-main-selftest-') as temp:
    root = Path(temp)
    cases = [
        ('T1', lambda: successful(root, 'T1')),
        ('T2', lambda: successful(root, 'T2', 'merge')),
        ('T3', lambda: rejection(root, 'T3', 'conflict', 'content conflict')),
        ('T4', lambda: rejection(root, 'T4', 'delete', '')),
        ('T5', lambda: rejection(root, 'T5', 'phases', '')),
        ('T6', lambda: mutants(root)),
        ('T7', lambda: unset_coauthor(root)),
        ('T9', lambda: unusual_paths(root)),
        ('T10', lambda: overlapping_content(root)),
        ('T11', lambda: original_pr_binding(root)),
        ('T12', lambda: colored_records(root)),
        ('T13', lambda: records_mode(root)),
        ('T14', lambda: bare_cr_records(root)),
        ('T15', lambda: future_phase_rows(root)),
        ('T16', lambda: windows_modes(root)),
        ('T17', lambda: external_diff(root)),
        ('T18', lambda: reviewed_binding(root)),
        ('T19', lambda: first_commit_subject(root)),
        ('T20', lambda: empty_first_commit_subject(root)),
        ('T21', lambda: trailing_space_patch_id(root)),
        ('T22', lambda: renamed_file(root)),
        ('T23', lambda: mode_only(root)),
        ('T24', lambda: binary_change(root)),
        ('T25', lambda: indent_only_patch_id(root)),
        ('T26', lambda: added_empty_file(root)),
        ('T27', lambda: records_only_patch_id(root)),
        ('T8', safe_invocations),
    ]
    if selected:
        unknown = selected - {name for name, _ in cases}
        if unknown:
            sys.exit('unknown selftest case(s): ' + ', '.join(sorted(unknown)))
        cases = [(name, test) for name, test in cases if name in selected]
    passed = 0
    for name, test in cases:
        try:
            test()
            print(name + ': PASS', flush=True)
            passed += 1
        except (AssertionError, OSError) as error:
            print(name + ': FAIL ' + str(error), flush=True)
    print(f'rebuild-on-main selftest: {passed}/{len(cases)} PASS')
    sys.exit(0 if passed == len(cases) else 1)
PY
