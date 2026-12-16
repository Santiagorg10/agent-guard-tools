#!/usr/bin/env python3
"""pass-carry-check (merge control; self-test: test_pass_carry_check.py): does a PR's change at NEW_HEAD equal its change at OLD_HEAD, except doc-pin records and doc-pin frontmatter?
The rule it serves: a review PASS survives a mechanical rebase.
Usage: pass-carry-check.py <repo_dir> <old_head> <new_head> [<main_ref>]
Each head's change is diffed against its own merge-base with main_ref (default origin/main).
Paths come from `git diff --name-only -z` and are matched as literal pathspecs; text is compared byte for byte (surrogateescape)
and split on '\n' only.
WHERE a change lands counts: each change is (its place in the base, the lines removed, the lines added). The place is a boundary of the
base's lines; it is carried from the OLD base to the NEW base by matching the two bases line by line (line numbers are not compared:
main may have moved them), and it must be where NEW's change sits. A boundary whose neighbour lines main changed, or between which
main put a line, is undecided and reads DIFFERENT. The same line added in another function, or under another key, reads DIFFERENT.
Non-.md files: the changes, in order, must be identical in lines and in place.
.md files: the doc-pin lines of the frontmatter fence are ignored; every other line, fence or body, must be identical AND on the same side
of the fence (a line is compared with its region, F or B: tools: moved from the fence to the body reads DIFFERENT). A path whose entry at a
head is not a readable blob (a submodule pointer, a tree) is compared by mode and object id, or reads DIFFERENT; never as empty text.
A path that git lists as changed but that the diff shows nothing for, or that no tree lookup finds at either end of its change, reads
DIFFERENT (tree lookups use :(literal) too: a name that starts with ':' is a name).
THE FENCE counts only when line 1 is exactly '---' and the first later line that starts with '---' is exactly '---' (no CR, no trailing
space: scripts/lib/doc-corpus.cjs frontmatterBlock closes at any line that starts with '---'), and the fence holds no line break other
than '\n'. Otherwise the whole file is compared as body, nothing dropped.
THE PIN LINES are the ones a fence carried before CI-PIN-CHURN-1.S1: verified-against with its direct children repository: and sha:,
verified-at and verified-diff. Everything else is compared: verified-paths (narrowing or widening it changes what the pin covers, so
it is never a rebase artefact), verification-mode (prose-only turns the freshness check off) and a top-level sha: included.
FAIL CLOSED: an anchor, alias, tag or merge key, a block scalar on a pin key, a quote or flow collection that does not close on its
line, or a line outside the small grammar this tool reads, in the OLD or NEW head's fence, makes the path DIFFERENT.
PIN-ONLY: a pin record, docs/.pins/<DocName>/<name>.pin (one level, as scripts/doc-freshness.cjs reads it), is listed as pin-only
and never compared, so a delta review can skip it: a carry re-pins (--prepare-pin), and the freshness gate judges the record on the
new head. It counts only where every version of it at the four revs is a regular file of record lines (repository, sha, verified-at,
verified-diff); otherwise it is compared like any other path. A .md path, a pin line in a body, or any other path is never pin-only.
Exit 0 SAME (adds a 'pin-only:' line when there are any), 3 DIFFERENT (paths listed, plus a 'pin-only:' line), 2 error.
A path name with whitespace, a control character or an undecodable byte is printed in quotes, escaped."""
import re, subprocess, sys
from difflib import SequenceMatcher

# Every byte is kept: surrogateescape maps each undecodable byte to its own code point, so two different byte strings never
# decode to the same text (a 'replace' decode turned both \xe9 and \xe8 into U+FFFD).
ENC = dict(encoding='utf-8', errors='surrogateescape')

def git(repo, *a, ok=(0,)):
    # core.quotePath=false: a non-ASCII name is never printed as "scripts/migraci\303\263n.py"
    p = subprocess.run(['git', '-C', repo, '-c', 'core.quotePath=false', *a], capture_output=True)
    if p.returncode not in ok:
        sys.stderr.write(p.stderr.decode('utf-8', 'replace')); sys.exit(2)
    return p.stdout.decode(**ENC)

def lit(path):
    return ':(literal)' + path  # a name is a name: never a glob or a pathspec magic

def entry(repo, rev, path):
    """(mode, type, object id) of `path` at `rev`, or None when the path is absent there. Any other git error exits 2."""
    for e in git(repo, 'ls-tree', '-z', rev, '--', lit(path)).split('\0'):
        head, _, name = e.partition('\t')
        if name == path:
            return tuple(head.split(' '))
    return None

class NotText(Exception):
    """A path at a head is not a plain blob (a tree, a submodule) or git cannot read it: the path reads DIFFERENT."""

def show(repo, rev, path):
    """The text of `path` at `rev`; '' only when the path is absent there. A path that exists but cannot be read is NotText,
    never '': four unreadable texts would all read '' and the path would read SAME."""
    e = entry(repo, rev, path)
    if e is None:
        return ''
    p = subprocess.run(['git', '-C', repo, 'cat-file', 'blob', e[2]], capture_output=True)
    if e[1] != 'blob' or p.returncode != 0:
        raise NotText(path)
    return p.stdout.decode(**ENC)

# ---- the frontmatter fence -------------------------------------------------------------------------------------------------
# Lines are split on '\n' ONLY, everywhere: str.splitlines() also breaks on \r, \x0b, \x0c, \x1c-\x1e, \x85, U+2028 and U+2029,
# and YAML and scripts/lib/doc-corpus.cjs treat a lone \r as a line break too, so a key hidden after one must stay visible.
# A fence counts only when scripts/lib/doc-corpus.cjs frontmatterBlock (which closes at ANY line that starts with '---') and
# this tool close it in the same place: line 1 is exactly '---', and the first later line that starts with '---' is exactly '---'.
# Otherwise the file has no fence for this tool and the whole text is compared as body.
BREAKS = re.compile('[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]')
CTRL = re.compile('[\x00-\x08\x0e-\x1b\x1f\x7f]')

class Unsafe(Exception):
    """A head's frontmatter uses YAML this tool does not parse: the path reads DIFFERENT."""

def split_fence(text):
    ls = text.split('\n')
    if ls[0] != '---':
        return None
    for k in range(1, len(ls)):
        if ls[k].startswith('---'):
            if ls[k] != '---':
                return None
            fm = ls[1:k]
            if any(BREAKS.search(l) or CTRL.search(l) for l in fm):
                return None
            return fm, ls[k + 1:]
    return None

KEY0 = re.compile(r'([A-Za-z_][A-Za-z0-9_.-]*):(?=[ \t]|$)')
BLOCK_SCALAR = re.compile(r'^[|>][-+0-9]*[ \t]*(#.*)?$')
ITEM = re.compile(r'^ *-(?: |$)')

def check_line(l):
    """Raise Unsafe for an anchor, alias, tag, merge key, or a quote / flow collection that does not close on its line."""
    q, depth, start = None, 0, True
    i, n = 0, len(l)
    while i < n:
        c = l[i]
        if q:
            if q == '"' and c == '\\':
                i += 2
                continue
            if c == q:
                if q == "'" and l[i + 1:i + 2] == "'":
                    i += 2
                    continue
                q = None
            i += 1
            start = False
            continue
        if start:
            if c in '&*!' and l[i + 1:i + 2].strip() or l.startswith('<<', i):
                raise Unsafe('anchor, alias, tag or merge key')
            if c in '"\'':
                q = c
            elif c in '[{':
                depth += 1
        if c == '#' and (i == 0 or l[i - 1] in ' \t'):
            break
        if c in ']}' and depth:
            depth -= 1
        start = c in ' \t,[{' or (c == ':' and depth > 0)
        i += 1
    if q or depth:
        raise Unsafe('unclosed quote or flow collection')

def check_fence(fm):
    """Whitelist what a column-0 line may be, and refuse every YAML form that can carry a value across lines or keys."""
    block = False  # inside a column-0 key's block scalar: its content lines are free text
    for l in fm:
        if block and (not l.strip() or l[0] == ' '):
            continue
        block = False
        if not l.strip() or l.lstrip(' ').startswith('#'):
            continue
        m = KEY0.match(l)
        if l[0] != ' ' and not m and not ITEM.match(l):
            raise Unsafe('unparseable line')
        if l[0] == '\t' or l[:1] == ' ' and l.lstrip(' ')[:1] == '\t':
            raise Unsafe('tab indentation')
        val = l[m.end():].strip() if m else ''
        if m and BLOCK_SCALAR.match(val):
            if m.group(1) in PIN_KEYS:
                raise Unsafe('block scalar on a pin key')
            block = True
            continue
        if l[0] == ' ' and re.search(r'(?:^|[:-])[ \t]+[|>][-+0-9]*[ \t]*(#.*)?$', l):
            raise Unsafe('nested block scalar')
        check_line(l)

PIN_KEYS = ('verified-against', 'verified-at', 'verified-diff', 'verified-paths')

def strip_pins(fm):
    """Drop the doc-pin lines a fence carried before S1: verified-against with ITS direct children repository: / sha:,
    verified-at, verified-diff. Everything else, verified-paths, verification-mode and a bare top-level sha: included, is compared."""
    out, in_va, va_indent = [], False, None
    for l in fm:
        m = KEY0.match(l)
        if m:
            k = m.group(1)
            in_va, va_indent = False, None
            if k == 'verified-against':
                in_va = True
                continue
            if k in ('verified-at', 'verified-diff'):
                continue
        elif in_va and l[:1] == ' ' and l.strip():
            ind = len(l) - len(l.lstrip(' '))
            if va_indent is None:
                va_indent = ind
            if ind == va_indent and re.match(r' +(repository|sha):', l):
                continue
        out.append(l)
    return out

def regions(ls):
    """Tag each line 'F' (the frontmatter, both '---' lines included) or 'B' (the body). The boundary is the one the repo reader
    uses: line 1 starts with '---' and the first later line that starts with '---' closes it, even where this tool refuses to
    read the fence. A line is compared WITH its tag, so the same line moved across the boundary reads DIFFERENT."""
    end = next((k for k in range(1, len(ls)) if ls[k].startswith('---')), None) if ls[0].startswith('---') else None
    return [('F' if end is not None and k <= end else 'B') + l for k, l in enumerate(ls)]

def lines_of(text, strip):
    """strip False: whole text; True: the fence with its pin lines dropped. Split on '\\n' only. Tagged by region."""
    parts = split_fence(text) if strip else None
    if parts is None:
        return regions(text.split('\n'))
    return regions(['---'] + strip_pins(parts[0]) + ['---'] + parts[1])

def md_mode(texts):
    """texts = [base of OLD, OLD, base of NEW, NEW]. True when the pin lines may be dropped for this path. Unsafe YAML in a head
    raises Unsafe (the path reads DIFFERENT). A text with a leading '---' whose fence is not well-formed for both readers
    makes it False: nothing is dropped from any of the four, so the whole file is compared as body."""
    ok = True
    for i, t in enumerate(texts):
        f = split_fence(t)
        if f is None:
            ok = ok and not t.startswith('---')
        elif i in (1, 3):
            check_fence(f[0])
    return ok

def blob(repo, rev, path):
    # mode and object id: a submodule pointer is its commit id, which no text read can show
    e = entry(repo, rev, path)
    return '-' if e is None else f'{e[0]} {e[2]}'

def present(repo, base, head, path):
    """A path git listed as changed between base and head exists at one of them."""
    return entry(repo, base, path) is not None or entry(repo, head, path) is not None

def is_binary(repo, base, head, path):
    out = git(repo, 'diff', '--numstat', '--no-renames', '--no-textconv', '--no-ext-diff', base, head, '--', lit(path))
    return out.startswith('-\t-\t')

def raw(repo, base, head, path):
    # status letter + modes per path, renames OFF: a rename reads D on one side, an added empty file reads A,
    # a mode change reads its new mode (hub estate note 05:38Z: rename, mode, binary, empty file)
    out = git(repo, 'diff', '--raw', '--no-renames', '--no-textconv', '--no-ext-diff', base, head, '--', lit(path)).strip()
    if not out:
        return None
    f = out.split()
    return (f[0].lstrip(':'), f[1], f[4])  # old mode, new mode, status

def edits(a, b):
    """The change from line list a to line list b as (position in a, lines removed, lines added), in file order. The position is
    where the change lands, so the same line added in another place is another edit."""
    sm = SequenceMatcher(None, a, b, autojunk=False)
    return [(i1, a[i1:i2], b[j1:j2]) for t, i1, i2, j1, j2 in sm.get_opcodes() if t != 'equal']

def boundary_map(a, b):
    """For each boundary 0..len(a) of the line list a (before line i), the boundary of b it corresponds to, or None. A boundary
    corresponds only when the line before it and the line after it (where there is one) are both kept in b and are still next to
    each other: a rebase that put a line of main between them, or changed one of them, leaves the place undecided."""
    m = [None] * len(a)
    for i, j, n in SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks():
        m[i:i + n] = range(j, j + n)
    out = []
    for i in range(len(a) + 1):
        left = -1 if i == 0 else m[i - 1]
        right = len(b) if i == len(a) else m[i]
        out.append(left + 1 if left is not None and right is not None and right == left + 1 else None)
    return out

def same_change(base_old, old, base_new, new):
    """Each argument is a list of lines. True when `old` differs from `base_old` as `new` differs from `base_new`: the same lines
    removed and added, in the same order, AND in the same place (the boundary of the change in base_old, carried to base_new by
    matching the two bases, is where the change sits in base_new). The line numbers are not compared: main may have moved them."""
    eo, en = edits(base_old, old), edits(base_new, new)
    if len(eo) != len(en):
        return False
    where = boundary_map(base_old, base_new)
    # both ends of each change must map: the boundary before the removed block AND the one after it (for an insertion they are
    # the same boundary). A line main changed just after a deleted or replaced block leaves its end undecided: git conflicts there.
    return all(x[1:] == y[1:] and where[x[0]] == y[0] and where[x[0] + len(x[1])] == y[0] + len(y[1]) for x, y in zip(eo, en))

def md_same(texts, strip):
    return same_change(*(lines_of(t, strip) for t in texts))

# A pin record as scripts/doc-freshness.cjs reads it (CI-PIN-CHURN-1.S1): directly under docs/.pins/<DocName>/, a regular file,
# and here only the four record keys with printable values. Anything else under docs/.pins is compared like any other path.
PIN_RECORD = re.compile(r'docs/\.pins/[^/]+/[^/]+\.pin')
RECORD_LINE = re.compile(r'(repository|sha|verified-at|verified-diff):[ \t]*[!-~]*')

def pin_record(repo, revs, path):
    """True when `path` is a pin record at every rev of `revs` where it exists, and exists at one of them (git listed it as
    changed, so a lookup that finds it nowhere is wrong, not absent)."""
    if not PIN_RECORD.fullmatch(path) or not path.isprintable():
        return False
    found = False
    for rev in revs:
        e = entry(repo, rev, path)
        if e is None:
            continue
        if e[0] not in ('100644', '100755') or e[1] != 'blob':
            return False
        if not all(not l or RECORD_LINE.fullmatch(l) for l in show(repo, rev, path).split('\n')):
            return False
        found = True
    return found

def names(repo, base, head):
    return {n for n in git(repo, 'diff', '--name-only', '-z', '--no-renames', base, head).split('\0') if n}

def shown(p):
    # a name with whitespace, a control character or an undecodable byte is quoted, so it cannot forge an output line
    return p if p.isprintable() and not any(c.isspace() for c in p) else '"' + p.encode('unicode_escape').decode('ascii', 'backslashreplace') + '"'

def main():
    if len(sys.argv) < 4:
        print(__doc__); sys.exit(2)
    sys.stdout.reconfigure(errors='surrogateescape')  # a name with an undecodable byte is printed escaped (shown()), never a crash
    repo, old, new = sys.argv[1:4]
    main_ref = sys.argv[4] if len(sys.argv) > 4 else 'origin/main'
    ob = git(repo, 'merge-base', old, main_ref).strip()
    nb = git(repo, 'merge-base', new, main_ref).strip()
    paths = names(repo, ob, old) | names(repo, nb, new)
    diff_paths, pin_only = [], []
    for p in sorted(paths):
        try:
            if pin_record(repo, (ob, old, nb, new), p):
                pin_only.append(p)  # the analogue of the fence pin lines: a carry re-pins, and doc-freshness judges the record
                continue
        except NotText:
            diff_paths.append(p)
            continue
        r = raw(repo, ob, old, p)
        if r != raw(repo, nb, new, p) or r is None or not (present(repo, ob, old, p) and present(repo, nb, new, p)):
            # r is None: names() listed the path and the diff of it shows nothing. A listed path that no entry lookup finds at either
            # end of a change: the lookup is wrong, not the path absent. Neither is a path to read as the same.
            diff_paths.append(p)
            continue
        if r and '160000' in r[:2] or is_binary(repo, ob, old, p) or is_binary(repo, nb, new, p):
            # a binary diff prints no lines and a submodule pointer has no text: compare the entries themselves (mode and
            # object id; base and head must both match)
            if blob(repo, old, p) != blob(repo, new, p) or blob(repo, ob, p) != blob(repo, nb, p):
                diff_paths.append(p)
            continue
        try:
            t = [show(repo, ob, p), show(repo, old, p), show(repo, nb, p), show(repo, new, p)]
            if p.endswith('.md'):
                if not md_same(t, md_mode(t)):
                    diff_paths.append(p)  # content differs beyond the pin lines (verified-paths included), or a pin line is outside the fence
            elif not same_change(*(x.split('\n') for x in t)):
                diff_paths.append(p)
        except (Unsafe, NotText):
            diff_paths.append(p)  # YAML this tool does not parse, or a path it cannot read as text: fail closed
    print(f'old={old[:9]} base={ob[:9]} new={new[:9]} base={nb[:9]} paths={len(paths)}')
    if diff_paths:
        print('DIFFERENT ' + ' '.join(map(shown, diff_paths)))
        if pin_only:
            print('pin-only: ' + ' '.join(map(shown, pin_only)))
        sys.exit(3)
    print('SAME')
    if pin_only:
        print('pin-only: ' + ' '.join(map(shown, pin_only)))
    sys.exit(0)

main()
