#!/usr/bin/env python3
"""screen.py - redact credential shapes in terminal or agent output before it reaches a UI.

Extracted, code unchanged, from an agent dashboard's server (its work-session and chat modules and the token shapes
they share): `screen(text)` replaces every credential shape with [redacted]; `screen_at(text, finder)` screens the
text again with each hit of `finder` read as white space; `screen_with_literal_csi(text)` is `screen` and then
`screen_at` over ANSI CSI sequences written out as literal escapes ("\\x1b[0m"), so a token right after a colour
code in a tool's text or a JSON string is hidden too.

The shapes (a backstop for bare vendor tokens, not a scanner): Anthropic `sk-ant-` keys, AWS key ids, Google API
keys, GitHub classic and fine-grained tokens, GitLab tokens, Slack tokens, JWTs, `sk-` keys holding a digit, and
credential URIs (`scheme://user:password@`). Standard library only.

Usage:
  python3 screen.py --self-test
  python3 screen.py < text      # prints the screened text
"""
import re
import sys

# ---- the token shapes (from the dashboard's shared module) -------------------------------------------------------

# userinfo holding a credential: user[:password]@ or an empty user with a password (scheme://:pw@host);
# scheme://@host holds none and is served.
_USERINFO = r"(?:[^/\s:@]+(?::[^/\s@]*)?|:[^/\s@]+)@"
# Linear. The old scheme part, [a-z][a-z0-9+.-]*://, restarted at every letter of a long run and rescanned it: 64 KB of
# letters took 77 s. A scheme is the run of [a-z0-9+.-] before "://" and it counts when the run holds a letter, so the search
# starts only where a run starts (the lookbehind), skips the leading digits, dots and signs, and reads the run once.
# No re.ASCII on these two: re.I folds K (U+212A), ſ (U+017F) and İ (U+0130) onto k, s and i, and such a scheme is refused.
_CRED_URI_SEARCH = re.compile(r"(?<![a-z0-9+.-])[0-9+.-]*[a-z][a-z0-9+.-]*://" + _USERINFO, re.I)
# A caller that calls .match(text, first_letter, end) on one bounded slice keeps the scheme-from-a-letter pattern.
_CRED_URI_MATCH = re.compile(r"[a-z][a-z0-9+.-]*://" + _USERINFO, re.I)


class _CredUri:
    """_CRED_URI: .search is linear on any text, .match is the one-start call.

    .search with a pos inside a scheme run may not match what the old pattern matched (it starts only where a run starts).
    """
    search = _CRED_URI_SEARCH.search
    finditer = _CRED_URI_SEARCH.finditer
    match = _CRED_URI_MATCH.match


_CRED_URI = _CredUri()
# A backstop for bare vendor tokens, not a scanner: case-sensitive, after a non-alphanumeric boundary, each vendor
# by its published exact shape, so a hyphen-joined word after a prefix (feat/ASIA-pacific-region-support,
# fix/sk-learn-pipeline-compat) is a branch name and is served. AWS key id: AKIA or ASIA plus exactly 16 uppercase
# letters or digits. Google API key: AIza plus exactly 35. GitHub classic: gh[pousr]_ plus exactly 36 alphanumerics;
# fine-grained: github_pat_ plus 22 or more. GitLab: glpat- plus exactly 20. Slack: xox?- then a digit.
# sk- keeps a 20-or-more boundary (sk- plus 19 is not screened) and also needs a digit: OpenAI and Anthropic keys
# carry digits, a hyphenated word does not.
# A JWT: three base64url parts, the header starting eyJ ({"), the signature empty for alg none. The lookbehind keeps
# the search linear: "-" and "_" are in the parts, so a start inside a run would rescan it.
_VENDOR = re.compile(r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])|AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])|gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20}(?![A-Za-z0-9_-])|xox[abprs]-\d[A-Za-z0-9-]{8,})")
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
# sk- is two steps: the old lookahead for a digit rescanned the run at every "sk-" in it. The run after the first
# sk- decides for every later one (a shorter suffix of it), so a candidate is read once and checked for a digit in its run
# or, as the old \d did, one Unicode digit right after it.
_SK = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}")
_SK_START = re.compile(r"(?<![A-Za-z0-9])sk-")
_DIGIT = re.compile(r"\d")


class _TokenSpan:
    """One hit of _Token.finditer, whatever its shape: a start and an end, as re.Match gives them."""

    __slots__ = ("_start", "_end")

    def __init__(self, start, end):
        self._start, self._end = start, end

    def start(self):
        return self._start

    def end(self):
        return self._end


class _Token:
    """_TOKEN, linear on any text: .finditer yields every token hit leftmost first, none overlapping, and .search
    gives the first of them."""

    @staticmethod
    def finditer(value, pos=0, endpos=None):
        """Yield _TokenSpan hits, leftmost first, none overlapping: what one alternation over every shape would find."""
        end = len(value) if endpos is None else min(endpos, len(value))

        def digit_sk():
            for hit in _SK.finditer(value, pos, end):
                run_end = hit.end()
                last_digit = -1
                for digit in _DIGIT.finditer(value, hit.start() + 3, min(run_end + 1, end)):
                    last_digit = digit.start()
                if last_digit < hit.start() + 3:
                    continue
                yield _TokenSpan(hit.start(), run_end)
                # An earlier vendor hit can consume this start without consuming its run.
                # Each later sk- in the same run has the same end and can use its digit check.
                for start in _SK_START.finditer(value, hit.start() + 3, run_end):
                    candidate = start.start()
                    if run_end - (candidate + 3) >= 20 and last_digit >= candidate + 3:
                        yield _TokenSpan(candidate, run_end)

        # The vendor and JWT shapes restart at the cursor when a hit they found is cut off by an accepted one (see below).
        patterns = (_VENDOR, _JWT)
        scans = [pattern.finditer(value, pos, end) for pattern in patterns] + [digit_sk()]
        heads = [next(scan, None) for scan in scans]
        cursor = pos
        while True:
            for i, pattern in enumerate(patterns):
                while heads[i] is not None and heads[i].start() < cursor:
                    # A hit that starts inside an accepted one and ends after it hides a later hit of its own shape that
                    # starts inside it (a vendor tail holds an AKIA token); one alternation would find that one from the
                    # cursor on, so the shape's scan restarts there. Each restart reads on only to the next hit.
                    if heads[i].end() > cursor:
                        scans[i] = pattern.finditer(value, cursor, end)
                    heads[i] = next(scans[i], None)
            while heads[2] is not None and heads[2].start() < cursor:
                heads[2] = next(scans[2], None)  # digit_sk yields every embedded start itself
            live = [i for i, head in enumerate(heads) if head is not None]
            if not live:
                return
            index = min(live, key=lambda i: heads[i].start())
            hit = heads[index]
            heads[index] = next(scans[index], None)
            yield _TokenSpan(hit.start(), hit.end())
            cursor = hit.end()

    @staticmethod
    def search(value, pos=0, endpos=None):
        return next(_Token.finditer(value, pos, endpos), None)


_TOKEN = _Token()

# ---- the screen (from the dashboard's work-session module) -------------------------------------------------------

_SK_ANT = re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}")
_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")  # an ANSI CSI sequence: ESC [, parameter and intermediate bytes, one final byte


def screen(text: str) -> str:
    """A credential shape becomes [redacted]. The shapes hold no white space, so a text row is cut only at white space.

    Safe by default: a character either reading hides stays hidden. One reading is _TOKEN's alternation over
    the text as it is; the other is the older screen, which replaced every sk-ant key first and then read each token
    shape on its own (_in_order), so an sk-ant key right after a fixed-length vendor token ended that token. Both are read
    once and their spans, the sk-ant keys' and the credential URIs' are redacted together (_redact).

    An ANSI CSI sequence (_CSI, a colour code such as ESC [0m) is a boundary too: its final byte is a letter, which a
    shape's lookbehind takes for part of a word, so a token right after one was kept. screen_at reads each as white space."""
    full = _screen(text)
    return screen_at(full, _CSI) if "\x1b" in full else full


def _screen(text: str) -> str:
    keys = [hit.span() for hit in _SK_ANT.finditer(text)]
    return _redact(text, [*keys, *_spans(_TOKEN, text), *_in_order(_blanked(text, keys)), *_spans(_CRED_URI, text)])


def screen_at(text: str, finder) -> str:
    """The text screened once more with each hit of `finder` read as white space, so a token right after a hit is hidden.
    A screened copy has every character of a hit made a space; then each space of the copy gets back the text's character at its
    place, in order. No shape holds white space and [redacted] holds none, so the copy and its screen hold the same spaces, the
    strict zip cannot fail, a [redacted] covers only the text's own characters outside the hits, and text with no token comes
    back byte for byte. Each pass only adds [redacted]: a token an earlier screen hid stays hidden."""
    chars = list(text)
    for hit in finder.finditer(text):
        chars[hit.start():hit.end()] = " " * (hit.end() - hit.start())
    copy = "".join(chars)
    if copy == text:
        return text
    seps = [text[i] for i, ch in enumerate(copy) if ch == " "]
    head, *parts = _screen(copy).split(" ")
    return head + "".join(sep + part for sep, part in zip(seps, parts, strict=True))


def _spans(finder, text: str):
    return ((hit.start(), hit.end()) for hit in finder.finditer(text))


def _blanked(text: str, spans) -> str:
    """The text with each span replaced by as many NULs: no shape holds a NUL, so a span ends a token as [redacted] did,
    and every other character keeps its index."""
    out, pos = [], 0
    for start, stop in spans:
        out += [text[pos:start], "\0" * (stop - start)]
        pos = stop
    return "".join(out) + text[pos:]


def _in_order(text: str):
    """The hits of the older token search (_Token.search before the alternation), step by step: every vendor hit, then
    every JWT from the last vendor hit's end, then every sk- from the last JWT's end whose run, or the one character after
    it, holds a digit. A shape read on its own keeps a hit that starts inside another shape's hit (an xox inside an sk- run),
    which one alternation drops; the sk- step matters when an xox whose digit is not [0-9] swallows the start of an sk- run."""
    pos = 0
    for shape in (_VENDOR, _JWT):
        for hit in shape.finditer(text, pos):
            yield hit.span()
            pos = hit.end()
    for hit in _SK.finditer(text, pos):
        if _DIGIT.search(text, hit.start() + 3, min(hit.end() + 1, len(text))):
            yield hit.span()


def _redact(text: str, spans) -> str:
    """Replace the union of the spans: overlapping ones are merged and each merged span becomes one [redacted].

    A token hit can swallow the start of a credential URI (a JWT signature ends where "://" begins), and a URI's userinfo can
    hold a token, so no finder reads what another has already replaced: each reads the text and only the spans are joined.
    """
    merged = []
    for start, stop in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], stop)
        else:
            merged.append([start, stop])
    out, pos = [], 0
    for start, stop in merged:
        out += [text[pos:start], "[redacted]"]
        pos = stop
    return "".join(out) + text[pos:]


# ---- the chat module's screen ----------------------------------------------------------------------------------

# An ANSI CSI sequence written out as a literal escape: \x1b[, \033[, \u001b[ or \e[, then its parameter and
# intermediate bytes and one final byte. screen reads the real ESC form.
_LITERAL_CSI = re.compile(r"\\(?:x1[bB]|033|u001[bB]|e)\[[0-?]*[ -/]*[@-~]")


def screen_with_literal_csi(text: str) -> str:
    """screen, then each literal ANSI CSI sequence read as white space: its final byte is a letter ("\\x1b[0m"),
    which a shape's lookbehind takes for part of a word, so a token right after a colour code written out in a tool's text or
    a JSON string showed."""
    return screen_at(screen(text), _LITERAL_CSI)


# ---- self-test ---------------------------------------------------------------------------------------------------

def self_test() -> int:
    # Every credential below is built at run time from parts, so no secret scanner reads a token in this file.
    gh = "ghp_" + "a1B2" * 9                      # GitHub classic: 36 alphanumerics
    aws = "AK" + "IA" + "ABCDEFGHIJKLMNOP"        # AWS key id: 16 uppercase letters or digits
    ant = "sk-" + "ant-" + "api03-" + "x" * 24    # Anthropic key
    sk = "sk-" + "q" * 19 + "7"                   # sk- run of 20 holding a digit
    jwt = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0" + "." + "c2lnbmF0dXJl"
    uri = "postgres" + "://user:" + "hunter2" + "@db.example.invalid/app"
    cases = [
        ("plain text comes back byte for byte", screen, "no token here, just a path /tmp/x and a sha 0123abcd",
         "no token here, just a path /tmp/x and a sha 0123abcd"),
        ("a GitHub token", screen, f"token {gh} end", "token [redacted] end"),
        ("an AWS key id", screen, f"id={aws};", "id=[redacted];"),
        ("an Anthropic key", screen, f"key {ant}", "key [redacted]"),
        ("an sk- key with a digit", screen, f"OPENAI={sk}", "OPENAI=[redacted]"),
        ("a hyphenated branch name is served", screen, "fix/sk-learn-pipeline-compat-and-more-words",
         "fix/sk-learn-pipeline-compat-and-more-words"),
        ("an ASIA-prefixed branch name is served", screen, "feat/ASIA-pacific-region-support",
         "feat/ASIA-pacific-region-support"),
        ("a JWT", screen, f"Bearer {jwt}", "Bearer [redacted]"),
        ("a credential URI", screen, f"DATABASE_URL={uri}", "DATABASE_URL=[redacted]db.example.invalid/app"),
        ("a URI with no userinfo is served", screen, "https://example.invalid/path", "https://example.invalid/path"),
        ("a token right after a real ANSI colour code", screen, f"\x1b[32m{gh}\x1b[0m", "\x1b[32m[redacted]\x1b[0m"),
        ("a token right after a literal colour code", screen_with_literal_csi, f"\\x1b[0m{gh}", "\\x1b[0m[redacted]"),
        ("the literal form without the extra pass keeps the m-glued token", screen, f"\\x1b[0m{gh}", f"\\x1b[0m{gh}"),
    ]
    failed = 0
    for name, fn, given, want in cases:
        got = fn(given)
        if got == want:
            print(f"ok   {name}")
        else:
            failed += 1
            print(f"FAIL {name}: got {got!r}, want {want!r}")
    print(f"screen self-test: {len(cases)} cases, {len(cases) - failed} as expected" + (f", {failed} FAILED" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:]:
        print("usage: screen.py [--self-test] < text", file=sys.stderr)
        sys.exit(2)
    sys.stdout.write(screen(sys.stdin.read()))
