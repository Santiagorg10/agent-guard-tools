#!/usr/bin/env python3
"""verbatim-check — every «…» in a draft must be the owner's exact bytes.

    python verbatim-check.py --ledger <session.jsonl> <draft> [<draft> …] [--also <file> …] [--words <file> …] [--card <file> …] [--strict]
    python verbatim-check.py --self-test

A «…» span in a draft (a dispatch prompt, a SendMessage, an OX/DEC entry, a queue flip) PASSES only
if its inner text is a substring of a VERBATIM SOURCE:
  · the ledger's `intake.verbatim` and `decision.answer_verbatim` fields (this session's words), or
  · the ledger's `his_words` field on any record: a string, or a list of strings; any other value is
    skipped (#310). When the record also carries `his_words_sha256`, its words count only if the hash
    matches; a mismatch prints the record's `ts` (never the words) and skips them. The hash is sha256
    over the UTF-8 of the words (a list joined with "\n"), as stored, without one «» pair wrapped
    around the whole text, or either of those plus a final "\n": the forms the lead's ledger
    holds (it hashes his source file, then stores the text with the file's last newline dropped or
    with «» added), or
  · a file passed with --also (e.g. docs/workflow/Owner-Decisions-Log.md, when a draft re-quotes an
    older decision — only the text INSIDE «» on that file's `**Answer:**` lines counts as a source).

WHY. A recorded incident: the lead relayed its own paraphrase inside «» to an architect agent, and the
architect recorded it as "verbatim". Guillemets are a claim of exact bytes; nobody diffs a claim, so
this does (S10).

Comparison is exact after ONE normalisation: runs of whitespace collapse to one space (a relay that
re-wraps a line is still the same words). Case, punctuation, spelling and typos are NOT normalised —
«i nter everywhere» is his text and «I enter everywhere» is not.

OWN SOURCE (#1085). A draft is split into entries at its markdown headings (a `#` with up to three spaces of indent, or a setext `===` / `---` underline under a paragraph; a `#` line inside a
code fence does not count; a draft with no heading is ONE entry, so cite every ledger line it quotes).
An entry that CITES a source is checked against that source only, never against the whole corpus.
The cite forms, matched case-insensitively with word boundaries, one line at a time (never across a
line wrap; any whitespace but a newline separates the words, a no-break space included), never inside an
HTML comment, never inside a «» span and never on an `Asked by:` or `Consequence:` line:
  · `ledger line 10713`, `ledger lines 10713-10721`, `ledger lines 3, 4` (or `ledger 10713`, `ledger record 7`;
    a bare `record 7` is NOT a cite): the --ledger file's lines (1-based, the file's own line numbers, not a count of records).
    A number, a range or a comma list of them; repeat the form for more lines.
  · a source file's name on the entry's `**Answer:**` line, or on a `source: <file>` line (`**Source:**`
    works): the whole of that --ledger / --also / --words file. A name counts as a whole path
    component ("A.txt" is not cited by "DATA.txt"); two sources may not share a name. For an --also
    decision log, name a DEC id on the same line (`**Source:** Owner-Decisions-Log.md DEC-9123`): only that
    entry's Answer is then the source; with no id the whole log is, and a LOOSE note says so (--strict: a FAIL; the
    note is for a log with DEC headings, whatever its name: another --also log is just a whole-file source).
An entry's cite that cannot be checked is a FAIL for every span of the entry, even when another cite holds the
span: a source that was not passed, a DEC id the log lacks, an unterminated `<!--` (it hides the rest of the
draft from the entry split and the cite scan), or a `<!--` in a code span, a fence or after a backslash (a renderer may show it).
An entry that cites a source which was NOT passed on the command line ("ledger line 1" with no --ledger,
a `.txt` words file with no --words) is a FAIL: it cannot be verified, and the FAIL line names the source.
An entry with NO CITE THE CHECKER CAN READ falls back to the whole corpus (#1085's design): its spans pass if they
are anywhere in the corpus, and a "FALLBACK" note per entry follows the verdict line. `--strict` makes every
fallback span a FAIL (and prints no note). A PASS verdict line gains ", K by corpus fallback" only when K > 0:
K counts the spans that passed that way. ledger.py render drafts cite "ledger line N" in every entry and runs
with --strict, so its pinned line 0 never carries it. Line 0 stays the verdict, notes follow it.
Why: «11 yes» would otherwise pass for an entry whose own source holds «11 default», because another
card's answer elsewhere in the corpus holds «11 yes». `--words <file>` adds a plain-text words file
(e.g. a HIS-WORDS file) as a source, matched one line at a time (a quote cannot span two of its lines).

THE ASK (#1402). `--card <file>` adds a file somebody else wrote (a card, a question), loaded like --words and cited by its
name on any line of the entry. A quote may match a card only on an ask field's own line (ask_lines: **Question:**,
**Options rejected:** or **Asked by:** opening a top-level list item or paragraph, no Answer on the line); every other quote, the Answer
first, must match his words (the ledger, --words, --also), in every mode. A --words file named card* is a setup error.
A card is a cite only where the entry names it: an entry that names none has its ask-line quotes matched against every card in a non-strict run (the
corpus fallback, a FALLBACK note) and --strict refuses them as it refuses a words quote there. An entry that names a card but none of his words gets its
own FALLBACK note. With cards and none of his words the PASS line says so (", every span on an ask field of a card, none against his words"): the
other quotes FAIL, and a draft with no quote is the empty-corpus setup error.

SHAPE. A line's guillemets must be a flat run of «…» pairs: no nesting, no » before its «, no unclosed «.
Lines are the file's newline-delimited lines (never str.splitlines(): U+2028, U+2029, U+0085, VT, FF and
FS/GS/RS are not line breaks here, as before #1085). An empty «» is a FAIL, and so is an HTML-entity guillemet
(&laquo; &#171;): it is a quote the scan cannot read. EVERY `<!--` is a comment and is blanked (to its `-->`, or to the end of the draft; `<!-->` and `<!--->` are complete) before a draft is split into
entries, with no code span, fence or escape exempting one: an entry with a quote whose `<!--` sits where a renderer may show it (on a line with a backtick
before and after it, on or inside a code fence, right after a backslash) is "cannot verify", a FAIL. A quoted entry is "cannot verify" too (#1307, #1311) when a span the checker READS sits in, or holds, markup GitHub hides or shows only as a tooltip: the spans are each «» quote, each cite or source name or DEC id the checker extracts, and the heading lines its entry split uses; the markup is raw HTML (a tag with its attribute values, a processing instruction `<?`, a declaration `<!` and a letter, `<![CDATA[`), a link destination or title, a link reference definition, an image's alt text, any footnote definition `[^label]: ...` with its indented continuation, referenced or not (whether GitHub shows one turns on how each reference parses, so none is modelled), a math-like span (per paragraph as cmark-gfm, GitHub's own parser, reads it, never across the draft: the text from the first to the last unescaped `$` of a paragraph that holds two, from an unpaired `$$` (a `$$` line alone included) to the end of the entry, or inside a fence whose first info word is `math` (exactly, as GitHub) or whose lowercased first info word CONTAINS mermaid, mmd, stl, geojson or topojson (`mermaid/`, `x.mmd/`, `.stl/`, `STLA`; see _hiding_fence): a renderer can hide text in it. That is a deliberate fail-closed SUPERSET of GitHub's renderer lookup (its name, extension and basename steps, measured 2026-12-08), so a word GitHub shows as code but that holds a token, such as `mermaid-js` or `castle`, is "cannot verify" too: a cite inside such a fence must be moved out of it), a table cmark-gfm parses (any line of it: GitHub drops the cells past the header's column count), a `<details>` block (folded until clicked), and, since round 22, the ALLOWLIST below, which replaces the shape-by-shape raw HTML rules of rounds 16 to 21; or a blanked comment that covers a `#` heading line and does not start its line. Since round 22 the allowlist below refuses most of that markup anywhere in a quoted entry, not only on a read span. The block structure (paragraphs, tables, code blocks) is read from the cmarkgfm package (pinned in requirements.txt), never from line rules of this script; without the package the checker stops with exit 2 (setup error), it never falls back. THE ALLOWLIST (#1311 round 22; every item is read from cmark-gfm's own tree, never from line rules; a node type on no list fails closed). A QUOTED entry (the checker's own split, a heading to the next) is "cannot verify" unless ALL of these hold. A1, blocks: every non-blank line of the entry is held by a heading, a paragraph, a thematic break, a list item or a code block that is a child of the document or of a list item; a quote, a table, an HTML block, a link reference definition and any other block is refused, and so is a block nested in a quote (the ruling said only heading, paragraph, thematic break: lists and code blocks stay allowed, because every `- **Answer:** «…»` line of the DEC log and 8 assertions of origin/main need them; a fence that hides text from a reader, math or mermaid, is still refused by its own scan). A2, inlines: inside those blocks only text, a soft or hard break, a code span, emphasis and strong; a link, an image, an autolink (a bare URL too), a footnote reference, strikethrough and raw HTML (a tag, a processing instruction, a declaration, CDATA) are refused; the task-list box GitHub draws (`<input type="checkbox" disabled>`) is allowed only as the first child of a list item, since round 23 (E5), and nothing else of that tag is. A3: the cite's line holds no format character (Cf), and outside its «» quotes no Zl, Zp, no space separator (Zs) but U+0020, no form feed and no vertical tab. A4: after a cite's number only the end of the line, an ASCII space or ")" may follow, or one of . , ; : when the end of the line or an ASCII space follows that mark ("ledger line 2,001" reads as line 2001; a tab, !, ?, ], }, quotes, an entity or markup are refused). A real cite ends with one of ) . , ; : or a space in 891 cases of this repo's *.md files, and with " once. False alarms accepted: a cite in a quote or a table, a link or a bare URL in a quoted entry, a cite followed by ! ? or a tab, a ZWJ emoji on a cite line. Round 23 adds point fixes, each failing closed. E5: the task-list box (`- [ ]`, `- [x]`) is the one `input` the allowlist knows: as the first child of a list item, written as cmark-gfm writes it, and no other attribute or place (the Operator-Execution-Log template needs it: 29 of 29 of its quoted entries were refused for want of it, 20 of 29 are now; the Owner-Decisions-Log has 13 of 427 refused, before and after). E4: a cite number is ASCII digits only (a Bengali 4 looks like 8, and "1" and a Devanagari 2 read as 12 to int()); the same holds for a DEC id. E3: A4 applies after EVERY number of a cite list, not only the last: each comma inside the list must be followed by an ASCII space, so `ledger line 2,001` at the end of a line, `(per ledger line 2,001)` and `ledger lines 2,001, 5` are "cannot verify" (the reader sees line 2001). E2: in a quoted entry any line that, after its container prefixes (quote marks, list markers, indentation) and, since round 24 (F2), an optional task-list box (`[ ]`, `[x]`, `[X]` and blanks, which cmark-gfm takes off the item before it reads a definition), starts with `[label]:` (or with a `[` whose label runs on to the next line) is "cannot verify" as a link reference definition, with no parse of its destination (cmark's destination reaches U+00A0, U+2003, U+3000 and U+0085, which a line rule stops at, and renders nothing for the definition: an item holding one is `<li></li>`). E1 (reshaped by round 24, F1): the allowlist reads cmark's SOURCEPOS render of the draft AS WRITTEN, never the comment-blanked copy (an indented comment line stays in its paragraph, where the blanked copy shows a blank line and an allowed code block). The one html node it holds is an html_block that is a whole comment, up to three spaces of indent, `<!--` to `-->` and only blanks after the arrow on its last line, at the top of the document or as the first child or a later block of a list item (cmark gives an html_block no position, so its lines are read from the source between the blocks that have one, and their count must equal the markers cmark rendered, else the gap's lines are refused whether or not a held range covers them: the position cmark gives a fence in a nested item runs one line past it); every html_inline is refused, a comment too (`ledger<!-- c -->line 2`, `text <!-- c -->`), and so is a marker after the text of a tight item, which may be an inline. The line rule of round 23 stays as a second check. F2 (round 24): any line that starts with `[^` after the same prefixes and box is "cannot verify" as a footnote, and when the draft holds `[^` the allowlist also reads a second render with cmark's footnotes option (the parser GitHub runs; this script's own render has none) and refuses every footnote reference (`<sup>`) and definition (`<section class="footnotes">`) node there. The scan is linear: a text built to cost more than its work budget is "cannot verify" as well. A code fence hides a # line from that split; an entity guillemet FAILs anywhere, code spans and fences included; a backtick fence's info string holds no backtick (an inline triple-backtick span is not a fence). H1 (round 26): a draft whose first line, after an optional BOM, is `---` and that has a later line of `---` or `...` (each line read after trailing spaces, tabs, form feeds and vertical tabs are cut off in rounds 27-28: GitHub takes `--- ` as a fence) opens YAML front matter, which GitHub's file view draws as a table without its YAML comments (a `# ledger line 2` line there is an <h1> to cmark, a heading to the entry split, and shown to no reader): every quote of such a draft, in the block or below it, is "cannot verify: front matter", checked before the entry split, in every mode (at c4a2558c, a git ls-files '*.md' census of quoted front-matter drafts finds 15 open one: 8 fail --strict as cannot verify: front matter, 7 fail first on an empty or unbalanced «» (4 empty, 3 unbalanced), classified by each file's first check(..., strict=True) diagnostic). G1 (round 25): before any entry is read, the heading nodes (h1 to h6, ATX and setext) of cmark's SOURCEPOS render of the draft as written must start at exactly the lines this script's entry split starts an entry at (the first line aside, and a line holding a raw <h1> to <h6> tag, which the allowlist refuses anyway); if they differ (`Card B` over a line holding only "-", an underline indented with a tab, in a quote or an item, CRLF too) every quote of the draft is "cannot verify: heading structure differs from GitHub's", whichever entry it is in, because the cite of the next heading would count for the entry above it. It runs only with sources (the own-source rule), the one mode where the split decides anything. Since #1396 round 4 the entry split renders the draft as written and starts its entries at the heading nodes of that same render, so G1 holds by construction and is inert on the cmark path: it guards the line-rule fallback (_entry_starts_by_rule, used when cmark refuses the text, a case G1 refuses itself, or cmarkgfm is missing, where the run stops with exit 2 at its first render). G2 (round 25): a cite's separators are a space, a tab or a Zs/Zl/Zp whitespace, never a control character (U+001C to U+001F, U+0085, a form feed, a vertical tab: GitHub drops or replaces them), and A3 refuses every control character (category Cc) but a tab, a newline and the CR of a CRLF on the cite's line outside its quotes; inside a quote norm() keeps a control character as it is, so «11\x1cyes» does not match "11 yes" (origin/main asserts that a quote holding a U+0085 or a form feed still matches a source holding the same one).

#1400, #1403: raw HTML above the last quote that this checker cannot read for certain makes every quote of the draft "cannot verify": GitHub may show the next heading and its cite
differently from the render read here, or show a quote struck through, highlighted or hidden. html_runs_past reads cmark's render of the draft up to its last quote and accepts only two
raw shapes (the comment above _H5_KNOWN): a comment that closes, and a tag whose name is no HTML element and has only the characters A-Z, a-z and 0-9 in it, or one of three that are inert (_H5_INERT: base, label, source), a placeholder in prose such as `<N>.md` or `<model>`, which GitHub's sanitizer
drops, with every attribute quote closed and no "<" inside the tag. It refuses every raw tag whose name holds a character outside A-Z, a-z and 0-9 (a custom element such as <relative-time>, which GitHub's sanitizer keeps and whose shadow root shows a date in place of
what it wraps; and <del;>, <rp,>, <del=>: HTML5 keeps the ";" in the name, but GitHub's renderer ends the name there and keeps <del>, 15 characters measured)
and every raw tag whose name is an HTML element (_H5_KNOWN, the obsolete names too: <div>, <del>, <br>,
<details>, <svg>, <video>), start or end tag, any case, and every shape that is neither: a declaration, a processing instruction, CDATA, a bogus comment, a "<" that starts no tag,
an unclosed tag, attribute quote or comment. A raw tag is a tag of the render with raw HTML that the render without it (CMARK_OPT_DEFAULT) does not hold, so cmark's own <p>, <em>, <code>
around a quote are not refused. Why refuse by name and model no tree-builder step: the ruling of 2026-12-10, after five rounds that each found one more effect behind a tag the scan had
called harmless (round 5 compared one "styled?" flag per quote, which a raw <del> around a quote cmark also styles leaves unchanged); refusing too much costs a rewrite of the entry,
accepting a misquote costs a wrong record.
What was measured, 2026-12-10. A misquote is a quote the oracle (cmarkgfm render, html5lib whole-document parse) places under an entry that lacks its cite, beside another quote's cite,
shows styled, or does not show. COMMITTED (in the source repository's tests, not shipped here): a generated corpus (seed 1403, 3,000 drafts written from the shapes of the reviews, among them quotes cmark
styles itself (`*`, `**`, a code span) inside raw style tags opened in one entry and closed in another): the oracle flags 1,255 drafts (custom elements such as <relative-time> and a known name followed by a character such as ";" included);
main (f6e8ca38) accepts 752 of them, 963a40a7 (round 7) accepts 2 and this accepts 0 (the test asserts it). The test fails against main's script and against 963a40a7's.
Cost, measured on the 95 tracked *.md files that hold a quote: 0 refused, because _H5_INERT lets through the three known names that four of them write as a placeholder above a quote
(PHASES.md and docs/workflow/Operator-Execution-Log.md, registers that are never edited, and two work orders); any other known name is refused, a writer renames it or quotes the entry
another way. What the oracle cannot see: a parser that is not html5lib (GitHub's own HTML stage is checked by hand sampling only), and a shape the generators never wrote.

Exit codes: 0 every span found (the count is printed — "0 spans checked" is said, never implied) ·
1 at least one span NOT found (each is printed with its file:line) · 2 setup error (no source at all,
an unreadable or non-UTF-8 file, a ledger line that is not a JSON object). An empty verbatim corpus is a setup error, not a pass: nothing could have matched.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import sys
import tempfile
import unicodedata

SPAN = re.compile(r"«([^«»]*)»")
GUILLEMET = re.compile("[«»]")
ANSWER_LINE = re.compile(r"\*\*Answer:\*\*")
ANSWER_START = re.compile(r"^[ \t>*+-]*\*\*Answer:\*\*")  # an entry's Answer line begins with the label; prose that mentions it is not one
# #1402: the ask fields, the only lines where a quote may match a --card source (read from the comment-blanked line, see ask_lines)
ASK_START = re.compile(r"^[ \t>*+-]*\*\*(?:Question|Options rejected|Asked by):\*\*")
# After its own label an ask line holds no other label (**X:**, __X:__, **X**:): "**Question:** x **Reply:** «…»" reads as a reply
_OTHER_LABEL = re.compile(r"(?:\*\*|__)[^*_\n]{1,60}?(?::(?:\*\*|__)|(?:\*\*|__):)")


# One run of white space is one space. A control character other than a tab, a CR and a newline (U+000B, U+000C, U+001C to U+001F, U+0085) is no space
# to a reader (GitHub drops the first four kinds and shows U+FFFD for the last), so it stays what it is: «11\x1cyes» is not "11 yes" (#1311 round 25, G2).
_NORM_WS = re.compile(r"[^\S\x0b\x0c\x1c-\x1f\x85]+")


def norm(s):
    return _NORM_WS.sub(" ", s).strip()


def load_ledger(path, by_line=None):
    """The ledger's verbatim strings. Given a dict, also fills it {file line (1-based): [that record's strings]}."""
    corpus = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError(f"{path}:{n}: a ledger line must be a JSON object")
            strings = []
            for key in ("verbatim", "answer_verbatim"):
                if rec.get("type") in ("intake", "decision") and isinstance(rec.get(key), str):
                    strings.append(norm(rec[key]))
            strings += [norm(w) for w in his_words(rec) if w.strip()]
            corpus += strings
            if by_line is not None:
                by_line[n] = strings
    return corpus


def load_words(path):
    """A plain-text words file (a HIS-WORDS file): each non-empty line, normalised, is one verbatim string, so a
    quote cannot span two of its lines."""
    with open(path, encoding="utf-8") as fh:
        return [t for t in (norm(line) for line in fh) if t]


def his_words(rec):
    """The record's `his_words` as a list of strings, or [] when absent, of another type, or failing its hash."""
    words = rec.get("his_words")
    if isinstance(words, str):
        words = [words]
    if not isinstance(words, list) or not all(isinstance(w, str) for w in words):
        return []
    if "his_words_sha256" in rec:
        text = "\n".join(words)
        forms = [text, text[1:-1]] if len(text) > 1 and text[0] == "«" and text[-1] == "»" else [text]
        stored = rec["his_words_sha256"]
        try:
            digests = {hashlib.sha256((f + end).encode("utf-8")).hexdigest() for f in forms for end in ("", "\n")}
            matched = isinstance(stored, str) and stored.lower() in digests
        except ValueError:  # a lone surrogate (a JSON "\ud800") has no UTF-8: the words cannot match their hash
            matched = False
        if not matched:
            ts = str(rec.get("ts")).encode("utf-8", "backslashreplace").decode("utf-8")[:40]  # cut, and always encodable
            print(f"[verbatim] his_words_sha256 does not match on the record at ts={ts}: its his_words are skipped",
                  file=sys.stderr)
            return []
    return words


DEC_HEADING = re.compile(r"^#{1,6}[ \t]+DEC-([0-9]+)")


def load_also(path, by_dec=None):
    """The log's verbatim strings. Given a dict, also fills it {DEC number: [that entry's strings]} (#1222: a cite of
    the log can name a DEC id, so only that entry's Answer is the source)."""
    corpus = []
    cur = None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            heading = DEC_HEADING.match(line)
            if heading:
                cur = int(heading.group(1)) if len(heading.group(1)) <= 12 else None
            if ANSWER_LINE.search(line):
                # The log's own entry template has an Answer line «<the owner's words, verbatim, …>».
                # A «<placeholder>» is not his words: counting it would let a draft that quotes the
                # template pass as verbatim (measured on a real Owner-Decisions-Log.md).
                found = [norm(m) for m in SPAN.findall(line)
                         if not (m.strip().startswith("<") and m.strip().endswith(">"))]
                corpus.extend(found)
                if by_dec is not None and cur is not None:
                    by_dec.setdefault(cur, []).extend(found)
    return corpus


# What the entry split reads as a heading: GitHub shows an ATX heading inside a quote or a list item too (also nested, and four spaces in
# under a list item), a setext heading inside a quote or an indented list item, and a raw <h1> to <h6> anywhere in a line. Liberal on
# purpose: an entry split where GitHub shows no heading costs a rewrite, a missed heading costs a cite (#1311 round 4).
_PREFIX = re.compile(r"^[ \t]*(?:(?:>|[-*+](?=[ \t]|$)|\d{1,9}[.)](?=[ \t]|$))[ \t]*)*")
_SPECIAL_FIRST = frozenset("#>-*+<=0123456789\t")  # a line starting with anything else, and with no "<", is plain text
_ATX = re.compile(r"#{1,6}(?:\s|$)")
_RAW_HEADING = re.compile(r"<h[1-6](?=[\s/>]|$)", re.I)
_QUOTES = re.compile(r"^(?:[ \t]*>[ \t]?)*")
_UNDERLINE = re.compile(r"[ \t]*(?:=+|-+)[ \t]*$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
# Every "<!--" is a comment (the base's rule, 5e9f6197): the checker never decides whether a renderer shows one. An
# unterminated comment hides the rest of the draft from the entry split and from the cite scan; entry_sources then makes any
# entry with quotes that holds one a FAIL ("cannot verify"), so the hidden text is never trusted. "<!-->" and "<!--->" are
# complete comments (#1253 S1). A "<!--" where a renderer MAY show it (a code span, a fence, after a backslash) is hidden
# here all the same and the entry is "cannot verify" (#1290 round 3): see comment_in_code().
_TICKS = re.compile(r"`+")
_COMMENT_OPEN = re.compile(r"<!--")
_NEWLINE = re.compile(r"\n")
_NOT_NEWLINE = re.compile(r"[^\n]")
# Within one line a cite's separators are whitespace but a newline and but a control character other than a tab (#1311 round 25, G2): Python's \s also
# matches U+001C to U+001F, U+0085, a form feed and a vertical tab, which a reader does not see as spaces (GitHub drops the first four and shows U+FFFD
# for U+0085); A3 refuses every Cc on the cite's line. A NBSP or an em space stays a separator (origin/main asserts it): A3 refuses a Zs on the line too.
_WS = r"[^\S\n\x00-\x08\x0b-\x1f\x7f-\x9f]"
_ITEM = r"[0-9]+(?:" + _WS + r"*-" + _WS + r"*[0-9]+)?"  # ASCII digits only: \d reads Bengali, Arabic-Indic or full-width digits (E4)
# One number, one range, or a comma list of them. The lookahead refuses "ledger 2026-12-05" (a date is not a range),
# "ledger 1-2-3" and a clock time ("ledger record 02:02:30Z" is not line 2; "ledger line 7756, 16:27:02Z" does not cite
# line 16: the item backtracks, so the list ends at 7756); this is the one lookahead that ends a cite number; (?<!\w): "subledger 2" is not a cite.
# After a comma an item counts only when it ends at a comma, the end of the line (a final "." allowed) or a closing
# bracket (#1243 S3): "ledger line 28, 2 PRs merged" cites 28 only, and "ledger lines 3, 4 and 5" cites 3 (it names a
# narrower source, which is the safe side: a quote from line 4 then FAILs). A bare "record N" is NOT a cite (#1222): committed DEC lines
# list "Recorded in: record N" and would be narrowed; only a form that names the ledger counts ("ledger record N").
_ITEM_END = r"(?=" + _WS + r"*(?:,|\.?\Z|[)\]}]))"
LEDGER_CITE = re.compile(r"(?<!\w)ledger" + _WS + r"+(?:(?:lines?|records?)" + _WS + r"+)?"
                         r"(" + _ITEM + r"(?:" + _WS + r"*," + _WS + r"*" + _ITEM + _ITEM_END + r")*)(?![\w-]|:[0-9])", re.I)
_CLEAN_MARKS = frozenset(".,;:")  # a mark that may follow a cite number when the end of the line or an ASCII space follows the mark (A4, _cite_flaws)
CITE_ITEM = re.compile(r"([0-9]+)(?:" + _WS + r"*-" + _WS + r"*([0-9]+))?")
# The lines whose prose is not a source: a "ledger N" there is a mention, not the entry's cite.
NOT_A_CITE_LINE = re.compile(r"^[ \t>*+-]*(?:\*\*|__)?(?:asked[ -]by|consequence)\b", re.I)
SOURCE_LINE = re.compile(r"^[ \t>*+-]*(?:\*\*|__)?sources?(?:\*\*|__)?:(?:\*\*|__)?[ \t]*(.*)$", re.I)
# A file named on an Answer line counts only if it looks like a words/ledger file; on a `source:` line any file does.
# The name is found per run of path characters, by a pattern with no leading wildcard: one token of 80 KB is linear.
PATH_RUN = re.compile(r"[\w.\\/:-]+")
ANSWER_FILE = re.compile(r"[\w-]\.(?:txt|jsonl)(?![\w-]|\.\w)")
SOURCE_FILE = re.compile(r"[\w-]\.[A-Za-z0-9]{1,8}(?![\w-]|\.\w)")
DEC_ID = re.compile(r"(?<![\w-])DEC-([0-9]+)(?!\w)")
# The closing ";" is optional (#1253 S4): a browser decodes "&laquo" and "&#171" without it. A number must end where it
# ends ("&#1711;" is another character).
ENTITY_GUILLEMET = re.compile(r"&(?:[lr]aquo|#0*(?:171|187)(?!\d)|#[xX]0*(?:ab|bb)(?![0-9a-f]));?", re.I)
# A cite `ledger 1-99999999` must not become a source of the whole ledger by typo, and the set of lines it names
# must stay small: a range reaches at most this many lines past its start. The FAIL label prints the capped range.
MAX_CITE_RANGE = 10000


def flat_pairs(line):
    """True when the line's guillemets are a flat run of «…» pairs (no nesting, no stray », no unclosed «)."""
    seq = GUILLEMET.findall(line)
    return seq == ["«", "»"] * (len(seq) // 2)


def _fence_step(line, fence):
    """(is a fence marker, the fence open after this line): the one fence rule, shared by fence_flags and comment_spans."""
    m = FENCE.match(line) if ("```" in line or "~~~" in line) else None  # no run of three, no fence: skip the regex on most lines
    if m and m.group(1)[0] == "`" and "`" in m.group(2):
        m = None  # a backtick fence's info string holds no backtick: an inline ```a``` is text, not a fence
    if not m:
        return False, fence
    marker = m.group(1)
    if fence is None:
        return True, marker
    if marker[0] == fence[0] and len(marker) >= len(fence) and not m.group(2).strip():
        return True, None
    return True, fence


def fence_flags(lines):
    """For each line, True when it is a code-fence marker or sits inside a fence (pass the lines with comments blanked)."""
    flags, fence = [], None
    for line in lines:
        marker, fence_after = _fence_step(line, fence)
        flags.append(marker or fence is not None)
        fence = fence_after
    return flags


def _indent(line):
    s = line.expandtabs(4)
    return len(s) - len(s.lstrip(" "))


def fence_unsafe(lines):
    """True when a renderer may end a code fence where the checker does not (#1290 round 2). The checker's fence runs to its
    closing marker, or to the end of the entry. A fence opened inside a list item ends where the item ends (a later line
    indented less than the opener, or the end of the file), and the text after that is NOT code: a comment there is hidden,
    but the checker reads it as fenced text and counts a cite inside it. Fail closed: a fence that never closes, or a
    non-blank line inside it (its closer too) that is indented less than its opener, makes the entry "cannot verify".
    Pass the lines with their comments blanked."""
    fence, base = None, 0
    for line in lines:
        _marker, after = _fence_step(line, fence)
        if fence is not None and line.strip() and _indent(line) < base:
            return True
        if fence is None and after is not None:
            base = _indent(line)
        fence = after
    return fence is not None


def _line_info(line):
    """What the entry split needs to know of one line, from its text alone (so the split can remember it per distinct line):
    (inside a container, starts a list item, indent, end of an ATX marker or -1, the raw <h1> to <h6> span or None, quote depth,
    indent of the line's rest when it is an underline, else -1, where its content starts when it opens a list item)."""
    pm = _PREFIX.match(line)
    pre = pm.group().strip(" \t")
    body = line[pm.end():]
    am = _ATX.match(body) if "#" in body else None
    rm = _RAW_HEADING.search(line) if "<" in line else None
    urind = -1
    if "-" in line or "=" in line:
        rest = line[_QUOTES.match(line).end():]
        if _UNDERLINE.match(rest):
            urind = len(rest) - len(rest.lstrip(" "))
    indent = _indent(line) if "\t" in line else len(line) - len(line.lstrip(" "))
    if rm and line.count("`", 0, rm.start()) % 2 and "`" in line[rm.end():]:
        rm = None  # inside a closed code span: GitHub shows the tag as code
    return (bool(pre), bool(pre.strip(">")), indent, pm.end() + am.end() if am else -1,
            (rm.start(), rm.end()) if rm else None, pre.count(">"), urind, pm.end())


def entry_starts(lines, marks=None, raw=None):
    """For each line, the 0-based index of the line its entry began at: a line where cmark-gfm (GitHub's parser) starts a heading node (h1 to
    h6, ATX or setext; a setext entry begins at its paragraph's first line), read from cmark's SOURCEPOS render (#1396 round 4: a hand-written
    CommonMark split did not converge in rounds 0 to 3), or a line holding a raw <h1> to <h6> tag outside a code block and a closed code span,
    which that render omits as raw HTML (the allowlist refuses such a tag in a quoted entry; G1 exempts the line); a code block ends no later
    than the list item or quote that holds it (#1396 round 5, _code_lines: cmark's position for a fence still open when its container ends
    runs one line past it, onto a raw heading line GitHub draws). Pass the lines with their
    HTML comments blanked (a raw tag inside a comment starts no entry) and raw, the draft as written, whose render is read: GitHub shows that
    text, and the blanked copy parses differently where a comment sits in a paragraph or an item (round 24, F1: `- <!-- c -->` blanked is an
    empty item, a setext underline). A "#" line inside a real comment is an HTML block there, no heading; where this script's comment model
    and cmark's differ, comment_model_differs refuses the draft. raw None: the lines joined are rendered (once per draft: G1 and the
    allowlist read the same render). Given a list, marks gets (line, start col, end col) for each piece of a line the split read: an ATX
    marker (from the line's start to past the "#" run and one blank) or a setext underline (the whole line). Without cmarkgfm, or for a
    text cmark refuses, the line rules of _entry_starts_by_rule decide."""
    text = "\n".join(lines) if raw is None else raw
    try:
        html = _last_render(text, "CMARK_OPT_SOURCEPOS")  # G1 and the allowlist read this same render
        if html is None:
            html = _cmark_html(text, "CMARK_OPT_SOURCEPOS")
    except (SetupError, _TooMuch):
        return _entry_starts_by_rule(lines, marks)
    offs = [0]
    for line in lines:
        offs.append(offs[-1] + len(line) + 1)
    first, _last, total = _line_offsets(text)  # cmark also ends a line at a lone CR; its line n is text[first(n):_last(n)]

    def ours(n):
        return bisect.bisect_right(offs, first(min(n, total))) - 1

    heads, under = {0}, _underlines(text, html)
    for m in _HEADING_NODE.finditer(html):
        a, col, b = int(m[1]), int(m[2]), int(m[3])
        i = ours(a)
        heads.add(i)
        if marks is None:
            continue
        if a == b:  # an ATX heading: cmark's start column is its first "#" (the bytes before it are container marks and blanks, all ASCII)
            k = first(a) - offs[i] + col - 1
            am = _ATX.match(lines[i], k)
            marks.append((i, 0, am.end() if am else len(lines[i])))
        else:  # setext: the underline line(s), see _underlines
            for u in under(a, b):
                marks.append((ours(u), 0, len(lines[ours(u)])))
    code = None
    for i, line in enumerate(lines):
        if "<" in line and i not in heads and _line_info(line)[4]:
            if code is None:  # sorted and disjoint: one bisect per raw line (#1396 r5: a scan of every block per line was quadratic)
                code = [(ours(x), ours(y)) for x, y in _code_lines(html)]
                code_at = [x for x, _y in code]
            k = bisect.bisect_right(code_at, i) - 1
            if k < 0 or i > code[k][1]:
                heads.add(i)
    starts, cur = [], 0
    for i in range(len(lines)):
        if i in heads:
            cur = i
        starts.append(cur)
    return starts


def _entry_starts_by_rule(lines, marks=None, raw=None):
    """entry_starts as origin/main 8b4de552 had it, from line rules alone: the split when cmark-gfm is not installed or refuses the text (a
    draft G1 then refuses, and a run without cmarkgfm stops with exit 2 at its first render). An ATX heading outside a code fence (also inside
    a quote or a list item, and indented four spaces or more under a list item), a raw <h1> to <h6>, or a setext heading (a "===" or "---"
    line under a paragraph, also inside a quote, or indented under a list item; the entry then begins at the paragraph's first line). raw is
    not read: the lines decide."""
    starts, cur, para, list_open, list_off, seen, lfence = [], 0, None, False, 0, {}, None
    for i, (line, fenced) in enumerate(zip(lines, fence_flags(lines))):
        if fenced or not line.strip(_BLANK_CHARS):
            para = None
            starts.append(cur)
            continue
        lead = line.lstrip(" ")
        if lfence and len(line) - len(lead) < list_off:
            lfence = None  # the list item that held the fence has ended
        if lfence or (list_open and len(line) - len(lead) > 3 and lead.startswith(("```", "~~~"))):
            # a code fence indented under a list item (fence_flags reads three spaces at most): its lines are code, not headings
            if lfence and lead.startswith(lfence):
                lfence = None
            elif not lfence:
                lfence = lead[:3]
            para = None
            starts.append(cur)
            continue
        if lead[:1] not in _SPECIAL_FIRST and "<" not in line:  # a plain text line: only the paragraph and list state move
            indent = len(line) - len(lead)
            if para is None or para[1]:
                para = (i, 0, False) if indent <= 3 or list_open else None
            if not indent:
                list_open = False
            starts.append(cur)
            continue
        info = seen.get(line)
        if info is None:
            info = seen[line] = _line_info(line)
        container, has_list, indent, atx, tag, qd, urind, content = info
        hit = (0, atx) if atx >= 0 and (container or indent <= 3 or (list_open and indent - list_off <= 3)) else tag
        if hit:
            cur, para = i, None
            if marks is not None and hit is not tag:  # a raw tag is the heading itself: nothing to be hidden from the split
                marks.append((i, hit[0], hit[1]))
        else:
            used = False
            if para is not None and urind >= 0:
                used = True
                if para[1] == qd and not has_list and (urind >= 2 if para[2] else urind <= 3):
                    for j in range(para[0], i):
                        starts[j] = para[0]
                    cur = para[0]
                    if marks is not None:
                        marks.append((i, 0, len(line)))
                para = None  # an underline that is no setext one is a thematic break
            elif urind >= 0 and re.fullmatch(r"-{3,}", line[_QUOTES.match(line).end():].strip(" \t")):
                used = True  # a standalone thematic break cannot begin a setext paragraph
            if not used and (para is None or has_list or para[1] != qd):
                para = (i, qd, has_list) if (container or indent <= 3 or list_open) else None
        if has_list:
            list_open, list_off = True, content
        elif not container and indent == 0:
            list_open = False
        starts.append(cur)
    return starts


def _num(digits):
    return int(digits) if len(digits) <= 12 else 10 ** 12  # int() refuses 4,300+ digits; 10**12 is past any file


_HTML5_EARLY_CLOSE = "--!>"  # HTML5's comment end bang state: "--!>" ends a comment too; cmark-gfm's html_block and inline comment do not


def comment_ends_early(text, start, end):
    """True when the comment text[start:end] (from its "<!--" to its "-->", or to the end of the text) holds "--!>" (#1396 round 6). GitHub's
    HTML5 stage ends the comment there, while cmark-gfm and comment_spans end it at the "-->": the text between is hidden to this script and
    shown to a reader (`<!-- x --!>`, then `<h2>B</h2>`, then `-->`), so the draft is "cannot verify". The one rule comment_spans' users share:
    comment_model_differs refuses the draft, and _comment_blocks holds no such comment as a whole html_block. HTML5's other ends ("<!-->",
    "<!--->", and "<!-->" inside a comment) each hold "-->", which comment_spans already reads. Linear."""
    return text.find(_HTML5_EARLY_CLOSE, start + 4, end) >= 0


def comment_spans(text):
    """[(start, end, closed)] for every "<!--" outside an earlier comment. "<!-->" and "<!--->" are complete comments
    (#1253 S1); any other runs to the next "-->", or to the end of the text (closed False). No code span, fence or escape
    exempts one: that was a guess at a renderer, and each guess (#1290 r0 to r2) left a shape that hid a cite. Linear.
    A span is cmark's comment: one that holds "--!>" ends earlier on GitHub, and comment_ends_early names it for the refusal."""
    out, i, n = [], 0, len(text)
    while True:
        m = _COMMENT_OPEN.search(text, i)
        if not m:
            return out
        a = m.end()
        if text.startswith(">", a):
            b, closed = a + 1, True
        elif text.startswith("->", a):
            b, closed = a + 2, True
        else:
            j = text.find("-->", a)
            b, closed = (n, False) if j < 0 else (j + 3, True)
        out.append((m.start(), b, closed))
        i = b


def blank_comments(text, spans=None):
    """The text with every comment replaced by spaces (newlines kept, so line numbers hold)."""
    spans = comment_spans(text) if spans is None else spans
    if not spans:
        return text
    parts, last = [], 0
    for a, b, _closed in spans:
        parts.append(text[last:a])
        seg = text[a:b]
        parts.append(_NOT_NEWLINE.sub(" ", seg) if "\n" in seg else " " * len(seg))
        last = b
    parts.append(text[last:])
    return "".join(parts)


def comment_in_code(text, spans=None):
    """True when a comment opener sits where a renderer MAY show it as text: on a line with a backtick before it and one
    after it (a code span, or a backtick in an attribute or a URL), on a fence line or inside a fence, or right after a
    backslash. blank_comments hides it anyway; the entry is then "cannot verify", because a reader may see a cite the
    checker did not read (#1290 round 3, #1243 S1). Coarse on purpose: a false alarm costs a rewrite, a miss costs a cite.
    Linear: line bounds and backticks are indexed once, each opener is found by bisect."""
    spans = comment_spans(text) if spans is None else spans
    if not spans:
        return False
    newlines = [m.start() for m in _NEWLINE.finditer(text)]
    ticks = [m.start() for m in _TICKS.finditer(text)]
    fenced = fence_flags(blank_comments(text, spans).split("\n"))
    for start, _end, _closed in spans:
        k = bisect.bisect_left(newlines, start)  # the opener's 0-based line
        lo = newlines[k - 1] + 1 if k else 0
        hi = newlines[k] if k < len(newlines) else len(text)
        at, first, last = (bisect.bisect_left(ticks, x) for x in (start, lo, hi))
        if fenced[k] or text[start - 1:start] == "\\" or (at > first and last > at):
            return True
    return False


# Markup GitHub's renderer hides or shows differently, and a comment that blanks text GitHub shows (#1307, from #1290's review).
# The rule (the lead's ruling on #1311): the hiding check applies only to the spans the checker READS: each «» quote, each cite or
# source name the checker extracts, and the heading lines its entry split uses. An entry is "cannot verify" when one of those spans
# sits in, or holds, a construct a renderer hides (raw HTML including a processing instruction, a declaration and CDATA; a link
# destination or title; a link reference definition; an image's alt text; an attribute value). The same construct anywhere else
# changes nothing the checker verifies and is left alone. No renderer emulation: this is a coarse scan that fails closed on what it
# cannot parse, and a false alarm costs a rewrite where a miss costs a cite.
# Linear time: every scan below moves forward over the text once, a failed attempt is charged to a work budget, and a text built
# to cost more than that budget is "cannot verify" too (a real entry never comes near it).
class _TooMuch(Exception):
    """The scan spent more than its budget: the text is shaped to cost more than linear time."""


_HTML_START = re.compile(r"<[A-Za-z/!?]")
_TAG_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_ATTR_NAME = re.compile(r"[ \t\n]+[A-Za-z_:][A-Za-z0-9_.:-]*")
_ATTR_EQ = re.compile(r"[ \t\n]*=[ \t\n]*")
_ATTR_BARE = re.compile(r"[^\s\"'=<>`]+")
_TAG_CLOSE = re.compile(r"[ \t\n]*/?>")
_END_TAG = re.compile(r"[ \t\n]*>")
_BLANK_CHARS = " \t\r"  # what CommonMark calls blank: a space, a tab, a CR; str.strip() also eats U+00A0, U+3000, a form feed and a VT
_BLANK = re.compile(r"\n[ \t]*\n")
_WSNL = re.compile(r"[ \t]*(?:\n[ \t]*)?")
_ANGLE_BODY = re.compile(r"[^<>\n\\]*(?:\\[^\n][^<>\n\\]*)*")
_RAW_CHUNK = re.compile(r"[^\s()\\]*(?:\\\S?[^\s()\\]*)*")
_TITLE_BODY = {'"': re.compile(r"[^\"\\]*(?:\\[\s\S][^\"\\]*)*"), "'": re.compile(r"[^'\\]*(?:\\[\s\S][^'\\]*)*"),
               "(": re.compile(r"[^()\\]*(?:\\[\s\S][^()\\]*)*")}
_TITLE_CLOSE = {'"': '"', "'": "'", "(": ")"}
_DEF_START = re.compile(r"^[ \t]*(?:(?:>|[-*+]|\d{1,9}[.)])[ \t]*)*\[", re.M)
_NONSPACE = re.compile(r"\S+")
_HAS_SPACE = re.compile(r"\s")
_LABEL_BODY = re.compile(r"[^\[\]\\]*(?:\\[\s\S][^\[\]\\]*)*")
_TITLE_SEP = re.compile(r"[ \t]+|[ \t]*\n[ \t]*")
_EOL = re.compile(r"[ \t]*(?:\n|\Z)")
_BLANK_LINE = re.compile(r"\n[ \t]*(?=\n)")
_INDENTED = re.compile(r"(?: {4}|\t)[ \t]*\S")
_DOLLARS = re.compile(r"\\[\s\S]|\$+")
MAX_PAREN_DEPTH = 32  # cmark's own limit on parentheses nested in a raw link destination


def _code_ranges(text, nl):
    """Sorted [(start, end)] of what a renderer shows as code: each line inside a fence (or a fence marker) and each inline code
    span (a backtick run closed by the next run of the same length, in the same paragraph). One pass over the lines and one over
    the backtick runs; a run on a fenced line opens nothing."""
    lines = text.split("\n")
    flags = fence_flags(lines)
    out, pos, starts = [], 0, []
    for line, fenced in zip(lines, flags):
        starts.append(pos)
        if fenced:
            out.append((pos, pos + len(line)))
        pos += len(line) + 1
    blank_at = [m.start() for m in _BLANK.finditer(text)]
    opener = None  # (start, length, end) of the run that may open a span
    for m in _TICKS.finditer(text):
        s, e = m.span()
        if flags[bisect.bisect_right(starts, s) - 1]:
            continue
        if opener and bisect.bisect_left(blank_at, opener[2]) < bisect.bisect_left(blank_at, s):
            opener = None  # a blank line ends the paragraph: the opener was a literal backtick run
        if opener is None:
            opener = (s, e - s, e)
        elif e - s == opener[1]:
            out.append((opener[0], e))
            opener = None
    out.sort()
    return out


def _paragraph_ends(text):
    """(blank-line starts, ext): for the blank line k, ext[k] is where the block that ends there really ends: the blank line itself,
    or, when the chunk after it is indented four spaces or a tab (a footnote's continuation), the end of the indented chunks that
    follow. Computed right to left once, so a definition costs one bisect."""
    blanks = [(m.start(), m.end() + 1) for m in _BLANK_LINE.finditer(text)]
    starts = [b[0] for b in blanks]
    count, n = len(blanks), len(text)
    ext = [0] * count
    for k in range(count - 1, -1, -1):
        p, q = blanks[k]
        r = starts[k + 1] if k + 1 < count else n
        if q >= r or not text[q:r].strip(_BLANK_CHARS + "\n"):
            ext[k] = ext[k + 1] if k + 1 < count else p
        elif _INDENTED.match(text, q):
            ext[k] = ext[k + 1] if k + 1 < count else n
        else:
            ext[k] = p
    return starts, ext


def _in_ranges(ranges, starts, p):
    k = bisect.bisect_right(starts, p) - 1
    return k >= 0 and p < ranges[k][1]


def _footnote_regions(text, foot):
    """[(start, end, what)] for every footnote definition, referenced or not (#1311 round 6). foot is [(start of "[", end of the
    label)] for each "[^label]:" definition. The region runs to the end of the definition's paragraph, or, when indented chunks
    follow it, to the end of those (its continuation). Whether GitHub shows a footnote turns on how cmark parses each reference
    (an escape, a link, an attribute, a code block, a reference title all hide one), so the checker no longer models it: a read
    span in any definition is "cannot verify", and a rewrite that cites outside the definition clears it."""
    starts, ext = _paragraph_ends(text)
    n, out = len(text), []
    for a, le in foot:
        k = bisect.bisect_left(starts, le)
        out.append((a, max(ext[k] if k < len(starts) else n, le + 2),
                    "a footnote definition (GitHub shows or drops it by how a reference parses)"))
    return out


_MATH_WHAT = "a math span ($...$ or $$...$$, a math fence; MathJax can hide text in it)"
# A fence whose first info word names a drawn language is read as math (fail closed). GitHub renders mermaid, geojson, topojson and stl
# fences as a drawing and hides their text, as MathJax can hide a math span's. That the drawing is rendered is INFERRED from the
# highlight class (highlight-source-mermaid, -stl, -json: gh api markdown, #1311 r16 to r19 reviews), not seen in a browser.
# The rule is a deliberate fail-closed SUPERSET of GitHub's renderer lookup (its name, extension and basename steps, measured
# 2026-12-08, POST /markdown): three rounds in a row (r16, r17, r18) GitHub's lookup was wider than a model of it, so the word is not
# modelled any more. The first info word (cmark's, entities decoded) hides its fence when
#   - it is exactly "math" (raw, as GitHub: math is a <math-renderer>; Math, MATH, .math, math,foo and math/ are a plain pre), or
#   - its lowercase CONTAINS one of mermaid, mmd, stl, geojson, topojson (mermaid/, x.mmd/, .stl/ and STLA draw on GitHub; .stl,x is shown as code).
# The cost is a false alarm: a word GitHub shows as code but that holds a token (mermaid-js, mermaidjs, .stl,x, castle) is "cannot
# verify" too, and the cite inside such a fence must be moved out of it. Tests: FAIL_CLOSED_BY_DESIGN lists those words.
_HIDING_FENCE_TOKENS = ("mermaid", "mmd", "stl", "geojson", "topojson")


def _hiding_fence(lang):
    """True when the lowercased first info word holds a _HIDING_FENCE_TOKENS token (a fail-closed superset of GitHub's lookup)."""
    word = lang.lower()
    return any(t in word for t in _HIDING_FENCE_TOKENS)


_DETAILS_TAG = re.compile(r"<(/?)details\b", re.I)
_TABLE_WHAT = "a table (GitHub drops the cells past the header's column count)"
_DETAILS_WHAT = "a <details> block (a renderer folds it until it is clicked)"

# Which text is one paragraph, one table or code is not decided here by line rules: it is read from cmark-gfm, the library GitHub
# renders with (#1311 round 10: nine rounds of hand-written block rules each left a shape that failed open). The draft is rendered
# with source positions on, and the block tags of that HTML (each with its first and last line) are the block structure the math and
# table scans below use. Raw HTML is not rendered (no unsafe option), so no text of the draft can put a tag into what is parsed.
_LINE_BREAK = re.compile(r"\r\n|\r|\n")  # cmark's line ends: its sourcepos numbers lines by these, ours by "\n" alone
_AST_INLINE = ("p", "h1", "h2", "h3", "h4", "h5", "h6", "li")  # the blocks whose own text holds inline markup (a tight item's text is the li's)
# One block tag of cmark's HTML: its source positions (first line, last line and last column are used) and, for a code block, the
# first word of its info string. cmark escapes every < > & and " in the text and in an attribute value, so no text of the draft can
# write a tag or an attribute of its own into that HTML.
_AST_TAGS = {True: r'(table|pre|p|h[1-6]|li)', False: r'(table|pre)'}  # with and without the blocks only the dollar scan reads
_AST_TAG = {k: re.compile(r'<' + v + r' data-sourcepos="(\d+):\d+-(\d+):(\d+)"(?: lang="([^"]*)")?[^>]*>') for k, v in _AST_TAGS.items()}


class SetupError(Exception):
    """The checker cannot run here: the cmark-gfm binding (cmarkgfm, pinned in requirements.txt) is not installed."""


_LAST_RENDER = {}  # option -> (text, html) of the last render with it; one draft at a time, so one slot per option


def _last_render(text, option):
    """The kept render of text with option, or None: the entry split, G1 and the allowlist each read the SOURCEPOS render of one draft."""
    last = _LAST_RENDER.get(option)
    return last[1] if last is not None and last[0] == text else None


def _cmark_html(text, option="CMARK_OPT_UNSAFE"):
    """The draft rendered by cmark-gfm (GitHub's parser) with the option named (several joined by "|"). _TooMuch when cmark refuses the text."""
    try:
        import cmarkgfm
        from cmarkgfm.cmark import Options
    except ImportError as e:
        raise SetupError("setup error: cmarkgfm is not installed (pip install -r requirements.txt)") from e
    html = _last_render(text, option)
    if html is not None:
        return html  # parse a draft once
    try:
        opts = 0
        for name in option.split("|"):
            opts |= getattr(Options, name)
        html = cmarkgfm.github_flavored_markdown_to_html(text, options=opts)
    except (ValueError, UnicodeError):
        raise _TooMuch()
    _LAST_RENDER[option] = (text, html)
    return html


def ast_blocks(text, inline=True, html=None):
    """[(tag, start, end, lang)] in document order for the paragraphs, headings, list items, tables and code blocks of the draft,
    from GitHub's own parser (cmark-gfm with the table, strikethrough, autolink and tasklist extensions GitHub turns on). start and
    end are offsets into text: the first character of the block's first line and the end of its last line (cmark counts a lone CR
    as a line end too, so its line numbers are turned into offsets by its own rule, not ours). A block cmark ends at column 0 of a
    line ends on the line before. inline=False leaves out the paragraphs, headings and list items (only the dollar scan reads those).
    A draft cmark refuses is _TooMuch: nothing is known about it. html is cmark's SOURCEPOS output for text when the caller has it."""
    html = _cmark_html(text, "CMARK_OPT_SOURCEPOS") if html is None else html
    found = list(_AST_TAG[inline].finditer(html))
    if not found:
        return []
    first, last, total = _line_offsets(text)
    out = []
    for m in found:
        tag, a, b, col, lang = m[1], int(m[2]), int(m[3]), int(m[4]), m[5] or ""
        if col == 0 and b > a:
            b -= 1
        out.append((tag, first(min(a, total)), last(min(b, total)), lang))
    return out


def _line_offsets(text):
    """(first, last, total): first(n) and last(n) are the offsets of the start and the end of cmark's line n (1-based; a lone CR ends a
    line for cmark as it does not for the checker), total the number of lines."""
    breaks = [(m.start(), m.end()) for m in _LINE_BREAK.finditer(text)]
    total = len(breaks) + 1

    def first(line):
        return breaks[line - 2][1] if line > 1 else 0

    def last(line):
        return breaks[line - 1][0] if line <= len(breaks) else len(text)

    return first, last, total


# cmark finalizes a fenced code block and a setext heading on the line that closes them (blocks.c finalize: end_line is the line being read), so
# their SOURCEPOS end runs one line late when a line follows ("a\n---\nb" is 1:1-3:1; "- ```" then "<h2>B</h2>" puts the pre at 1:3-2:10 and its
# item at 1:1-1:5). Every other block ends on the line before the one that closed it. #1396 round 5 reads both ends from these two helpers.
_BLOCK_START = re.compile(r' data-sourcepos="(\d+):')
_CODE_OR_CONTAINER = re.compile(r'<(/?)(pre|li|blockquote)\b(?: data-sourcepos="(\d+):\d+-(\d+):(\d+)")?')


def _underlines(text, html):
    """under(a, b) -> the cmark line numbers of the underline of the setext heading cmark places at a..b in text (html is its SOURCEPOS render).
    Line b, unless b > a + 1 and line b - 1 is underline-shaped (cmark ended the heading on the line after its underline): then line b - 1, and
    line b too only when it is underline-shaped and starts no block of its own (a tight item's "===" after the heading has no node)."""
    first, last, _total = _line_offsets(text)
    blocks = None

    def under(a, b):
        nonlocal blocks
        if b > a + 1 and _line_info(text[first(b - 1):last(b - 1)])[6] >= 0:
            if blocks is None:
                blocks = {int(x[1]) for x in _BLOCK_START.finditer(html)}
            if _line_info(text[first(b):last(b)])[6] < 0 or b in blocks:
                return [b - 1]  # line b is no underline, or a block (an <hr>, an item) starts on it
            return [b - 1, b]
        return [b]

    return under


def _code_lines(html):
    """Sorted, disjoint [(first, last)] cmark lines of the code blocks in html (cmark's SOURCEPOS render), each ended no later than the list
    item or quote that holds it (a fence still open when its container ends is finalized on the next line, past the container). Linear."""
    out, ends = [], []  # ends: the last line of each open container, itself no later than its parent's
    for m in _CODE_OR_CONTAINER.finditer(html):
        if m[1]:
            if m[2] != "pre" and ends:
                ends.pop()
            continue
        a, b = (int(m[3]), int(m[4]) - (int(m[5]) == 0 and int(m[4]) > int(m[3]))) if m[3] else (0, 1 << 30)
        if ends:
            b = max(a, min(b, ends[-1]))
        if m[2] != "pre":
            ends.append(b)
        elif out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _skip_tag(html, i):
    """The end of the tag that starts at html[i] ("<" and a letter or "/"): the next ">" outside a quoted attribute value (a quote counts
    only right after "="), or the end of the text."""
    quote, prev = None, ""
    for j in range(i + 1, len(html)):
        c = html[j]
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'" and prev == "=":
            quote = c
        elif c == ">":
            return j + 1
        if not c.isspace():
            prev = c
    return len(html)


def _cmark_comments(html):
    """The HTML comments in cmark-gfm's own HTML output (raw HTML kept), in order, each as written; None when one never closes. cmark
    escapes every "<" of text, so a "<!--" here is raw HTML: a comment, or the inside of a tag's attribute value (skipped as a tag)."""
    out, i, n = [], 0, len(html)
    while True:
        i = html.find("<", i)
        if i < 0:
            return out
        if html.startswith("<!--", i):
            a = i + 4
            if html.startswith(">", a):
                b = a + 1
            elif html.startswith("->", a):
                b = a + 2
            else:
                j = html.find("-->", a)
                if j < 0:
                    return None
                b = j + 3
            out.append(html[i:b])
            i = b
        elif html.startswith("<![CDATA[", i):
            j = html.find("]]>", i)
            i = n if j < 0 else j + 3
        elif html.startswith("<?", i):
            j = html.find("?>", i)
            i = n if j < 0 else j + 2
        elif html.startswith("<!", i):
            j = html.find(">", i)
            i = n if j < 0 else j + 1
        elif i + 1 < n and (html[i + 1].isalpha() or html[i + 1] == "/"):
            i = _skip_tag(html, i)
        else:
            i += 1


def comment_model_differs(text, spans=None):
    """True when this script's comment model (comment_spans) and GitHub's parser disagree about the comments of the draft (#1311 round 14).
    The one fail-closed rule the shape-by-shape fixes of rounds 1 to 13 were each missing: cmark-gfm renders the draft with raw HTML kept,
    and the comments in that HTML are the real ones (a raw HTML block or inline HTML that is a comment). A "<!--" that cmark reads as
    text (a code span, an indented code block, a link destination or title, an attribute value) is no comment there, and one cmark
    reads as a comment while this script does not see it cannot happen (a comment starts with "<!--"). The two lists must be the same
    comments in the same order, each unclosed one counts as a difference; any difference is "cannot verify: comment markup is ambiguous".
    The scans after it (backtick, dollar, tag, link) then read a draft whose blanked comments are the real ones. No comment: no parse.
    A comment that holds "--!>" (comment_ends_early, #1396 round 6) is a difference too: GitHub's HTML5 stage ends it there, cmark does not."""
    spans = comment_spans(text) if spans is None else spans
    if not spans:
        return False
    if any(not closed or comment_ends_early(text, a, b) for a, b, closed in spans):
        return True
    try:
        seen = _cmark_comments(_cmark_html(text))
    except _TooMuch:
        return True
    return seen is None or seen != [text[a:b] for a, b, _closed in spans]


_H5_TAG_NAME = re.compile(r"[^\t\n\f\r />]*")
_H5_SKIP = re.compile(r"[\t\n\f\r /]*")
_H5_ATTR_NAME = re.compile(r"[^\t\n\f\r />=]*")
_H5_BLANKS = re.compile(r"[\t\n\f\r ]*")
_H5_UNQUOTED = re.compile(r"[^\t\n\f\r >]*")
_H5_NAME_OK = re.compile(r"[A-Za-z0-9]+")  # a raw tag name that GitHub and HTML5 read alike; any other character may end the name on one of them
_H5_TAG_OPEN = re.compile(r"<(/?)([A-Za-z])|<[!?]|</")
_H5_COMMENT_END = re.compile(r"--!?>")
# THE RULE (#1403 round 6, the lead's ruling under standard section 5 after five rounds on one defect class). Each round found one more way HTML5 or GitHub shows
# a quote differently from the render the checker reads: foreign content, a <video>, <select> or <details>, CDATA, a void tag after an <svg>, an inline tag
# left open that HTML5 never closes, one that cmark also styles around the quote. Every fix modelled one more tree-builder step, and the next review found the step
# after it. So the scan models none: above the last quote, raw HTML may be only
#   - a comment that closes (`-->` or `--!>`; `<!-->` and `<!--->` are whole comments), and
#   - a tag whose name is NOT an HTML element name and is only A-Z, a-z and 0-9 (a "-" makes a custom element, GitHub keeps <relative-time>, which shows a date and not its content;
#     a ";" or "," or any other character after a known name, as in <del;>, is read by HTML5 as part of the name and by GitHub as the end of it: <del> is kept), with its attributes tokenized to the closing ">", every quote closed and no "<" inside the tag. Such a tag
#     is what a placeholder in prose is (`<N>.md`, `<model>`, `<job name>`): cmark passes it through, GitHub's sanitizer drops it, and the tree builder treats an
#     unknown element as an ordinary inline one that nothing closes through a special element, so it reaches no heading, no cite and no quote.
# Every other raw shape is refused: a start or end tag with a name in _H5_KNOWN (the HTML Standard's element names, the obsolete ones it still parses and the
# foreign-content names), a declaration, a processing instruction, CDATA, a bogus comment, a "<" that starts no tag, an unclosed tag, attribute quote or comment.
# Which tags are raw: cmark writes tags of its own in the same render (<p>, <h3>, <em>, <code>, <del>, <a>, <table>...), and a raw `<del>` reads the same as
# its own, so the cut is rendered twice, with raw HTML (CMARK_OPT_UNSAFE) and without (CMARK_OPT_DEFAULT, where each raw chunk becomes a comment), and the raw
# tags are the tags of the first render that the second does not hold, as a multiset of the exact tag texts. What this costs is an honest draft refused where
# its writer can quote the entry another way, or write the placeholder as a name no element has; main accepts the misquotes this refuses.
# _H5_KNOWN: every element name the HTML Standard gives a rule of its own (the tree builder's "special" and formatting lists, the raw-text, RCDATA and void
# names, the table, form, ruby and media names, the obsolete ones it still parses), plus the names that are special only in foreign content.
_H5_KNOWN = frozenset("""a abbr acronym address annotation annotation-xml applet area article aside audio b base basefont bdi bdo bgsound big blink blockquote
body br button canvas caption center cite code col colgroup data datalist dd del desc details dfn dialog dir div dl dt em embed fieldset figcaption
figure font footer foreignobject form frame frameset h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe image img input ins isindex kbd keygen label
legend li link listing main map mark marquee math menu menuitem meta meter mi mn mo ms mtext multicol nav nextid nobr noembed noframes noscript object
ol optgroup option output p param picture plaintext pre progress q rb rbc rp rt rtc ruby s samp script search section select semantics slot small
source spacer span strike strong style sub summary sup svg table tbody td template textarea tfoot th thead time title tr track tt u ul var video
wbr xmp""".split())
# The few known names that are accepted anyway (the ruling of 2026-12-10 on the cost: 4 of the 96 quoted files write one as a placeholder above a quote, and two of them are
# registers that are never edited). Each was measured (test_verbatim_check.py, R1403_R7_GITHUB holds GitHub's own output) and tested against the oracle: <base> and <source> are void,
# so they hold nothing, and an unclosed <label> wraps phrasing content that no browser styles; none moves a heading, a cite or a quote or styles one, in html5lib (the oracle) or
# on GitHub (<base> and <label> are dropped; <source> is kept, still void, with only its media, srcset, title and id attributes). Adding a name needs the same measurement, so a test fails when this set holds any other.
_H5_INERT = frozenset(("base", "label", "source"))


def _h5_tags(html):
    """The tags of a render as [(lowercase name, exact text)], or None when its raw HTML is not one of the shapes above (the unclosed ones and the "<" that
    starts no tag, a declaration, a processing instruction, CDATA, a bogus comment, an unclosed comment). cmark escapes every "<" of text, so each "<" left is a
    tag, a comment or raw HTML. Closed comments are skipped. Linear: it moves forward only."""
    i, n = 0, len(html)
    tags = []
    while True:
        i = html.find("<", i)
        if i < 0:
            return tags
        if html.startswith("<!--", i):  # a comment ends at --> or --!> (comment_ends_early), and "<!-->", "<!--->" are whole comments
            if html.startswith(">", i + 4):
                i += 5
            elif html.startswith("->", i + 4):
                i += 6
            else:
                m = _H5_COMMENT_END.search(html, i + 4)
                if not m:
                    return None
                i = m.end()
            continue
        m = _H5_TAG_OPEN.match(html, i)
        if not m or m.group(2) is None:
            return None
        a = i + 1 + len(m.group(1))
        j = _H5_TAG_NAME.match(html, a).end()  # the name, after "<" or "</"
        tname = html[a:j]
        if tname.isascii():  # HTML5 lowers ASCII only ("\u212a" is not "k")
            tname = tname.lower()
        while True:
            j = _H5_SKIP.match(html, j).end()
            if j >= n:
                return None
            if html[j] == ">":
                break
            k = _H5_ATTR_NAME.match(html, j).end()
            if k == j:
                # a "=" where a name starts: HTML5 takes it into the name, here it is a name of its own and the loop reads the rest
                # (the tag ends at the same ">" either way); this also keeps the loop moving
                k = j + 1
            j = _H5_BLANKS.match(html, k).end()
            if j < n and html[j] == "=":
                j = _H5_BLANKS.match(html, j + 1).end()
                if j >= n:
                    return None
                if html[j] in "\"'":
                    e = html.find(html[j], j + 1)
                    if e < 0:
                        return None
                    j = e + 1
                elif html[j] != ">":
                    j = _H5_UNQUOTED.match(html, j).end()
        if html.find("<", i + 1, j) >= 0:  # a "<" inside a tag
            return None
        tags.append((tname, html[i:j + 1]))
        i = j + 1


def html_runs_past(html, safe):
    """True when raw HTML above a quote is NOT one of the shapes of THE RULE above (#1400, #1403): `html` is cmark-gfm's render of the draft up to its last quote
    with raw HTML (CMARK_OPT_UNSAFE) and `safe` the render of the same text without it. GitHub shows a draft through an HTML5 parser, and cmark ends a raw HTML
    block at a blank line, whatever the tag inside it holds, so a tag left open there reads on into the draft, and a tag HTML5 gives a rule of its own (foreign
    content, a select, a video, a styling tag it never closes) changes what the next heading, cite or quote is. Answers True when the render holds a shape
    that is neither a closed comment nor a tag, or a tag the second render does not hold has the name of an HTML element. False means this and no more: the
    raw tags are all of names no element has. It does not say GitHub shows the draft as written: the generated-corpus test of test_verbatim_check.py checks
    that against html5lib, and GitHub's own HTML stage by hand sampling only."""
    tags, own = _h5_tags(html), _h5_tags(safe)
    if tags is None or own is None:
        return True
    raw = {}
    for _name, text in tags:
        raw[text] = raw.get(text, 0) + 1
    for _name, text in own:
        raw[text] = raw.get(text, 0) - 1
    if any(c < 0 for c in raw.values()):  # cmark wrote a tag that only the render without raw HTML holds: not a render this reads
        return True
    return any(raw[text] > 0 and (not _H5_NAME_OK.fullmatch(name) or name in _H5_KNOWN and name not in _H5_INERT) for name, text in tags)


def _cut_after_last_quote(lines, joined, spans, last):
    """The draft up to and including line `last` (0-based, the last line with a «), for html_runs_past (#1400). A comment that holds that line and
    runs past it is kept whole: a cut inside it would leave it open and refuse an honest draft."""
    end = sum(len(x) + 1 for x in lines[:last + 1])  # the offset just past the line's newline
    keep = last + 1
    for a, b, _closed in spans:
        if a < end < b:
            keep = max(keep, joined.count("\n", 0, b - 1) + 1)
    return "\n".join(lines[:keep])


class _Lines:
    """The draft's lines, built once and only when a scan asks: their offsets, the entry each line belongs to (the split the checker
    uses) and where that entry ends."""

    def __init__(self, text, raw=None):
        self.text = text
        self.lines = text.split("\n")
        self.starts, pos = [], 0
        for line in self.lines:
            self.starts.append(pos)
            pos += len(line) + 1
        # raw: the draft as written, whose headings the split takes (the lines themselves when no comment was blanked)
        self.entry = entry_starts(self.lines) if raw is None or raw == text else entry_starts(self.lines, None, raw)
        n = len(self.lines)
        self.end = [0] * n  # the offset where the line's entry ends
        for k in range(n - 1, -1, -1):
            self.end[k] = self.end[k + 1] if k + 1 < n and self.entry[k + 1] == self.entry[k] else self.starts[k] + len(self.lines[k])

    def line_of(self, p):
        return bisect.bisect_right(self.starts, p) - 1


def _paragraph_of_line(lc, blocks):
    """For each line, the paragraph it belongs to: the innermost paragraph, heading or list item of cmark's tree that holds it, so a
    "2." line, a list closed by a thematic break or a fence, a setext heading or a quote splits exactly where GitHub splits. A line
    no such block holds (an HTML block, indented code, a definition) is grouped with the unbroken run of such lines around it, and
    no group crosses an entry. One pass over the lines with a stack of the open blocks."""
    held = [(lc.line_of(a), lc.line_of(b)) for tag, a, b, _lang in blocks if tag in _AST_INLINE]
    out, stack, j, run, prev = [], [], 0, 0, False
    for k, line in enumerate(lc.lines):
        while j < len(held) and held[j][0] <= k:
            stack.append(j)
            j += 1
        while stack and held[stack[-1]][1] < k:
            stack.pop()
        if stack:
            key, prev = ("b", stack[-1]), False
        elif line.strip(_BLANK_CHARS):
            if not prev:
                run += 1
            key, prev = ("r", run), True
        else:
            key, prev = None, False
        out.append((key, lc.entry[k]))
    return out


def _math_regions(text, nl, blocks, lc=None, raw=None):
    """[(start, end, what)] where a renderer may read the text as math, failing closed (#1311 rounds 7 to 10). The paragraphs are
    cmark-gfm's (see ast_blocks), never the draft's whole text: (a) from the first to the last unescaped dollar run of a paragraph
    that holds two or more; (b) a paragraph whose runs of two or more dollars do not pair up opens a region from the last one to the
    end of the entry (so a "$$" line alone, whose partner sits in another paragraph, covers the entry too); (c) a code block whose
    first info word is math, or whose lowercased first info word holds mermaid, mmd, stl, geojson or topojson (_hiding_fence, a fail-closed superset). Dollars in a code span or a fence are text. One pass over the dollar runs; a pair GitHub would
    not render as math (a price pair) costs a rewrite, not a miss."""
    out = [(a, b, _MATH_WHAT) for tag, a, b, lang in blocks if tag == "pre" and (lang == "math" or _hiding_fence(lang))]
    if "$" not in text:
        return out
    lc = lc or _Lines(text, raw)  # raw: the draft as written, whose headings the entry split takes
    para = _paragraph_of_line(lc, blocks)
    code = _code_ranges(text, nl)
    cstarts = [x[0] for x in code]
    groups = {}
    for m in _DOLLARS.finditer(text):
        tok, s, e = m.group(), m.start(), m.end()
        if tok[0] == "\\" or _in_ranges(code, cstarts, s):
            continue
        groups.setdefault(para[lc.line_of(s)], []).append((s, e))
    for toks in groups.values():
        if len(toks) >= 2:
            out.append((toks[0][0], toks[-1][1], _MATH_WHAT))
        display = [t for t in toks if t[1] - t[0] >= 2]
        if len(display) % 2:
            out.append((display[-1][0], lc.end[lc.line_of(display[-1][0])], _MATH_WHAT))
    return out


def _table_regions(blocks):
    """[(start, end, what)] for every table cmark-gfm parses (#1311 rounds 7 to 10), whole lines. GitHub drops the cells past the
    header's column count, so a read span on any line of a table is "cannot verify"."""
    return [(a, b, _TABLE_WHAT) for tag, a, b, _lang in blocks if tag == "table"]


def _details_regions(text, nl):
    """[(start, end, what)] for each <details> element, outermost, from its open tag to its matching close tag, or the end of the draft
    when it never closes (#1311 round 7). A tag in a code span or fence is text."""
    out, depth, start, code, cstarts = [], 0, 0, None, None
    for m in _DETAILS_TAG.finditer(text):
        if code is None:
            code = _code_ranges(text, nl)
            cstarts = [x[0] for x in code]
        if _in_ranges(code, cstarts, m.start()):
            continue
        if not m.group(1):
            if not depth:
                start = m.start()
            depth += 1
        elif depth:
            depth -= 1
            if not depth:
                gt = text.find(">", m.end())
                out.append((start, gt + 1 if gt >= 0 else m.end(), _DETAILS_WHAT))
    if depth:
        out.append((start, len(text), _DETAILS_WHAT))
    return out


def _block_start(text, at, nl):
    """True when the opener at at begins its line (up to three columns of indent): an HTML block start, which a renderer reads as
    a comment even over a heading line (CommonMark: it ends at the line holding "-->"), or as raw HTML to the end of the text.
    nl is the sorted offsets of the text's line breaks: the line start is found by bisect and the prefix is at most three
    characters, so a call costs O(log n), whatever the line holds."""
    k = bisect.bisect_left(nl, at)
    start = nl[k - 1] + 1 if k else 0
    if at - start > 3:
        return False
    prefix = text[start:at]
    return not prefix.strip(" \t") and len(prefix.expandtabs(4)) <= 3


def _title_end(text, i, spend):
    """The index after the link title at i (a quoted or parenthesised string, which may span lines but not a blank line), or -1."""
    close = _TITLE_CLOSE.get(text[i:i + 1])
    if close is None:
        return -1
    end = _TITLE_BODY[text[i]].match(text, i + 1).end()
    spend(end - i)
    if text[end:end + 1] != close or _BLANK.search(text, i, end):
        return -1
    return end + 1


def _link_tail(text, p, spend):
    """The index after the ")" of an inline link whose "(" is just before p (destination, then an optional title), or -1."""
    i = _WSNL.match(text, p).end()
    if text[i:i + 1] == "<":
        end = _ANGLE_BODY.match(text, i + 1).end()
        spend(end - i)
        if text[end:end + 1] != ">":
            return -1
        dest = end + 1
    else:
        depth, k = 0, i
        while True:
            k = _RAW_CHUNK.match(text, k).end()
            ch = text[k:k + 1]
            if ch == "(" and depth < MAX_PAREN_DEPTH:
                depth, k = depth + 1, k + 1
            elif ch == ")" and depth:
                depth, k = depth - 1, k + 1
            else:
                break
        spend(k - i)
        if depth:
            return -1
        dest = k
    j = _WSNL.match(text, dest).end()
    if text[j:j + 1] == ")":
        return j + 1
    if j == dest:
        return -1  # a title needs white space before it
    t = _title_end(text, j, spend)
    if t < 0:
        return -1
    k = _WSNL.match(text, t).end()
    return k + 1 if text[k:k + 1] == ")" else -1


def _def_end(text, i, spend):
    """The end of the link reference definition whose "[label]:" ends at i (destination, an optional title, then the end of the
    line), or -1. A title that does not parse leaves a definition that stops after its destination, as CommonMark has it."""
    j = _WSNL.match(text, i).end()
    if text[j:j + 1] == "<":
        end = _ANGLE_BODY.match(text, j + 1).end()
        spend(end - j)
        if text[end:end + 1] != ">":
            return -1
        dest = end + 1
    else:
        m = _NONSPACE.match(text, j)
        if not m:
            return -1
        spend(m.end() - j)
        dest = m.end()
    sep = _TITLE_SEP.match(text, dest)
    if sep:
        t = _title_end(text, sep.end(), spend)
        if t >= 0:
            tail = _EOL.match(text, t)
            if tail:
                return t
    tail = _EOL.match(text, dest)
    return dest if tail else -1


def _tag_end(text, a, spend, last_quote):
    """The index after the HTML tag opened at a ("<"), or -1: an open tag with its attributes, or a closing tag, as CommonMark
    defines raw HTML (quoted values may hold ">" and line ends, never a blank line)."""
    if text.startswith("</", a):
        m = _TAG_NAME.match(text, a + 2)
        e = _END_TAG.match(text, m.end()) if m else None
        end = e.end() if e else -1
    else:
        m = _TAG_NAME.match(text, a + 1)
        if not m:
            return -1
        pos = m.end()
        while True:
            m = _ATTR_NAME.match(text, pos)
            if not m:
                break
            pos = m.end()
            eq = _ATTR_EQ.match(text, pos)
            if not eq:
                continue
            pos = eq.end()
            q = text[pos:pos + 1]
            if q in ('"', "'"):
                j = text.find(q, pos + 1) if pos < last_quote[q] else -1
                if j < 0:
                    spend(pos - a)
                    return -1
                spend(j - pos)
                pos = j + 1
            else:
                v = _ATTR_BARE.match(text, pos)
                if not v:
                    spend(pos - a)
                    return -1
                pos = v.end()
        e = _TAG_CLOSE.match(text, pos)
        end = e.end() if e else -1
        spend((end if end > 0 else pos) - a)
    if end > 0 and _BLANK.search(text, a, end):
        return -1
    return end


_A1_WHAT = "a block the allowlist does not name in its entry"
_A2_WHAT = "an inline the allowlist does not name in its entry"
_E2_WHAT = "a link reference definition in its entry"
# E2: a line that, after its container prefixes (quote marks, list markers, indentation), starts with "[label]:", or with a "[" whose label
# runs on to the next line. The destination is not parsed: cmark's destination reaches characters (U+00A0, U+2003, U+0085) a line rule stops at.
# F2 (round 24): the task-list box GitHub draws (`- [ ] `, `- [x] `) may stand between the list marker and the label: cmark-gfm takes the box off the
# item's text first and then reads `[a]: /u` as a definition, so the item renders as a box and nothing else.
_LINE_PREFIX = r"[ \t]*(?:(?:>|(?:[-+*]|[0-9]{1,9}[.)])(?=[ \t]))[ \t]*)*(?:\[[ xX]\][ \t]+)?"
_DEFINITION_LINE = re.compile(_LINE_PREFIX + r"\[(?:[^\[\]\\]|\\.)*(?:\]:|\\?$)")
_FOOTNOTE_LINE = re.compile(_LINE_PREFIX + r"\[\^")  # a line that starts with "[^": a footnote definition, or a reference at its start
_FOOTNOTE_WHAT = "a footnote in its entry"
_ENTRY_REASONS = {
    _FOOTNOTE_WHAT: "a footnote (F2, cannot verify: a line that starts with [^ after its quote marks, list markers and task box is a footnote "
                    "definition or reference, or a link reference definition to a parser without footnotes, and whether GitHub shows it turns on how "
                    "each reference parses, so none is modelled; a footnote node anywhere in the entry is refused too; move it out of the entry)",
    _E2_WHAT: "a link reference definition (E2, cannot verify: a line that starts with [label]: after its quote marks, list markers and indentation "
              "is a definition to cmark, which renders nothing for it and may hold a following line as its title, so no quote or cite of the "
              "entry is trusted; move it out of the entry or write the label in a code span)",
    _A2_WHAT: "an inline the allowlist does not name (A2, cannot verify: inside a paragraph or heading an entry may only hold text, "
              "a break, a code span, emphasis and strong; a link, an image, an autolink, a footnote reference, strikethrough or raw "
              "HTML is none, so no quote or cite of the entry is trusted; move it out of the entry or put it in a code span)",
    _A1_WHAT: "a block the allowlist does not name (A1, cannot verify: an entry's blocks may only be headings, paragraphs, thematic "
              "breaks, lists and code blocks; a quote, a table, an HTML block or a line no block holds is none, so no quote or "
              "cite of the entry is trusted; move it out of the entry)",
}
_NODE = re.compile(r"<(/?)([a-z][a-z0-9]*)([^>]*)>|<!--[^>]*-->")  # one tag of cmark's HTML (cmark escapes every < > & " of the draft), or its raw-HTML marker
_SOURCEPOS = re.compile(r' data-sourcepos="(\d+):\d+-(\d+):(\d+)"')
_LEAF_BLOCKS = frozenset(("p", "h1", "h2", "h3", "h4", "h5", "h6"))  # blocks that hold inline text (A1)
_INLINE_OK = frozenset(("em", "strong", "code", "br"))  # emphasis, strong, a code span, a hard break; text and a soft break are the text between tags (A2)
_LIST_TAGS = frozenset(("ul", "ol"))
_CHECKBOX = re.compile(r' type="checkbox"(?: checked="")? disabled="" /')  # the task-list box as cmark-gfm writes it, and nothing else (E5)
_BLOCKS = _LEAF_BLOCKS | _LIST_TAGS | frozenset(("hr", "pre"))  # what the document or a list item may hold (A1)


def _allowlist(html, gaps=None, under=None):
    """([(first line, last line)] held, [(first line, last line)] of blocks refused, [(first line, last line)] of inlines refused) in
    cmark's line numbers, from html, the SOURCEPOS output of cmark-gfm with raw HTML omitted (#1311 round 22). gaps, a list when the caller
    wants it (round 24, F1), is filled with (first line, last line, n) for each run of n raw-HTML markers at the top of the document: the
    lines between the block before them and the block after them, which hold those html_blocks (cmark gives a block of raw HTML no
    position, so the caller reads the source of the gap itself). A marker inside a paragraph, a heading or a list item is refused here
    whatever it holds: a comment too, as an html_inline (a tight item's text is indistinguishable from a block there). A tag of that output is a
    node of cmark's tree (cmark escapes every < > & " of the draft), so this is an allowlist on the tree. A1: the blocks are a paragraph,
    a heading and a thematic break, children of the document or of a list item; a list is a container of them (ul, ol and li) and so is
    a code block (pre and its code): both widened from the ruling, which refused every list and every code block, and with them every
    `- **Answer:** «…»` line of the DEC log and 8 assertions of origin/main (a fenced block hiding a # line, a library entry with a
    fence); what a fence hides from a reader (math, mermaid) is still the fence scan's. held is the lines of those blocks and of the list items (a list holds only its items); any other block (a quote, a table,
    an HTML block, a footnote, a kind not known yet) at the top is no held line, and inside a list item its position is refused. A2: the
    inlines are text, a soft break, a hard break, a code span, emphasis and strong; any other tag or raw HTML marker inside a paragraph,
    heading or item (a link, an image, an autolink, a footnote reference, strikethrough, raw HTML, a kind not known yet) refuses the
    block that holds it. A name that is on no list is refused wherever it is: nothing is allowed by default. Held lines end where the block does
    (#1396 round 5): a setext heading at its underline, read by under (_underlines of the source; None: cmark's end is taken as given), and any
    block no later than the list item that holds it; a refused range keeps cmark's own end, the wider one."""
    held, bad_blocks, bad_inline = [], [], []
    stack = []  # (name, kind, position, index in html after its tag, frame): kind "c" list, "l" a block that holds text, "b" a code block, "i" emphasis, "k" a code span, "x" refused
    doc = [0, 0]  # a frame (the last line of the block before this point, the raw-HTML blocks since it): the document's; an item has its own
    blk_end = -1  # the index in html after the last raw-HTML marker taken for an html_block

    def settle(fr, hi, here, lead):
        if fr[1]:
            gaps.append((fr[0] + 1, hi, fr[1], lead, here))
            fr[1] = 0

    for m in _NODE.finditer(html):
        if m[1]:
            if stack:
                t = stack.pop()
                if gaps is not None and t[4] is not None and t[2]:
                    settle(t[4], t[2][1], t[2], True)  # the lines of an item after its last positioned child
            continue
        name = m[2] or "!html"  # the raw-HTML marker of an html_block or an html_inline
        sp = _SOURCEPOS.search(m[3]) if m[2] else None
        pos = (int(sp[1]), int(sp[2]) - 1 if int(sp[3]) == 0 and int(sp[2]) > int(sp[1]) else int(sp[2])) if sp else None
        void = m[2] is None or m[3].endswith("/")
        hp = pos  # the lines this node holds when it is allowed
        if pos and under is not None and name in ("h1", "h2") and pos[1] > pos[0]:
            hp = (pos[0], max(under(pos[0], pos[1])))  # cmark ends a setext heading on the line after its underline (the security review's F1)
        if hp and stack:
            outer = next((t[2] for t in reversed(stack) if t[2]), None)
            if outer and hp[1] > outer[1]:
                hp = (hp[0], max(hp[0], outer[1]))  # and an open fence on the line after its item
        if any(t[1] == "x" for t in stack):
            if pos and stack[0][0] == "section":
                bad_blocks.append(pos)  # a footnote definition's own lines, inside cmark's <section class="footnotes"> (round 24, F2)
            if not void:
                stack.append((name, "x", pos, m.end(), None))
            continue
        fr = doc if not stack else stack[-1][4] if stack[-1][0] == "li" else None  # the frame this node is a child of
        if gaps is not None and fr is not None:
            if m[2] is None and (not stack or _block_marker(html, m.start(), blk_end)):  # an html_block, whose lines cmark gives no position
                fr[1] += 1
                blk_end = m.end()
                continue
            if fr[1]:
                settle(fr, pos[0] - 1 if pos else fr[0], stack[-1][2] if stack else None, bool(stack))
            if hp:
                fr[0] = max(fr[0], hp[1])
        top, ck = (stack[-1][0], stack[-1][1]) if stack else (None, None)
        first_in_item = top == "li" and not html[stack[-1][3]:m.start()].strip()  # nothing of the item before this tag (E5)
        if ck is None:  # the document
            ok = name in _BLOCKS
        elif ck == "c":  # a list
            ok = name == "li"
        elif ck == "b":  # a code block: its code element, which holds text
            ok = name == "code"
        elif top == "li":  # an item: blocks, and the text of a tight item
            ok = name in _BLOCKS or name in _INLINE_OK or (name == "input" and first_in_item and _CHECKBOX.fullmatch(m[3]) is not None)
        else:  # a paragraph, a heading, emphasis, strong or a code span
            ok = name in _INLINE_OK and ck in ("l", "i")
        here = next((t[2] for t in reversed(stack) if t[2]), None)  # the nearest block with a position that holds this tag
        if ok:
            if hp and (name in _LEAF_BLOCKS or name in ("hr", "pre", "li")):
                held.append(hp)
        elif pos:
            bad_blocks.append(pos)  # a block of a kind not named, inside an item or at the top (no held line there either)
        elif here:
            bad_inline.append(here)  # an inline not named, or a node with no position, in a block: it refuses that block
        if not void:
            kind = "x" if not ok else "k" if name == "code" else "c" if name in _LIST_TAGS else "b" if name == "pre" else "i" if name in _INLINE_OK else "l"
            stack.append((name, kind, pos, m.end(), [pos[0] - 1, 0] if kind == "l" and name == "li" and pos else None))
    if gaps is not None:
        settle(doc, 1 << 30, None, False)
    return held, bad_blocks, bad_inline


_BLOCK_BEFORE = re.compile(r"(?:<li\b[^>]*>|</(?:p|pre|ul|ol|h[1-6])>|<hr\b[^>]*/>)\Z")


def _block_marker(html, i, blk_end):
    """True when the raw-HTML marker at html[i] inside a list item is certainly an html_block: it starts a line, and the line before it is
    the item's own tag, the end tag of a block, a thematic break or an earlier html_block's marker. cmark renders no tag for the text of a
    tight item, so a marker after such text (`a`, newline, marker) may be an html_inline of that text, and is not taken for a block."""
    if i == 0 or html[i - 1] != "\n":
        return False
    if blk_end == i - 1:
        return True
    return _BLOCK_BEFORE.search(html, html.rfind("\n", 0, i - 1) + 1, i - 1) is not None


_GAP_COMMENT = re.compile(r" {0,3}<!--")  # what starts an html_block that is a comment: up to three spaces, then the opener
_GAP_ITEM_COMMENT = re.compile(r"[ \t]*(?:(?:>|[-+*]|[0-9]{1,9}[.)])[ \t]*)*<!--")  # in an item: the item's own marker and indentation before it


def _comment_blocks(seg, lead=False):
    """The number of html_blocks in seg when seg holds nothing but blank lines and comments that are each one whole html_block (up
    to three spaces, `<!--`, any text, `-->`, and on the line holding `-->` only blanks after it), else None (#1311 round 24, F1). A
    block of that kind ends on the first line that holds `-->` (cmark's end condition 2, which `<!-->` meets with the opener's own
    dashes). A comment that holds "--!>" before its `-->` is none (comment_ends_early, #1396 round 6: GitHub ends it at the "--!>")."""
    lines = _LINE_BREAK.split(seg)
    i = n = 0
    while i < len(lines):
        if not lines[i].strip(_BLANK_CHARS):
            i += 1
            continue
        m = (_GAP_ITEM_COMMENT if lead else _GAP_COMMENT).match(lines[i])
        if not m:
            return None
        at, opener = m.end() - 2, m.end() - 4
        while True:
            e = lines[i].find("-->", at)
            if comment_ends_early(lines[i], opener, len(lines[i]) if e < 0 else e):  # "--!>" holds no newline: one line at a time
                return None
            if e >= 0:
                break
            i, at, opener = i + 1, 0, -4
            if i >= len(lines):
                return None
        if lines[i][e + 3:].strip(_BLANK_CHARS):
            return None
        n, i = n + 1, i + 1
    return n


def _allowlist_regions(text, raw, html, foot=None):
    """[(start, end, what)] for each entry of the draft (the entry split the checker uses; text is the draft with its comments blanked) that
    holds a non-blank line the allowlist does not hold (A1) or an inline it does not allow (A2), see _allowlist. Any read span of such an
    entry is "cannot verify": a quote, a table or an HTML block is not a plain paragraph the checker's line reading can trust. html is cmark's
    SOURCEPOS render of raw, the draft as written (#1311 round 24, F1: GitHub shows the raw draft, and the blanked copy parses differently
    where a comment sits inside a paragraph); foot, when the draft holds "[^", is the same render with cmark's footnotes option, which only
    ever adds refusals (a footnote reference or definition node is a <sup> or a <section>, named by no list). The one html node held is an
    html_block at the top of the document that is a whole comment (_comment_blocks); every html_inline is refused, a comment too."""
    lc = _Lines(text, raw)
    rlines = lc.lines if raw == text else raw.split("\n")
    first, last, total = _line_offsets(raw)
    gaps = []
    held, bad_blocks, bad_inline = _allowlist(html, gaps, _underlines(raw, html))
    if foot is not None:
        _h, more_blocks, more_inline = _allowlist(foot)
        bad_blocks, bad_inline = bad_blocks + more_blocks, bad_inline + more_inline
    spans = sorted((first(min(a, total)), last(min(b, total))) for a, b in held)
    for lo, hi, n, lead, here in gaps:  # the lines between two blocks (of the document or of an item) that hold the n html_blocks cmark found there
        lo, hi = min(lo, total), min(hi, total)
        if lo <= hi and _comment_blocks(raw[first(lo):last(hi)], lead) == n:
            spans.append((first(lo), last(hi)))
        else:  # raw HTML that is no whole comment: refuse the gap's lines whether or not a held range covers them (cmark's position for a fence in a nested
            # item runs one line past it: `- - ```, newline, <rp>` is a code block of 2 lines to its position and an html_block after it to GitHub). An empty
            # gap (the markers sit inside the lines of the block before) refuses the line on each side.
            bad_blocks.append((max(lo, 1), hi) if lo <= hi else (max(hi, 1), lo))
            if here:
                bad_inline.append(here)  # an item's lines are held whole: say the item holds raw HTML that is not a whole comment
    spans.sort()
    merged = []
    for a, b in spans:  # the union: an item holds its paragraphs
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    starts = [a for a, _b in merged]
    seen = {}
    for k, line in enumerate(rlines):
        e = lc.entry[k]
        if e in seen or not line.strip(_BLANK_CHARS):
            continue
        if "[" in line:
            for ln in (lc.lines[k], line):  # the blanked line and the written one
                if _FOOTNOTE_LINE.match(ln):
                    seen[e] = _FOOTNOTE_WHAT
                    break
                if _DEFINITION_LINE.match(ln):
                    seen[e] = _E2_WHAT
                    break
            if e in seen:
                continue
        a, b = lc.starts[k], lc.starts[k] + len(line)
        i = bisect.bisect_right(starts, a) - 1
        if i < 0 or merged[i][1] < b:  # not inside one held range, from its first character to its last
            seen[e] = _A1_WHAT
    for what, bad in ((_A1_WHAT, bad_blocks), (_A2_WHAT, bad_inline)):
        for a, b in bad:
            k, hi = lc.line_of(first(min(a, total))), lc.line_of(last(min(b, total)))
            for j in range(k, hi + 1):
                seen.setdefault(lc.entry[j], what)
    return [(lc.starts[e], lc.end[e], what) for e, what in seen.items()]


class RegionIndex:
    """Where a renderer hides the text, found once for a draft: [(start, end, what)] sorted by start, asked by overlap(a, b) -> what
    or None. text is the draft with its comments blanked (the string scans); raw is the draft as written (None: text has no comment),
    which cmark parses for the block structure, because a comment changes it (its "|" splits a table cell, an indented comment line
    stays in its paragraph) and blank_comments keeps every length and newline, so the offsets are the same in both. too_much is True
    when the scan hit its work budget (then nothing is known). The text is walked a bounded number of times and no failed attempt is
    charged twice, so the cost is linear."""

    def __init__(self, text, raw=None):
        self.regions, self.too_much = [], False
        try:
            self.regions = sorted(self._scan(text, text if raw is None else raw))
        except _TooMuch:
            self.too_much = True
        self.starts, self.best = self._cover(self.regions)
        # the regions that are not an entry-wide allowlist verdict: an entry-wide region ends last in its entry and would hide, in overlap(), every
        # narrower reason (a math span, a link destination) a read span sits in; overlap_plain() sees those (round 24: the raw render sends more entries there)
        self.plain = [r for r in self.regions if r[2] not in _ENTRY_REASONS]
        self.pstarts, self.pbest = self._cover(self.plain)

    @staticmethod
    def _cover(regions):
        best, top = [], -1  # best[i]: the index of the region that ends last among regions[0..i]
        for i, r in enumerate(regions):
            if top < 0 or r[1] > regions[top][1]:
                top = i
            best.append(top)
        return [r[0] for r in regions], best

    @staticmethod
    def _scan(text, raw):
        n, work, limit = len(text), [0], 3 * len(text) * (1 if raw == text else 2) + 5000  # a draft with a comment is scanned twice

        def spend(k):
            work[0] += k + 1
            if work[0] > limit:
                raise _TooMuch()

        def scan_html(t):
            """Scan raw HTML tags, processing instructions, declarations, CDATA on text t."""
            regions = []
            nl_t = [m.start() for m in _NEWLINE.finditer(t)]
            last_quote_t = {'"': t.rfind('"'), "'": t.rfind("'")}
            none_from_t = {}
            i = 0
            while True:
                m = _HTML_START.search(t, i)
                if not m:
                    break
                a, c = m.start(), t[m.start() + 1]
                what, end = None, -1
                if c in "?!":
                    if c == "?":
                        what, term, skip = "a processing instruction (<?)", "?>", 2
                    elif t.startswith("<![CDATA[", a):
                        what, term, skip = "a <![CDATA[ section", "]]>", 9
                    elif t[a + 2:a + 3].isascii() and t[a + 2:a + 3].isalpha():
                        what, term, skip = "a declaration (<! and a letter)", ">", 2
                    if what:
                        j = -1 if term in none_from_t else t.find(term, a + skip)
                        if j < 0:
                            none_from_t[term] = True
                            spend(1)
                            end = n if _block_start(t, a, nl_t) else -1
                        else:
                            end = j + len(term)
                else:
                    what = "raw HTML (a tag, with its attribute values)"
                    end = _tag_end(t, a, spend, last_quote_t)
                if end > 0:
                    regions.append((a, end, what))
                    i = end
                else:
                    i = a + 1
            return regions

        def scan_links(t):
            """Scan inline link destinations and titles on text t."""
            regions = []
            i = 0
            while True:
                p = t.find("](", i)
                if p < 0:
                    break
                e = _link_tail(t, p + 2, spend)
                if e > 0:
                    regions.append((p + 1, e, "a link destination or title"))
                    i = e
                else:
                    i = p + 2
            return regions

        def scan_link_refs(t):
            """Scan link reference definitions and footnotes on text t."""
            regions = []
            foot = []
            i = 0
            while True:
                m = _DEF_START.search(t, i)
                if not m:
                    break
                a = m.end() - 1
                label = _LABEL_BODY.match(t, a + 1)
                spend(label.end() - a)
                i = a + 1
                if t[label.end():label.end() + 2] != "]:" or not t[a + 1:label.end()].strip(_BLANK_CHARS + "\n") or _BLANK.search(t, a, label.end()):
                    continue
                if t[a + 1:a + 2] == "^" and not _HAS_SPACE.search(t, a + 1, label.end()):
                    foot.append((a, label.end()))
                    continue
                e = _def_end(t, label.end() + 2, spend)
                if e > 0:
                    regions.append((a, e, "a link reference definition"))
                    i = e
            if foot:
                regions.extend(_footnote_regions(t, foot))
            return regions

        def scan_ref_labels(t):
            """Scan reference link labels on text t."""
            regions = []
            i = 0
            while True:
                p = t.find("][", i)
                if p < 0:
                    break
                label = _LABEL_BODY.match(t, p + 2)
                spend(label.end() - p)
                e = label.end()
                if t[e:e + 1] == "]" and not _BLANK.search(t, p, e):
                    regions.append((p + 1, e + 1, "the label of a reference link"))
                    i = e + 1
                else:
                    i = p + 2
            return regions

        def scan_details(t):
            """Scan <details> regions on text t."""
            regions = []
            if "details" not in t.lower():
                return regions
            nl_t = [m.start() for m in _NEWLINE.finditer(t)]
            out, depth, start, code, cstarts = [], 0, 0, None, None
            for m in _DETAILS_TAG.finditer(t):
                if code is None:
                    code = _code_ranges(t, nl_t)
                    cstarts = [x[0] for x in code]
                if _in_ranges(code, cstarts, m.start()):
                    continue
                if not m.group(1):
                    if not depth:
                        start = m.start()
                    depth += 1
                elif depth:
                    depth -= 1
                    if not depth:
                        gt = t.find(">", m.end())
                        out.append((start, gt + 1 if gt >= 0 else m.end(), _DETAILS_WHAT))
            if depth:
                out.append((start, len(t), _DETAILS_WHAT))
            return out

        out = []
        # Run string scans on both blanked text and raw text, take the UNION. With no comment the two are one string: scan it once
        # (round 13: running both made every scan twice on a draft with no comment, 0.58 s against a 0.5 s bound).
        texts = (text,) if raw == text else (text, raw)
        for t in texts:
            out.extend(scan_html(t))
            out.extend(scan_links(t))
            out.extend(scan_link_refs(t))
            out.extend(scan_ref_labels(t))
            out.extend(scan_details(t))
        # Block-structure scans use cmark on raw (once)
        sourcepos = _cmark_html(raw, "CMARK_OPT_SOURCEPOS")  # the one render, of the draft as written: GitHub shows that text, not the blanked copy (round 24, F1)
        blocks = ast_blocks(raw, "$" in text, sourcepos)
        out.extend(_table_regions(blocks))
        foot = _cmark_html(raw, "CMARK_OPT_SOURCEPOS|CMARK_OPT_FOOTNOTES") if "[^" in raw else None  # the footnote nodes only that option parses
        out.extend(_allowlist_regions(text, raw, sourcepos, foot))
        # Math scan on both texts (uses blocks from raw)
        for t in texts:
            out.extend(_math_regions(t, [m.start() for m in _NEWLINE.finditer(t)], blocks, raw=raw))
        return out

    def overlap(self, a, b):
        """What hides some of text[a:b], or None."""
        k = bisect.bisect_left(self.starts, b)
        if not k:
            return None
        r = self.regions[self.best[k - 1]]
        return r[2] if r[1] > a else None

    def overlap_plain(self, a, b):
        """overlap() over the regions that are not an entry-wide allowlist verdict."""
        k = bisect.bisect_left(self.pstarts, b)
        if not k:
            return None
        r = self.plain[self.pbest[k - 1]]
        return r[2] if r[1] > a else None


_HEADING_LINE = re.compile(r"\n#{1,6}\s")
# What may stand before a comment that starts its line (E1): indentation and container prefixes (a quote mark, a list marker).
_COMMENT_LEAD = re.compile(r"[ \t]*(?:(?:>|[-+*]|[0-9]{1,9}[.)])[ \t]*)*")


def _html_after_comment(text, spans):
    """True when a comment of the entry starts its line (indentation and container prefixes only before it) and anything but blanks
    follows its "-->" on the line that holds it (#1311 round 23, E1). GitHub renders the draft as written: a comment that starts its line is
    an HTML block that runs to the line holding "-->", and what follows "-->" on that line is raw HTML there (`<!--\\nx --><rp>` hides the
    next line). The checker's blanked copy is another text: the same line is spaces and a tag, and after a blank line that is an indented
    code block, which A1 allows. An HTML block counts as a comment only when its source is one comment and blanks after its "-->"."""
    for a, b, closed in spans:
        if not closed:
            continue
        start = text.rfind("\n", 0, a) + 1
        end = text.find("\n", b)
        if _COMMENT_LEAD.fullmatch(text, start, a) and text[b:len(text) if end < 0 else end].strip(" \t"):
            return True
    return False


def hidden_markup(text, spans=None, read=None, index=None, base=0):
    """The reasons an entry holds markup a renderer hides or shows differently from what the checker reads (#1307): one string per
    kind of read span and construct, [] when none. text is the entry; read is the entry's read spans [(start, end, what)] in its
    own offsets (None: derived here from the text, as a lone entry); index is a RegionIndex over the whole draft and base the
    offset of text in it (None: built here from the text). A blanked comment that covers a "#" heading line was shown by GitHub
    whenever the opener was text (an indented code block, a link destination, an attribute value), so the checker split the
    entries differently than the reader sees them; a comment that starts its line (an HTML block) hides its heading in a renderer
    too and is not flagged."""
    spans = comment_spans(text) if spans is None else spans
    out, seen = [], set()
    if index is None:
        index = RegionIndex(blank_comments(text, spans), text)
    if read is None:
        lines = text.split("\n")
        read = entry_cites(lines)[2]
        marks = []
        entry_starts(blank_comments(text, spans).split("\n"), marks, text)  # fills marks; the lone entry has no other start
        offs = [0]
        for line in lines:
            offs.append(offs[-1] + len(line) + 1)
        read = read + [(offs[ln] + x, offs[ln] + y, "a heading marker") for ln, x, y in marks]
    if index.too_much:
        out.append("markup-like text (a run of <, ](, [ or quotes) that costs more than linear time to scan, so what a renderer "
                   "hides cannot be told")
    else:
        for a, b, what in read:
            for hit in dict.fromkeys((index.overlap(base + a, base + b), index.overlap_plain(base + a, base + b))):
                if hit and (what, hit) not in seen:
                    seen.add((what, hit))
                    if hit in _ENTRY_REASONS:  # one reason for the entry whatever the span: say it plainly
                        out.append(_ENTRY_REASONS[hit])
                        seen.update((w, hit) for w in ("a «» quote", "a ledger cite", "a source name", "a DEC id", "a heading marker"))
                    else:
                        out.append(f"{what} that sits in, or holds, {hit}, which a renderer hides or shows only as a tooltip")
    if _html_after_comment(text, spans):
        out.append("raw HTML, or any text, after a comment that starts its line (E1, cannot verify: GitHub reads the line as an HTML block "
                   "that runs to the line holding -->, and what follows --> there is raw HTML, which the checker's blanked copy shows as another "
                   "block; end the comment's line with -->)")
    nl = [m.start() for m in _NEWLINE.finditer(text)] if spans else []
    if any(_HEADING_LINE.search(text, a, b) and not _block_start(text, a, nl) for a, b, _closed in spans):
        out.append("a <!-- comment that covers a # heading line, which a renderer may show (the checker split the entry "
                   "differently than a reader sees it)")
    return out


# What one failing span may cost (#1243 S2, #1253 S2): a source name longer than any file name is cut to its tail and
# marked, only this many distinct unmatched names are kept per entry (the rest are counted), and no FAIL line carries
# more than MAX_SHOWN characters of an entry's cites or of a span.
MAX_NAME = 255
MAX_MISSING = 20
MAX_SHOWN = 300


def _file_hits(text, tail):
    """(base name, start, end) for each file the text names: each path-character run is scanned for the tail pattern
    (no backtracking over a long token), and the name is what follows the run's last slash or backslash. The cut is
    found by bisect over the run's slashes (one pass per run), and a name past MAX_NAME keeps its last MAX_NAME
    characters behind a "…": one slash-free token of many names costs linear time and memory."""
    for run in PATH_RUN.finditer(text):
        token = run.group()
        slashes = [k for k, ch in enumerate(token) if ch in "/\\"]
        for m in tail.finditer(token):
            at = bisect.bisect_left(slashes, m.start())
            cut = slashes[at - 1] + 1 if at else 0
            name = "…" + token[m.end() - MAX_NAME:m.end()] if m.end() - cut > MAX_NAME else token[cut:m.end()]
            yield name, run.start() + cut, run.start() + m.end()


def file_names(text, tail):
    """The base names of the files the text names (see _file_hits)."""
    for name, _a, _b in _file_hits(text, tail):
        yield name


def _shown(s):
    return s if len(s) <= MAX_SHOWN else s[:MAX_SHOWN] + "…"


def _cite_flaws(raw, line, cites):
    """Why a reader may see another number or text than the checker read on this line (#1311 rounds 20 to 22), as noun phrases; [] when none.
    raw is the line as written, line the same line with its comments blanked (the same length), cites its LEDGER_CITE matches.
    A4: after a cite's number only the end of the line, an ASCII space or ")" may follow, or one of . , ; : when the end of the line or
    an ASCII space follows that mark ("ledger line 2,001" reads as line 2001; an entity, a comment, a zero-width or bidi control, a no-break
    or narrow space, U+2028 and a form feed all show a longer number or none, in some browser). A3: the line holds no format character
    (Cf), and outside the «» quotes (his words are his bytes: a quote may hold a U+2028 or a form feed, origin/main's assertion) no line or
    paragraph separator (Zl, Zp), no space separator (Zs) but U+0020, and no form feed or vertical tab."""
    out = []
    for c in cites:
        for item in CITE_ITEM.finditer(c.group(1)):  # A4 after EVERY number of the list ("2,001" reads as 2 and 1), the last one included
            e = c.start(1) + item.end()
            ch, nxt = raw[e:e + 1], raw[e + 1:e + 2]
            if ch and ch not in " )" and not (ch in _CLEAN_MARKS and nxt in ("", " ")):
                out.append(f"a ledger cite (cite number not cleanly terminated: {_codepoint(ch)} follows {_shown(raw[c.start():e])!r}; "
                           "put a space, a closing parenthesis or . , ; : and a space right after the number)")
                return out + _cite_chars(line, raw)
    return out + _cite_chars(line, raw)


def control_char(text, crlf=False):
    """The first character of category Cc in text other than a tab, or None (#1311 round 25, G2). A newline is no part of a line; a CR is
    allowed only as the last character of a line that ends CRLF (crlf True). U+001C to U+001F and U+0085 are what Python's \\s reads as
    spaces and a reader does not: GitHub drops the first four and shows U+FFFD for the last, so "ledger\\x1cline\\x1c2" is no cite there."""
    for i, ch in enumerate(text):
        if ch != "\t" and ch != "\n" and unicodedata.category(ch) == "Cc" and not (ch == "\r" and crlf and i == len(text) - 1):
            return ch
    return None


def _cite_chars(line, raw=None):
    """A3: the reasons a line holds a character a reader may not see as written (see _cite_flaws). Outside the «» quotes any character of category
    Cc but a tab, a line end and the CR of a CRLF is one (round 25, G2); inside a quote it is his byte and norm() keeps it as it is, so a quote that
    holds one matches only a source that holds the same one. raw is the line as written (a comment's text is blanked in line); a Cc in a comment counts."""
    outside = SPAN.sub(lambda q: " " * len(q.group()), line)  # his words hold what he typed (a U+2028 is his): only the rest is looked at
    written = list(line if raw is None else raw)
    for q in SPAN.finditer(line):
        written[q.start():q.end()] = " " * (q.end() - q.start())
    bad = control_char("".join(written), crlf=True)
    if bad is None:
        for i, ch in enumerate(line):
            cat = "" if ch.isascii() else unicodedata.category(ch)
            if cat == "Cf" or outside[i] == ch and (cat in ("Zl", "Zp") or cat == "Zs"):
                bad = ch
                break
    if bad is None:
        return []
    return [f"a ledger cite on a line with a character a reader may not see as written ({_codepoint(bad)}: a format character, "
            "a separator or a space that is not U+0020, a form feed, a vertical tab or another control character), which can change what a reader sees of the number "
            "(move the cite to a line without it)"]


def _codepoint(ch):
    return f"U+{ord(ch):04X}" + (f" {unicodedata.name(ch)}" if unicodedata.name(ch, "") else "")


def entry_cites(lines, flaws=None):
    """(ledger cites [(lo, hi)], zones [(text, file pattern, offset)], reads) for one entry. Given a list, flaws gets the reasons
    _cite_flaws finds on the lines that hold a cite. His words (inside «»), HTML comments
    and the Asked-by / Consequence lines are not cites. reads is every span of the entry's text the checker reads, as
    (start, end, what) offsets into "\n".join(lines): each «» quote, each ledger cite, each source name and DEC id on an Answer or
    source line (#1311: only these are checked for hiding markup). A line is looked at only if it holds a word the scan needs."""
    ledger, zones, reads = [], [], []
    off = 0
    for raw, line in zip(lines, blank_comments("\n".join(lines)).split("\n")):
        cline = line  # the line with its comments blanked and its quotes kept: a format character in a quote is on the line too
        if "«" in raw:
            for q in SPAN.finditer(raw):
                reads.append((off + q.start(), off + q.end(), "a «» quote"))
            line = SPAN.sub(lambda q: " " * len(q.group()), line)  # as long as the quote: the offsets stay true
        low = line.lower()
        if "ledger" in low and not NOT_A_CITE_LINE.match(line):
            found = list(LEDGER_CITE.finditer(line))
            for c in found:
                for lo, hi in CITE_ITEM.findall(c.group(1)):
                    ledger.append((_num(lo), _num(hi or lo)))
                reads.append((off + c.start(), off + c.end(), "a ledger cite"))
            if found and flaws is not None:
                flaws.extend(_cite_flaws(raw, cline, found))
        zone = None
        if "Answer:" in line and ANSWER_START.match(line):
            zone = (line, ANSWER_FILE, off)
        elif "source" in low:
            m = SOURCE_LINE.match(line)
            if m:
                zone = (m.group(1), SOURCE_FILE, off + m.start(1))
        if zone:
            zones.append(zone)
            for _name, a, b in _file_hits(zone[0], zone[1]):
                reads.append((zone[2] + a, zone[2] + b, "a source name"))
            for d in DEC_ID.finditer(zone[0]):
                reads.append((zone[2] + d.start(), zone[2] + d.end(), "a DEC id"))
        off += len(raw) + 1
    return ledger, zones, reads


def _label(ranges):
    return ",".join(f"{lo}-{hi}" if hi != lo else str(lo) for lo, hi in ranges)


def _merged(ranges):
    """The ranges sorted and joined where they touch: a cite repeated a thousand times names its lines once."""
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def entry_sources(lines, sources, ctx=None):
    """(blobs, asks, label, missing, loose) for one entry. blobs: the text of every cited source of his words that was passed
    (empty when the entry cites nothing, or cites only sources that were not passed). asks: [(name, text)] of every cited ask
    source (--card, #1402), named anywhere in the entry outside a comment and a «» quote. missing: what it cites that was not passed
    or cannot be read. loose: the DEC log it cites with no DEC id (the whole log is then its source)."""
    flaws = []
    ledger_cites, zones, reads = entry_cites(lines, flaws)
    blobs, asks, names, missing, loose = [], [], [], [], []
    missing.extend(dict.fromkeys(flaws))  # once each: a line of many cites says it once
    text = "\n".join(lines)
    spans = comment_spans(text)
    ask_hits = {}
    if any(s.get("role") == "ask" for s in sources):  # a card is cited by its name on any line: that name is a span the checker reads
        plain = SPAN.sub(lambda q: " " * len(q.group()), blank_comments(text, spans))
        for src in sources:
            if src.get("role") == "ask":
                hits = [(m.start(), m.end(), "a source name") for m in _name_re(src["name"]).finditer(plain)]
                if hits:
                    ask_hits[src["name"]] = hits
                    reads = reads + hits
    if spans and not spans[-1][2]:
        missing.append("an unterminated <!-- comment, which hides the rest of the entry (close it)")
    if comment_in_code(text, spans):
        missing.append("a <!-- in a code span, in a code fence or after a backslash, which a renderer may show and the checker hides "
                       "(write the comment outside code, or drop it)")
    if ctx is None:  # a lone entry: its own index and heading marks
        missing.extend(hidden_markup(text, spans))
    else:  # an entry of a draft: the draft's index, its own heading marks
        index, base, heads = ctx
        missing.extend(hidden_markup(text, spans, read=reads + heads, index=index, base=base))
    if fence_unsafe(blank_comments(text, spans).split("\n")):
        missing.append("a code fence that never closes, or that a list item may end early, which can hide a comment from the cite scan (close it, flush with its opener)")
    ledger = next((s for s in sources if s["by_line"] is not None), None)
    if ledger_cites:
        ranges = _merged([(lo, min(hi, lo + MAX_CITE_RANGE)) for lo, hi in ledger_cites])
        if ledger is None:
            missing.append(f"ledger line {_label(ranges)} but no --ledger was given")
        else:
            order = ledger["order"]
            parts = []
            for lo, hi in ranges:
                for ln in order[bisect.bisect_left(order, lo):bisect.bisect_right(order, hi)]:
                    parts += ledger["by_line"][ln]
            blobs.append("\n".join(parts))
            names.append(f"{ledger['name']} lines {_label(ranges)}")
    known = {s["name"] for s in sources}
    seen, more = set(), 0
    for text, pattern, _off in zones:
        for base in file_names(text, pattern):
            if base in known or base in seen:
                continue
            if len(seen) >= MAX_MISSING:
                more += 1  # counted, not kept: a span's FAIL line must not grow with the draft
                continue
            seen.add(base)
            missing.append(f"{base} but no source of that name was passed (--ledger, --also, --words, --card)")
    if more:
        missing.append(f"{more} more file name(s) no source of that name was passed for")
    for src in sources:
        if src is ledger and ledger_cites:
            continue  # "ledger line N" narrows the ledger; the whole-file cite would only widen it
        if src.get("role") == "ask":
            if src["name"] in ask_hits:
                asks.append((src["name"], src["blob"]))
                names.append(src["name"])
            continue
        name_re = _name_re(src["name"])
        hits = [t for t, _, _o in zones if name_re.search(t)]
        if not hits:
            continue
        by_dec = src.get("by_dec")
        ids = sorted({_num(x) for t in hits for x in DEC_ID.findall(t)}) if by_dec is not None else []
        if ids:  # "Owner-Decisions-Log.md DEC-9123": that entry's Answer is the source, not the whole log
            parts = []
            for i in ids:
                if i in by_dec:
                    parts += by_dec[i]
                else:
                    missing.append(f"DEC-{i:04d} but {src['name']} holds no Answer under that id")
            blobs.append("\n".join(parts))
            names.append(f"{src['name']} " + ", ".join(f"DEC-{i:04d}" for i in ids))
            continue
        if by_dec:  # the LOOSE note says "no DEC id": only a log with DEC headings has them, whatever its file name
            loose.append(src["name"])
        blobs.append(src["blob"])
        names.append(src["name"])
    return blobs, asks, ", ".join(names), missing, loose


def _name_re(name):
    """A source's base name as a whole path component ("A.txt" is not cited by "DATA.txt")."""
    return re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-]|\.\w)")


_HEADING_NODE = re.compile(r'<h[1-6] data-sourcepos="(\d+):(\d+)-(\d+):\d+"')  # first line, its column, last line: the split's and G1's headings
_HEADINGS_WHAT = " (cannot verify: heading structure differs from GitHub's)"
_AMBIGUOUS = " (cannot verify: comment markup is ambiguous)"
_AMBIGUOUS_EARLY = (" (cannot verify: comment markup is ambiguous: a comment holds --!>, where GitHub ends it and the checker does not;"
                    " end it with --> only)")
_FRONT_WHAT = " (cannot verify: front matter)"
_HTML_PAST_WHAT = (" (cannot verify: raw HTML above a quote that this checker cannot read for certain, so GitHub may show the next heading and"
                   " cite differently from the render read here; quote the entry another way or remove the HTML)")


def has_front_matter(lines):
    """True when the draft opens a YAML front matter block (#1311 rounds 26-28, H1, R27-1 and R28-1): its first line, after an optional BOM, is "---" and a later
    line is "---" or "...", each read after trailing spaces, tabs, form feeds and vertical tabs are cut off (`.rstrip(" \\t\\f\\v")`; GitHub takes "--- " as a fence, so a fence with trailing
    blanks fails closed; a leading space or a word after the dashes is no fence). GitHub's file view draws the block as a table of the parsed YAML, so a YAML
    comment line in it (`# ledger line 2`, which cmark reads as an <h1> and the entry split as a heading) is not shown, and the cite the checker used is one
    the reader never sees. No front matter step is modelled: every read span of such a draft is refused, in the block or below it. GitHub does not take "..."
    as the closer (measured on jekyll's yaml_with_dots.md, per the round 27 ruling); it stays a closer here, fail closed, at the cost of a false alarm."""
    if not lines or lines[0].removeprefix("\ufeff").rstrip(" \t\f\v") != "---":
        return False
    return any(x.rstrip(" \t\f\v") in ("---", "...") for x in lines[1:])


def heading_structure_differs(joined, blanked, starts):
    """True when the entries this script split the draft into do not begin where GitHub's parser draws a heading (#1311 round 25, G1).
    joined is the draft as written, blanked the same with its comments blanked, starts the entry_starts of blanked (the 0-based line each line's
    entry began at). The heading nodes (h1 to h6, ATX and setext) of cmark's SOURCEPOS render of joined give the lines GitHub draws a heading at;
    cmark's thematic breaks (three or more *, - or _ markers, optional spaces or tabs between them, up to three leading spaces) draw no heading;
    contiguous dashes under a paragraph instead draw a setext heading. Both forms must agree with the split.
    The split must start an entry at exactly those lines, past the first line (where the draft's first entry starts whatever it holds). A heading
    the split's line rules miss (`Card B` over a line holding only "-", an underline indented with a tab) puts the next entry's cite under the
    entry above it: the reader sees another cite than the one used. A split where cmark draws no heading only narrows a cite and is refused all
    the same (the ruling says "differs"), with one exception: a line holding a raw <h1> to <h6> tag, which cmark's render omits as raw HTML and
    the allowlist refuses in a quoted entry (A1, A2). cmark refusing the text is a difference too. Since #1396 round 4 the split renders the
    draft as written (joined, the text this reads; blanked only gives it its lines) and starts its entries at this render's heading nodes, so G1
    holds by construction and is inert on the cmark path. It guards the line-rule fallback (_entry_starts_by_rule), which runs only when cmark
    refuses the text, where this returns True on its own, or cmarkgfm is missing (entry_starts' except, a SetupError), where this render
    raises it and the run stops with exit 2."""
    try:
        html = _cmark_html(joined, "CMARK_OPT_SOURCEPOS")
    except _TooMuch:
        return True
    drawn = {int(m[1]) - 1 for m in _HEADING_NODE.finditer(html)}
    lines = blanked.split("\n")
    split = {k for k in set(starts) if k not in drawn and not _RAW_HEADING.search(lines[k])}
    return bool((drawn - {0}) - set(starts)) or bool(split - {0})


def _names_answer(raw):
    """True when a reader may see the word "answer" on the line as written: entities decoded, NFKC (a full-width letter), and the
    emphasis, escape and invisible format characters that can split the word taken out. Fail closed: any form of the word counts."""
    from html import unescape  # here, not at the top: html.entities costs every run a few ms, and only a --card run reads it
    s = unicodedata.normalize("NFKC", unescape(raw))
    s = "".join(ch for ch in s if ch not in "*_\\`" and unicodedata.category(ch) != "Cf")
    return "answer" in s.casefold()


def ask_lines(lines, blanked, joined):
    """#1402: the 0-based lines of a draft where a quote may match an ask source (--card). Such a line (comment-blanked) opens with
    **Question:**, **Options rejected:** or **Asked by:** after the prefixes ANSWER_START allows, starts a list item that no other item
    holds, or a paragraph outside every list item, in cmark-gfm's render of the draft as written (a soft-wrapped continuation, an item
    nested under an Answer, a heading, a code block or a table cell is none; every ask line of the DEC log is a top-level "- " item),
    holds no other bold label after its own, and names no answer anywhere (ask_label). A draft cmark refuses has none. Fail closed:
    every other line's quote must match his words."""
    try:
        blocks = ast_blocks(joined, html=_cmark_html(joined, "CMARK_OPT_SOURCEPOS"))
    except _TooMuch:
        return set()
    offs = [0]
    for line in lines:
        offs.append(offs[-1] + len(line) + 1)
    starts, other, items = set(), set(), []  # items: the ends of the list items open at this block (document order: a parent first)
    for tag, a, b, _lang in blocks:
        first, last = bisect.bisect_right(offs, a) - 1, bisect.bisect_right(offs, b) - 1
        while items and items[-1] < a:
            items.pop()
        if tag in ("p", "li"):
            if not items:  # a top-level item, or a paragraph in no item (the item's own first line is the item's)
                starts.add(first)
            if tag == "li":
                items.append(b)
        else:  # a heading, a code block, a table: no line of it is an ask line
            other.update(range(first, last + 1))
    return {i for i in starts - other if ask_label(lines[i], blanked[i])}


def ask_label(raw, blanked):
    """True when a line's text makes it an ask line (ask_lines adds where it sits): the label is read from the comment-blanked line, so
    a label in a comment, which GitHub never shows, does not count; the word "answer" is looked for in the line as written."""
    m = ASK_START.match(blanked)
    return bool(m) and not _OTHER_LABEL.search(blanked, m.end()) and not _names_answer(raw) and not _foreign_letter(blanked)


def _foreign_letter(line):
    """True when the line, outside its «» quotes, shows a letter beyond ASCII (entities decoded, NFKC): a Cyrillic "А" spells "Аnswer:"
    for a reader and not for _names_answer. Measured cost: 1 of the 1,380 ask-field lines of the DEC log holds one."""
    from html import unescape
    s = unicodedata.normalize("NFKC", unescape(SPAN.sub(" ", line)))
    return any(not ch.isascii() and unicodedata.category(ch)[0] == "L" for ch in s)


def _ask_why(t, asks):
    """The FAIL reason for a quote its own his-words sources lack, when an ask source it cites holds it (names sorted: no flag order shows)."""
    only = sorted({name for name, blob in asks if has_word(blob, t)})
    if not only:
        return None
    return f" (found only in {', '.join(only)}, which {'is' if len(only) == 1 else 'are'} the ask, not his words)"


def check(drafts, corpus, sources=None, notes=None, strict=False, stats=None):
    """`sources` (a list of {name, blob, order, by_line}) turns on the own-source rule; without it every span is
    matched against the whole `corpus`. `notes`, when given, collects one line per fallback entry (none under
    strict, where a fallback span is a FAIL). `stats`, when given, gets {"fallback": spans that passed by the fallback}."""
    bad, n = [], 0
    fallback = 0
    cannot = {}
    whole = None if sources else "\n".join(corpus)
    his_all = [s["blob"] for s in sources or [] if s.get("role") != "ask"]
    all_asks = [(s["name"], s["blob"]) for s in sources or [] if s.get("role") == "ask"]
    for d in drafts:
        with open(d, encoding="utf-8") as fh:
            lines = [line.rstrip("\n") for line in fh]  # the file's own lines: \n only, never str.splitlines()
        joined = "\n".join(lines)
        spans = comment_spans(joined)
        blanked = blank_comments(joined, spans)
        # round 14: one fail-closed rule: when GitHub's parser and comment_spans disagree about the comments, no quote of the draft is verified
        ambiguous = any("«" in x for x in lines) and comment_model_differs(joined, spans)
        if ambiguous:  # say which kind, so the writer knows what to change (#1396 round 6)
            ambiguous = _AMBIGUOUS_EARLY if any(comment_ends_early(joined, a, b) for a, b, _closed in spans) else _AMBIGUOUS
        # #1400, #1403: raw HTML above the last quote that html_runs_past cannot read for certain (_HTML_PAST_WHAT): no quote of the draft is verified.
        # HTML below that line cannot change where an earlier cite lands (both parsers read forward), so the render stops there. The render without raw HTML
        # (CMARK_OPT_DEFAULT) only tells the tags cmark writes itself from the raw ones; every raw tag with an HTML element's name is refused.
        html_past = False  # every mode, with or without sources: it refuses a draft GitHub shows differently from the render the other checks read, whatever those checks decide
        quoted_lines = [i for i, x in enumerate(lines) if "«" in x]
        if quoted_lines:
            try:
                cut = _cut_after_last_quote(lines, joined, spans, quoted_lines[-1])
                html_past = html_runs_past(_cmark_html(cut), _cmark_html(cut, "CMARK_OPT_DEFAULT"))
            except _TooMuch:
                html_past = True
        marks = []
        # headings from cmark's render of the draft as written (the lines joined, when no comment was blanked)
        starts = entry_starts(blanked.split("\n"), marks, *(() if blanked == joined else (joined,)))
        offs = [0]
        for line in lines:
            offs.append(offs[-1] + len(line) + 1)
        # round 26 (H1): front matter is read by no model here, so a draft that opens one is not verified, whatever its entries cite
        front = has_front_matter(lines) and any("«" in x for x in lines)
        # round 25 (G1): the entry split is trusted only where it starts an entry at every heading GitHub draws, and nowhere else
        wrong_split = bool(sources) and any("«" in x for x in lines) and heading_structure_differs(joined, blanked, starts)
        entries = {}
        for i, line in enumerate(lines):
            entries.setdefault(starts[i], []).append(line)
        resolved, index, heads = {}, None, {}
        for ln, x, y in marks:  # the heading lines the split read, in their entry's own offsets
            o = offs[ln] - offs[starts[ln]]
            heads.setdefault(starts[ln], []).append((o + x, o + y, "a heading marker"))
        for key, ls in entries.items():
            if sources and any("«" in x for x in ls):
                index = index or RegionIndex(blanked, joined)  # once per draft: the markup a renderer hides, wherever it starts
                resolved[key] = entry_sources(ls, sources, (index, offs[key], heads.get(key, [])))
        counts = {k: sum(len(SPAN.findall(x)) for x in ls if "«" in x and flat_pairs(x)) for k, ls in entries.items() if k in resolved}
        # #1402: a quote may match an ask source (--card) only on an ask field's own line; every other quote must match his words
        asked = ask_lines(lines, blanked.split("\n"), joined) if all_asks and quoted_lines else set()
        for key, (blobs, _asks, _label_, missing, loose) in resolved.items():
            if notes is not None and not strict and counts[key]:
                if not blobs and not missing and not _asks:
                    notes.append(f"{d}:{key + 1}: FALLBACK: the entry has no cite the checker can read, so its {counts[key]} "
                                 "span(s) are matched against the whole corpus (--strict makes this a FAIL)")
                elif not blobs and not missing:  # it names a card (#1402), which is a cite, but cites none of his words
                    notes.append(f"{d}:{key + 1}: FALLBACK: the entry cites no source of his words the checker can read (only a card), so every "
                                 "quote that is not on an ask field's line is matched against the whole corpus of his words (--strict makes this a FAIL)")
                for name in loose:
                    notes.append(f"{d}:{key + 1}: LOOSE: the entry cites {name} with no DEC id, so the whole log is its source "
                                 "(--strict makes this a FAIL; add the DEC id)")
        for i, line in enumerate(lines, 1):
            if "«" not in line and "»" not in line and "&" not in line:
                continue  # no guillemet, no entity: nothing to read on this line
            if ENTITY_GUILLEMET.search(line):  # anywhere: no span or fence is parsed, so no markup shape can hide one
                n += 1
                bad.append(f"{d}:{i}: an HTML-entity guillemet (&laquo; &raquo; &#171; &#187;) cannot be read as a quote — write the « » characters themselves")
                continue
            if not flat_pairs(line):
                # A quote that wraps across lines cannot be checked by a per-line scan, and a nested or stray
                # guillemet hides text from the span scan. Skipping either would pass exactly the long quotes
                # most likely to be paraphrased.
                n += 1
                bad.append(f"{d}:{i}: unbalanced «» on this line (nested, stray or unclosed) — keep each quote flat and on ONE line so it can be checked")
                continue
            blobs, asks, label, missing, loose = resolved.get(starts[i - 1], (None, None, None, None, None))
            for span in SPAN.findall(line):
                n += 1
                t = norm(span)
                if not t:
                    bad.append(f"{d}:{i}: empty «{span}» — a quote must hold his words")
                    continue
                if front:
                    found, why = False, _FRONT_WHAT
                elif ambiguous:
                    found, why = False, ambiguous
                    if sources is not None and missing:  # keep the entry's own reason too (an unterminated comment names itself)
                        why += cannot.setdefault((d, starts[i - 1]), _shown(f" (cannot verify: the entry cites {'; '.join(missing)})"))
                elif html_past and not missing:  # an entry's own cite reason (below) is said first when it has one
                    found, why = False, _HTML_PAST_WHAT
                elif wrong_split:
                    found, why = False, _HEADINGS_WHAT
                elif sources is None:
                    found, why = any_word(t, [whole]), ""
                elif missing:  # a cite that cannot be checked fails even when another cite holds the span
                    key = (d, starts[i - 1])  # per draft: two drafts' entries can start at the same line (#1290 P2)
                    if key not in cannot:  # once per entry, not once per span
                        cannot[key] = _shown(f" (cannot verify: the entry cites {'; '.join(missing)})")
                    found, why = False, cannot[key]
                else:
                    # his words: the entry's own sources of them, else (no cite of his words) the corpus fallback over his words only
                    by_fallback = False
                    if blobs:
                        found = any_word(t, blobs)
                        why = f" (not in its own source: {_shown(label)})"
                        if found and loose and strict:
                            found, why = False, f" (--strict: its entry cites {', '.join(loose)} with no DEC id)"
                    else:
                        found = by_fallback = not strict and any_word(t, his_all)
                        why = " (--strict: its entry has no cite the checker can read)" if strict else ""
                    # the cards it cites; with no cite at all, every card (the fallback), which --strict refuses as it refuses the words fallback
                    pool = asks if (blobs or asks) else ([] if strict else all_asks)
                    if not found and pool:
                        if i - 1 in asked and any_word(t, [b for _n, b in pool]):
                            found, by_fallback = True, not (blobs or asks)
                        else:
                            why = _ask_why(t, pool) or why
                    fallback += bool(found and by_fallback)
                if not found:
                    bad.append(f"{d}:{i}: «{_shown(span)}»" + why)
    if stats is not None:
        stats["fallback"] = fallback
    return n, bad


def _word_char(ch):
    return ch.isalnum() or ch == "_"  # the characters re's \w matches in a str


def has_word(blob, t):
    """True when `t` is in `blob` bounded by non-word characters (the regex `(?<!\\w)t(?!\\w)`), so «go» is not "found"
    inside "good" or "ago". str.find, not re: a lookbehind regex scans a 20 MB blob in Python-speed steps per span."""
    start, end = 0, len(blob)
    while True:
        i = blob.find(t, start)
        if i < 0:
            return False
        j = i + len(t)
        if (i == 0 or not _word_char(blob[i - 1])) and (j == end or not _word_char(blob[j])):
            return True
        start = i + 1


def any_word(t, blobs):
    return any(has_word(b, t) for b in blobs)


def run(ledger, drafts, also, words=None, strict=False, cards=None):
    """cards (#1402): plain-text files that hold the ask (a card, a question somebody else wrote), loaded like words files but matched
    only by a quote on an ask field's own line (ask_lines); a source with no "role" key is his words."""
    corpus, sources = [], []
    try:
        card_words = [p for p in words or [] if os.path.basename(p).casefold().startswith("card")]
        if card_words:
            raise ValueError(f"{os.path.basename(card_words[0])} was passed with --words, but a card is the ask, not his words: "
                             "pass it with --card")
        if ledger:
            by_line = {}
            strings = load_ledger(ledger, by_line)
            corpus += strings
            sources.append({"name": os.path.basename(ledger), "all": strings, "by_line": by_line, "order": sorted(by_line)})
        for kind, paths in (("also", also), ("words", words), ("card", cards)):
            for p in paths or []:
                by_dec = {} if kind == "also" else None
                strings = load_also(p, by_dec) if kind == "also" else load_words(p)
                corpus += strings
                sources.append({"name": os.path.basename(p), "all": strings, "by_line": None, "by_dec": by_dec,
                                **({"role": "ask"} if kind == "card" else {})})
        names = [s["name"] for s in sources]
        dup = sorted({x for x in names if names.count(x) > 1})
        if dup:
            raise ValueError("two sources share the name " + ", ".join(dup) + ": a cite could not tell them apart; rename one")
    except (OSError, ValueError) as e:  # ValueError holds json.JSONDecodeError and UnicodeDecodeError
        print(f"[verbatim] setup error: {e}", file=sys.stderr)
        return 2
    asked = sum(len(s["all"]) for s in sources if s.get("role") == "ask")  # said apart: a card's lines are not his words
    his = len(corpus) - asked
    if not corpus:
        print("[verbatim] setup error: the verbatim corpus is EMPTY — nothing could match; refusing to pass", file=sys.stderr)
        return 2
    for s in sources:
        s["blob"] = "\n".join(s["all"])  # one copy per source, shared by every entry that cites it
    try:
        notes, stats = [], {}
        n, bad = check(drafts, corpus, sources, notes, strict, stats)
    except (OSError, ValueError) as e:
        print(f"[verbatim] setup error: {e}", file=sys.stderr)
        return 2
    # stdout contract: line 0 is the verdict (ledger.py render reads splitlines()[0] and its self-test pins the
    # PASS line byte for byte). A PASS line gains ", K by corpus fallback" only when K > 0 (spans that passed with no
    # cite to check them against); ledger.py render drafts cite every line and passes --strict, so its line never does.
    if bad:
        print(f"[verbatim] FAIL — {len(bad)} of {n} «» span(s) are NOT his exact words. Quote the ledger, or relabel as PARAPHRASE (lead):")
        for b in bad:
            print("   " + b)
        code = 1
    else:
        k = stats.get("fallback", 0)
        if not his and not n:  # cards only, and no quote: nothing could have matched, as with no source at all
            print("[verbatim] setup error: the verbatim corpus is EMPTY — nothing could match; refusing to pass", file=sys.stderr)
            return 2
        print(f"[verbatim] PASS — {n} «» span(s) checked against {his} verbatim source string(s)"
              + (f" and {asked} ask string(s)" if asked else "") + (f", {k} by corpus fallback" if k else "")
              + ("" if his else ", every span on an ask field of a card, none against his words"))
        code = 0
    for note in notes:
        print("[verbatim] " + note)
    return code


def self_test():
    """Positive control: his exact words (re-wrapped) pass. Negative control: a paraphrase fails.
    Setup control: an empty corpus is refused, not passed."""
    with tempfile.TemporaryDirectory() as d:
        led = os.path.join(d, "l.jsonl")
        with open(led, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "intake", "verbatim": "put an agent to do it please"}) + "\n")
        good = os.path.join(d, "good.md")
        with open(good, "w", encoding="utf-8") as fh:
            fh.write("x «put an   agent to do it» y\n")
        wrapped = os.path.join(d, "wrapped.md")
        with open(wrapped, "w", encoding="utf-8") as fh:
            fh.write("OWNER SAID: «put an agent\n")  # a quote wrapped across lines is refused, not skipped
            fh.write("to do it»\n")
        bad = os.path.join(d, "bad.md")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("OWNER SAID: «please delegate this to an agent»\n")
        empty = os.path.join(d, "e.jsonl")
        open(empty, "w").close()
        ok = run(led, [good], None) == 0
        ok &= run(led, [bad], None) == 1
        ok &= run(led, [wrapped], None) == 1
        partial = os.path.join(d, "partial.md")
        with open(partial, "w", encoding="utf-8") as fh:
            fh.write("he said «age» — a fragment of «agent» is not his word\n")
        ok &= run(led, [partial], None) == 1
        ok &= run(empty, [good], None) == 2
        # #310: `his_words` is a source on any record, a list or a string; a hash, when present, must match.
        def sha(text):
            return hashlib.sha256(text.encode("utf-8")).hexdigest()
        words = os.path.join(d, "words.jsonl")
        with open(words, "w", encoding="utf-8") as fh:
            for rec in ({"type": "intake", "verbatim": "a line that keeps this corpus from being empty"},
                        {"type": "intake", "his_words": ["ship it when the gate is green", "and tell me after"]},
                        {"type": "intake", "his_words": "«rotate the keys at the end»",
                         "his_words_sha256": sha("rotate the keys at the end")},      # hashed without its «», as measured
                        {"type": "intake", "ts": "T-WRONG", "his_words": "close the old branches", "his_words_sha256": sha("another text")},
                        {"type": "intake", "his_words": ["stop the deploy", 7]},       # a non-string entry: skipped whole
                        {"type": "intake", "his_words": 42}, {"type": "intake", "his_words": {"a": "b"}},
                        {"type": "intake", "ts": "T-NOT-A-HASH", "his_words": "keep the logs", "his_words_sha256": ["not", "a", "hash"]},
                        # a lone surrogate has no UTF-8: in the words the record is skipped, in its ts the skip line still prints
                        {"type": "intake", "ts": "T-SURROGATE", "his_words": "hold the release \ud800 now", "his_words_sha256": sha("x")},
                        {"type": "intake", "ts": "T-\udc80-TS", "his_words": "pause the import", "his_words_sha256": sha("x")}):
                fh.write(json.dumps(rec) + "\n")
        for name, text, want in (("list", "«gate is green» and «tell me after»", 0), ("hashed", "«rotate the keys»", 0),
                                 ("wrong-hash", "«close the old branches»", 1), ("non-string", "«stop the deploy»", 1),
                                 ("bad-hash-type", "«keep the logs»", 1), ("made-up", "«please delegate this»", 1),
                                 ("surrogate-words", "«hold the release»", 1), ("surrogate-ts", "«pause the import»", 1)):
            draft = os.path.join(d, name + ".md")
            with open(draft, "w", encoding="utf-8") as fh:
                fh.write("he said " + text + "\n")
            ok &= run(words, [draft], None) == want
        # #1085: an entry is checked against the source it cites; a cite of a source not passed fails; the guillemets
        # are a flat run of pairs; a U+2028 inside a quote is not a line break.
        two = os.path.join(d, "two.jsonl")
        with open(two, "w", encoding="utf-8") as fh:
            for answer in ("11 default", "11 yes", "he never\u2028said this"):
                fh.write(json.dumps({"type": "decision", "answer_verbatim": answer}) + "\n")
        for name, text, want in (("own-ok", "### A\n«11 default» ledger line 1\n", 0),
                                 ("own-other-card", "### A\n«11 yes» ledger line 1\n", 1),
                                 ("cite-not-passed", "### A\n«11 yes» source: HIS-WORDS-x.txt\n", 1),
                                 ("nested", "### A\n«I never said «11 yes» at all» ledger line 2\n", 1),
                                 ("stray", "### A\n» «he never\u2028said this» « ledger line 3\n", 1),
                                 ("u2028", "### A\n«he never\u2028said this» ledger line 3\n", 0)):
            draft = os.path.join(d, name + ".md")
            with open(draft, "w", encoding="utf-8") as fh:
                fh.write(text)
            ok &= run(two, [draft], None) == want
        ok &= run(two, [os.path.join(d, "own-ok.md")], None, strict=True) == 0
        nocite = os.path.join(d, "nocite.md")
        with open(nocite, "w", encoding="utf-8") as fh:
            fh.write("### A\n«11 yes»\n")
        ok &= run(two, [nocite], None) == 0 and run(two, [nocite], None, strict=True) == 1
        # #1222: the verdict line counts the spans that passed by the fallback; a cite that cannot be read or checked fails
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            run(two, [nocite], None)
        ok &= buf.getvalue().splitlines()[0] == ("[verbatim] PASS — 1 «» span(s) checked against 3 verbatim source string(s)"
                                                 ", 1 by corpus fallback")
        for name, text, want in (("rec-narrow", "### A\n«11 yes» ledger record 1\n", 1), ("bare-rec", "### A\n«11 yes» record 1\n", 0), ("list-ok", "### A\n«11 yes» ledger lines 1, 2\n", 0),
                                 ("unterminated", "### A\n«11 default» ledger line 1\n<!-- ledger line 2\n", 1),
                                 ("unpassed+line", "### A\n- **Source:** HIS-WORDS-x.txt\n«11 default» ledger line 1\n", 1),
                                 # #1290 round 3: an entity guillemet is a quote the scan cannot read (ENTITY_GUILLEMET; the
                                 # span scan alone passes this draft), and a "<!--" in a code span is hidden: "cannot verify"
                                 ("entity", "### A\n«11 default» &laquo;made up&raquo; ledger line 1\n", 1),
                                 ("span-comment", "### A\n«11 yes» ledger line 1 `x <!-- ledger line 2 --> y`\n", 1),
                                 ("plain-comment-line", "### A\n«11 default» ledger line 1\n\n<!-- a note -->\n", 0),
                                 # #1396 round 6: GitHub's HTML5 stage ends a comment at "--!>", so <h2>B</h2> is drawn and line 2 is entry B's cite
                                 ("r6-bang-arrow-ends-a-comment", "### A\n«11 yes» ledger line 1\n\n<!-- x --!>\n<h2>B</h2>\n-->\nledger line 2\n", 1),
                                 # #1400: a tag cmark ends at the blank line stays open in HTML5 and takes heading B and its cite into the attribute
                                 ("r1400-dangling-attribute-quote", "### A\n<div title='\n\n### B\n«11 yes» ledger line 2\n", 1),
                                 ("r1400-closed-tag-control", "### A\n<nn title='x'>y</nn>\n\n### B\n«11 yes» ledger line 2\n", 0),
                                  ("r1403-known-tag-above-a-quote", "### A\n<div title='x'>y</div>\n\n### B\n«11 yes» ledger line 2\n", 1),
                                 # round 24 (F1): a comment inside a paragraph is raw HTML (an html_inline) to the allowlist, so the origin/main control
                                 # "plain-comment" (a note at the end of the cite line, want 0) is refused: fail-closed, and a whole-line comment above still passes
                                 ("plain-comment", "### A\n«11 default» ledger line 1 <!-- a note -->\n", 1),
                                 # #1307: markup a renderer hides ("ledger line 2" is read as a cite) is "cannot verify"
                                 ("pi-hidden", "### A\n«11 yes» ledger line 1 <?x ledger line 2 ?>\n", 1),
                                 # #1311: only a span the checker reads counts: a cite in a link destination fails, a title elsewhere does not
                                 ("dest-hidden", "### A\n«11 yes» ledger line 1 [x](<ledger line 2>)\n", 1),
                                 ("link-elsewhere", "### A\n«11 yes» ledger line 2 [x](u \"t\")\n", 1),
                                 # #1311 round 22 (A2): any inline of cmark's tree but text, a break, a code span, emphasis and strong; a
                                 # placeholder in a code span and "a < b" are text
                                 ("html-in-entry", "### A\n«11 yes» ledger line 2 <rp>x</rp>\n", 1),
                                 ("html-after-a-blank", "### A\n«11 yes» ledger line 1\n<rp>\n\nledger line 2\n", 1),
                                 ("html-formfeed-tag", "### A\n«11 yes» ledger line 1 <abbr\ftitle=\"ledger line 2\">x</abbr>\n", 1),
                                 ("code-span-placeholder", "### A\n«11 yes» ledger line 2 and `<port>`, a < b\n", 0),
                                 # (A4): after the number only the end of the line, an ASCII space or ), or . , ; : before the end or a space
                                 ("number-then-emphasis", "### A\n«11 yes» ledger line 2*0*\n", 1),
                                 ("number-then-code-span", "### A\n«11 yes» ledger line 2`0`\n", 1),
                                 ("number-then-dot", "### A\n«11 yes» ledger line 2.\n", 0),
                                 ("number-then-paren", "### A\n(«11 yes» ledger line 2)\n", 0),
                                 # (A1): a block of the document is a heading, a paragraph, a thematic break, a list or a code block of those
                                 ("a1-quote", "### A\n«11 yes» ledger line 2\n\n> quoted\n", 1),
                                 ("a1-table", "### A\n«11 yes» ledger line 2\n\n| a |\n|---|\n| b |\n", 1),
                                 ("a1-html-block", "### A\n«11 yes» ledger line 1\n\n<div>\nledger line 2\n</div>\n", 1),
                                 ("a1-quote-hides-heading", "> <rp>\n>\n> # B\n> ledger line 2\n\n«11 yes» ledger line 1\n", 1),
                                 ("a1-list-and-code", "### A\n- **Answer:** «11 yes» ledger line 2\n\n```\nx\n```\n---\n", 0),
                                 # (E1): a comment that starts its line, with anything but blanks after its -->, is raw HTML to GitHub
                                 ("e1-rp-after-a-comment", "### A\n«11 yes» ledger line 1\n<!--\nx --><rp>\nledger line 2\n", 1),
                                 ("e1-rp-after-a-comment-line", "### A\n«11 yes» ledger line 1\n\n<!-- c --><rp>\nledger line 2\n", 1),
                                 ("e1-comment-line-alone", "### A\n«11 yes» ledger line 2\n<!-- a note -->  \n\ntext\n", 0),
                                 # (F1, round 24): the allowlist reads the render of the draft as written: an indented comment stays in its paragraph, a comment
                                 # between two words of a cite is raw HTML, a comment that is a whole html_block hides only itself
                                 ("f1-indented-comment-then-rp", "### A\n«11 yes» per ledger line 1\n    <!-- c -->\n    <rp>\nledger line 2\n", 1),
                                 ("f1-comment-inside-a-cite", "### A\n«11 yes» per ledger<!-- c -->line 2\n", 1),
                                 ("f1-comment-then-rp-in-an-item", "### A\n«11 yes» per ledger line 1\n\n- <!-- c --><rp>\n  ledger line 2\n", 1),
                                 ("f1-comment-in-the-text-of-a-tight-item", "### A\n- «11 yes» ledger line 2\n  <!-- c -->\n", 1),
                                 ("f1-comment-block-between-paragraphs", "### A\n«11 yes» per ledger line 2\n\n<!-- c -->\n\ntext\n", 0),
                                 ("f1-comment-block-in-an-item", "### A\n«11 yes» per ledger line 2\n\n- a\n\n  <!-- c -->\n\n- b\n", 0),
                                 # (F4, round 24, found by the differential fuzz): cmark gives a fence in a nested item the position of the line after it
                                 ("f4-fence-in-a-nested-item-then-rp", "### A\n«11 yes» per ledger line 1\n\nledger line 2,\n- - ```\n<rp>\n", 1),
                                 # (F2, round 24): a task box before a definition, and a line that starts with [^, are refused
                                 ("f2-definition-after-a-task-box", "### A\n«11 yes» ledger line 1\n- [ ] [a]: /u\n  (ledger line 2)\n", 1),
                                 ("f2-footnote-line", "### A\n«11 yes» ledger line 2\n\n[^a] a note\n", 1),
                                 ("f2-task-box-with-a-label-that-is-no-definition", "### A\n- [ ] «11 yes» ledger line 2 and [a] b\n", 0),
                                 # (E2): a line that starts with [label]: after its container prefixes is a definition, whatever its destination
                                 ("e2-definition-in-an-item", "### A\n«11 yes» ledger line 1\n- [a]: /u\u00a0x\n  (ledger line 2)\n", 1),
                                 ("e2-bracket-in-the-text", "### A\n«11 yes» ledger line 2, see [1] and [2]\n", 0),
                                 # the widening's condition (1): a list item holds no quote (condition (2), a Cf in a quote, is checked below)
                                 ("cond1-quote-in-an-item", "### A\n«11 yes» ledger line 1\n\n- a\n\n  > ledger line 2\n", 1),
                                 # (A2): a link, an image, an autolink, strikethrough or a footnote reference is refused; bold and code are not
                                 ("a2-image", "### A\n«11 yes» ledger line 2 ![x](u)\n", 1),
                                 ("a2-autolink", "### A\n«11 yes» ledger line 2 <https://x.y>\n", 1),
                                 ("a2-bold-and-code", "### A\n**Answer:** «11 yes» per ledger line 2, `x` and *y*\n", 0),
                                 # (A3): no Cf, Zl, Zp or Zs but U+0020, and no form feed or vertical tab, on the cite's line
                                 ("a3-nbsp", "### A\n«11 yes» ledger line 2 and a\u00a0b\n", 1),
                                 ("a3-line-separator", "### A\n«11 yes» ledger line 2 and a\u2028b\n", 1),
                                 ("a3-form-feed", "### A\n«11 yes» ledger line 2 and a\fb\n", 1),
                                 # (G2, round 25): a Cc character is no space to a reader: U+001C to U+001F are dropped, U+0085 shows as U+FFFD; refused on the line and in a quote
                                 ("g2-1c-between-the-cite-words", "### A\n«11 default» per ledger line 1 and ledger\x1cline\x1c2\n", 1),
                                 ("g2-85-between-the-cite-words", "### A\n«11 default» per ledger line 1 and ledger\x85line\x852\n", 1),
                                 ("g2-control-in-a-quote", "### A\n«11\x1fyes» ledger line 2\n", 1),
                                 ("g2-tab-in-the-cite-is-fine", "### A\n«11 yes» per ledger\tline\t2\n", 0),
                                 # (G1, round 25): GitHub draws a heading the entry split misses (a line holding only "-", a tab-indented underline), so the next cite is not the entry's
                                 ("g1-dash-only-underline", "### A\n«11 yes» per ledger line 1\n\nCard B\n-\nledger line 2\n", 1),
                                 ("g1-tab-underline-in-an-item", "### A\n«11 yes» per ledger line 1\n\n- Card B\n\t---\nledger line 2\n", 1),
                                 ("g1-three-dash-underline-is-split", "### A\n«11 yes» per ledger line 2\n\nCard B\n---\nledger line 1\n", 0),
                                 # (H1, round 26): a draft that opens YAML front matter is not verified: a YAML comment line there is no heading on GitHub's table
                                 ("h1-yaml-comment-in-front-matter", "---\ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("h1-dots-closer", "---\n# ledger line 2\n...\n«11 yes» per ledger line 1\n", 1),
                                 ("h1-immediate-dots-closer", "---\n...\n### A\n«11 yes» ledger line 2\n", 1),
                                 ("h1-honest-draft-below-a-block", "---\ntitle: x\n---\n«11 yes» per ledger line 2\n", 1),
                                 ("h1-no-closer-is-no-front-matter", "---\n### A\n«11 yes» per ledger line 2\n", 0),
                                 # (R27-1, round 27): GitHub takes "---" plus trailing spaces or tabs as a fence; the checker must too
                                 ("r27-space-opener", "--- \ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("r27-tab-opener", "---\t\ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("r27-two-space-opener-space-closer", "---  \ntitle: x\n# ledger line 2\n--- \n«11 yes» per ledger line 1\n", 1),
                                 ("r27-space-opener-no-closer-is-no-front-matter", "--- \n### A\n«11 yes» per ledger line 2\n", 0),
                                 ("r28-form-feed-opener", "---\f\ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("r28-vertical-tab-opener", "---\v\ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("r28-form-feed-closer", "---\ntitle: x\n# ledger line 2\n---\f\n«11 yes» per ledger line 1\n", 1),
                                 ("r28-vertical-tab-closer", "---\ntitle: x\n# ledger line 2\n---\v\n«11 yes» per ledger line 1\n", 1),
                                 ("r28-BOM-before-opener", "\ufeff---\ntitle: x\n# ledger line 2\n---\n«11 yes» per ledger line 1\n", 1),
                                 ("r28-tab-closer", "---\ntitle: x\n# ledger line 2\n---\t\n«11 yes» per ledger line 1\n", 1),
                                 # GitHub shows these as text, not front matter: only trailing ASCII blanks are cut, and both markers must match whole lines.
                                 ("r1-nbsp-opener-is-text", "---\u00a0\na\n---\n«11 yes» per ledger line 2\n", 0),
                                 ("r1-leading-space-opener-is-text", " ---\n### A\n«11 yes» ledger line 2\n---\n", 0),
                                 ("r2-dots-opener-is-text", "...\na\n---\n«11 yes» per ledger line 2\n", 0),
                                 ("r1-opener-with-word-is-text", "--- x\na\n---\n«11 yes» per ledger line 2\n", 0),
                                 ("r1-closer-with-word-is-text", "---\na\n--- x\n«11 yes» per ledger line 2\n", 0),
                                 ("r2-leading-space-closer-is-text", "---\na\n ---\n«11 yes» per ledger line 2\n", 0),
                                 ("r2-nbsp-closer-is-text", "---\na\n---\u00a0\n«11 yes» per ledger line 2\n", 0),
                                 # (A4): "2,001" and a tab are no clean end
                                 ("a4-thousands-comma", "### A\n«11 yes» ledger line 2,001 says\n", 1),
                                 ("a4-bang", "### A\n«11 yes» ledger line 2!\n", 1),
                                 # (E3): A4 after EVERY number of a cite list
                                 ("e3-thousands-comma-at-the-end", "### A\n«11 yes» ledger line 2,001\n", 1),
                                 ("e3-list-no-space", "### A\n«11 yes» ledger lines 1,2\n", 1),
                                 # (E5): a task-list box is allowed as the first child of a list item; a raw input is not
                                 ("e5-task-box", "### A\n- [x] «11 yes» ledger line 2\n", 0),
                                 ("e5-raw-input", "### A\n«11 yes» ledger line 2 <input type=\"checkbox\" disabled>\n", 1),
                                 # (E4): a cite number is ASCII digits only: U+09E8 is a Bengali 2, so this entry cites nothing (the corpus
                                 # fallback passes «11 default»; read as line 2 it would fail, line 2 holding «11 yes»)
                                 ("e4-bengali-digit", "### A\n«11 default» ledger line \u09e8\n", 0),
                                 ("e3-list-with-space", "### A\n«11 yes» ledger lines 1, 2\n", 0),
                                 ("a4-comma-space", "### A\n«11 yes» ledger line 2, says\n", 0),
                                 # (c) before round 22: any format character (category Cf) on a cite line, not a fixed list of them
                                 ("format-soft-hyphen", "### A\n«11 yes» ledger line 2 and a\u00adb\n", 1),
                                 ("format-arabic-letter-mark", "### A\n«11 yes» ledger line 2 and a\u061cb\n", 1),
                                 ("format-zwsp", "### A\n«11 yes» ledger line 2 and a\u200bb\n", 1),
                                 ("no-format-char", "### A\n«11 yes» ledger line 2 and ab\n", 0)):
            draft = os.path.join(d, name + ".md")
            with open(draft, "w", encoding="utf-8") as fh:
                fh.write(text)
            ok &= run(two, [draft], None) == want
        # CRLF is normalized by open() before has_front_matter sees lines. Without that, its fence is missed.
        crlf = os.path.join(d, "front-crlf.md")
        with open(crlf, "w", encoding="utf-8", newline="") as fh:
            fh.write("---\r\n### A\r\n«11 yes»\r\n\r\n---\r\n")
        ok &= any("cannot verify: front matter" in reason for reason in check([crlf], ["11 yes"])[1])
        # #1311 round 23, the widening's condition (2): his words may hold a Zl or a form feed, but a format character (here a ZWSP) in a quote on a
        # cite's line is refused even when the ledger holds the same bytes
        zw = os.path.join(d, "zw.jsonl")
        with open(zw, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "decision", "answer_verbatim": "11 yes\u200b"}) + "\n")
        draft = os.path.join(d, "zw.md")
        with open(draft, "w", encoding="utf-8") as fh:
            fh.write("### A\n«11 yes\u200b» ledger line 1\n")
        ok &= run(zw, [draft], None, strict=True) == 1
        # #1402: a card (--card) is the ask: its text verifies a quote on an ask field's own line, never his Answer; a card as --words is refused
        card = os.path.join(d, "card-9999-x.txt")
        with open(card, "w", encoding="utf-8") as fh:
            fh.write("11. is the gate strict\nthe hub wrote this\n")
        for name, answer, want in (("card-question", "«11 yes» ledger line 2", 0), ("card-answer", "«the hub wrote this» ledger line 2", 1)):
            draft = os.path.join(d, name + ".md")
            with open(draft, "w", encoding="utf-8") as fh:
                fh.write(f"### A\n- **Asked by:** card-9999-x.txt\n- **Question:** «is the gate strict»\n- **Answer:** {answer}\n")
            ok &= run(two, [draft], None, strict=True, cards=[card]) == want
        ok &= run(two, [draft], None, [card]) == 2
        # a card quote in an entry that cites nothing is no cite: --strict refuses it, as it refuses the words fallback (#1409 follow-up)
        draft = os.path.join(d, "card-nocite.md")
        with open(draft, "w", encoding="utf-8") as fh:
            fh.write("### A\n- **Question:** «is the gate strict»\n")
        ok &= run(two, [draft], None, strict=True, cards=[card]) == 1 and run(two, [draft], None, cards=[card]) == 0
    # #1311 round 26, H2: the cite pattern itself reads a space or a tab between its words and never a control character (A3 refuses the line too, so the
    # table above cannot tell _WS put back to [^\S\n], which reads U+001C to U+001F and U+0085 as spaces, from the right one)
    ok &= bool(LEDGER_CITE.search("ledger line 2")) and bool(LEDGER_CITE.search("ledger\tline\t2"))
    ok &= not any(LEDGER_CITE.search(f"ledger{c}line{c}2") for c in ("\x1c", "\x1d", "\x1e", "\x1f", "\x85", "\f", "\v"))
    # #1396 round 6 (G5): the line-rule fallback (no cmarkgfm, or a text cmark refuses) reads a standalone "---" as a break, never a paragraph's first line
    ok &= _entry_starts_by_rule(["---", "Card B", "---"]) == [0, 1, 1]
    print("[verbatim] self-test", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ledger")
    ap.add_argument("--also", action="append", help="extra verbatim source (docs/workflow/Owner-Decisions-Log.md)")
    ap.add_argument("--words", action="append", help="plain-text words file (a HIS-WORDS file), a source of its whole text")
    ap.add_argument("--card", action="append", help="plain-text file of the ask (a card, a question somebody else wrote): a source only for"
                    " a quote on a **Question:**, **Options rejected:** or **Asked by:** line, never for his answer (#1402)")
    ap.add_argument("--strict", action="store_true", help="an entry that cites no source is a FAIL, not a corpus-wide fallback")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("drafts", nargs="*")
    a = ap.parse_args()
    try:
        if a.self_test:
            return self_test()
        if not a.drafts:
            ap.print_help()
            return 2
        return run(a.ledger, a.drafts, a.also, a.words, a.strict, a.card)
    except SetupError as e:
        print(e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
