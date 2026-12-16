# terminal-screen

Redacts credential shapes in terminal or agent output before a dashboard shows it: Anthropic, AWS, Google,
GitHub, GitLab and Slack tokens, JWTs, `sk-` keys, and credential URIs (`scheme://user:password@`), each
replaced with `[redacted]`. A token glued to an ANSI colour code (`ESC[0m` or the literal text `\x1b[0m`) is
found too. Linear on any input; text with no token comes back byte for byte.

    from screen import screen, screen_at, screen_with_literal_csi
    python3 screen.py < log.txt

Self-test:

    python3 screen.py --self-test        # last line: screen self-test: 13 cases, 13 as expected

Needs: Python 3.10 or later, standard library only. It is a backstop for known shapes, not a secret scanner.
