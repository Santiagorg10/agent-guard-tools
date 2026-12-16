# cdp-toolkit

Small dependency-free Node scripts that drive an already running Chrome through the DevTools protocol on
`127.0.0.1:9222`. Each prints as little as possible: no tab URL, and a host check before acting on a tab.

| script | arguments | what it does |
|---|---|---|
| `cdp-eval.mjs` | `<tabIdPrefix> <expectedHost> <scriptFile>` | runs one function expression in the tab, dismisses dialogs, prints the return value as JSON |
| `cdp-goto.mjs` | `<targetId> <url>` | navigates a fresh page (no host check) |
| `cdp-click.mjs` | `<tabIdPrefix> <expectedHost> <x> <y>` | a trusted mouse click at CSS coordinates |
| `cdp-key.mjs` | `<tabIdPrefix> <host> <cssSelector> Enter` | focuses an element and sends Enter |
| `ctx-new.mjs` | `<url>` | creates an isolated browser context and one blank page; prints `{ctx, target}` |
| `ctx-dispose.mjs` | `<browserContextId>` | disposes a context made by `ctx-new.mjs` |
| `hop-rec.mjs` | `<targetId> <seconds> <outFile>` | records document navigations and redirects as host and path only |
| `cdp-shot-url.mjs` | `<tabIdPrefix> <expectedHost> <out.png>` | a screenshot stamped with the page's origin, path and UTC time (no query or hash) |

Needs: Node 22 or later (global `fetch` and `WebSocket`) and Chrome started with
`--remote-debugging-port=9222` (the port is fixed in each script).

Self-test: none. `node --check <file>` checks the syntax of each; a live run needs a Chrome on port 9222.
