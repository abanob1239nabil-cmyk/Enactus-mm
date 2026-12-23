# Checks

Two scripts, no dependencies.

    node test/check.mjs index.html     # syntax, duplicate functions, version markers
    node test/smoke.mjs index.html     # renders every screen in headless Chrome

`check.mjs` fails if a script block does not compile, if a function is defined twice at
the top level (the later copy silently wins, which is how a fix lands in one copy while
the old one keeps running), or if `APP_VER`, `<meta name="mnc-ver">`, the first CHANGELOG
entry and `version.json` disagree.

`smoke.mjs` boots the app with a seeded team, unlocks it, and walks every screen as an
admin and as a member at 390 and 360 px. It fails on a dead screen, a console error, a
stray "undefined" in the page text, or horizontal overflow. It needs Chrome on the PATH
(or `CHROME_PATH`) and Node 22+ for the built-in WebSocket.

Both run on every push to `main` from `.github/workflows/check.yml`.
