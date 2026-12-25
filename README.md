# EnvGuard: .env schema diff & secret hygiene (browser demo)

Paste a `.env` file and, optionally, its `.env.example`. EnvGuard shows what drifted, what looks like a leaked secret, and can generate a sanitized `.env.example`. It all runs in your browser tab.

**Live demo:** https://loaitayem.github.io/envguard-schema-diff/

## In VS Code: free and Pro

The free extension checks one `.env` against its `.env.example` as you type: syntax, duplicate keys, missing and undocumented keys, with quick fixes. That part stays free and never touches the network.

**EnvGuard Pro, $19 once** adds what you need when there is more than one environment:
- a drift matrix across every `.env*` file in the folder (example, local, staging, production), redacted;
- type mismatches and leftover placeholders (`CHANGEME`, `TODO`) between environments;
- a 44-rule secret scanner plus an entropy check on keys named `*_SECRET`, `*_KEY`, `*_TOKEN`;
- typed config generated from your keys: TypeScript `env.d.ts`, Zod, Python Pydantic;
- a SARIF export for GitHub code scanning.

[Install EnvGuard from the VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=loaitayem.envguard-schema-diff) · [Buy Pro ($19, one-time)](https://buy.polar.sh/polar_cl_cZ1H0hsfnoYsp7YD7iL7YB8eN1DElkReVuG3O1rJMgG). Pro activation needs extension version 1.0.2 or later; until the Marketplace shows it, install the [1.0.2 file from Releases](https://github.com/loaitayem/envguard-schema-diff/releases/tag/v1.0.2) with Install from VSIX. Then run **EnvGuard: Activate / Manage Pro License** and paste the key from your receipt. The only network call Pro makes is the license check with Polar.

## Why you can paste a real `.env` here

- The page ships a Content Security Policy with `connect-src 'none'`, so the browser itself blocks any network request from the page. Open the dev tools Network tab and watch it stay empty.
- No external scripts, fonts, images or CDNs. Everything the page runs is in this repository.
- Values are masked in every finding and in the Markdown report (for example `sk_l***...9f2a`). The generated `.env.example` never contains an original value or a comment.
- All DOM is built with `createElement` and `textContent`. The code has no `innerHTML`, `eval` or inline script, so a hostile value such as `<img src=x onerror=alert(1)>` is shown as text.

## What it checks

| Check | Result |
| --- | --- |
| Required key in `.env.example` missing from `.env` | error |
| Key in `.env` that `.env.example` does not document | warning |
| Duplicate key (later value wins) | warning |
| Empty value | warning (info if the schema default is empty too) |
| Placeholder value such as `changeme` or `your_key_here` | warning, error when the file name contains `prod` |
| Weak secret on a `*_SECRET`, `*_KEY`, `*_TOKEN`, `*_PASSWORD` style key | warning, error for production files |
| Type mismatch against the schema (for example `PORT=eighty` vs `PORT=3000`) | error |
| Syntax: missing `=`, invalid key, unterminated quote, trailing characters, unescaped space, BOM, NUL | error or warning |
| Known credential formats and high-entropy secrets | error or warning, value masked |

It also has three one-click samples, live Error / Warning / Info counters, a sanitized `.env.example` generator (copy or download), "add missing keys to .env.example" using safe placeholders only, and a Markdown audit export.

## Relationship to the VS Code extension

The parser, drift engine and secret scanner here are the same modules as in the EnvGuard & Schema Diff VS Code extension, bundled for the browser by `scripts/bundle-core.mjs`. The extension has a free linter (syntax, duplicate keys, `.env` vs `.env.example` diff) and a one-time $19 Pro tier (multi-environment drift matrix, 44-rule secret scanner, typed schema generation, SARIF export). In the extension the secret scanner and the placeholder and type-mismatch checks belong to Pro; this demo lets you try them for free. The extension is not yet published on the Marketplace.

## Run it locally

No install step and no dependencies. Serve the folder with any static server, or open `index.html` directly.

```sh
node --test test/site.test.mjs      # unit and static checks
node test/verify-chrome.mjs         # headless Chrome end to end, at / and at /envguard-schema-diff/
node scripts/hygiene.mjs            # prints HYGIENE_CLEAN
node scripts/bundle-core.mjs --check
```

`verify-chrome.mjs` needs Google Chrome (set `CHROME_PATH` if it is not at the macOS default). It fails on any console error, page error or failed network request.

`core-bundle.js` is the canonical browser copy. Regenerating it needs the extension's `src/core/` directory: `node scripts/bundle-core.mjs --core-dir <path>`.

## Transparency

This project was built with AI-assisted engineering, then checked with automated tests (unit, static and headless-browser end to end).

## License

Free to use, not to resell. See `LICENSE`.

## Scan a whole repository

This check is one of the six engines in GuardSuite: EnvGuard, SpecGuard, ActionGuard, DockerGuard, SQLGuard and KubeGuard, run together offline over a repository with CI gates and HTML, SARIF, CSV and JSON reports. Try the free in-browser playground at https://loaitayem.github.io/guardsuite-cli/ or get the Pro command line tool ($29, one-time) at https://loaitayem.itch.io/guardsuite-cli.

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
