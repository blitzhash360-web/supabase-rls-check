# supabase-rls-check

**Find open Supabase tables, `USING (true)` policies and leaked service-role keys in your migrations before strangers do. Offline, no account, one command.**

[![CI](https://github.com/blitzhash360-web/supabase-rls-check/actions/workflows/ci.yml/badge.svg)](https://github.com/blitzhash360-web/supabase-rls-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Node >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-included-blue)](#github-action)
[![Built by BlitzHash](https://img.shields.io/badge/Built%20by-BlitzHash-0a1628)](https://blitzhash.com)

![supabase-rls-check demo output](docs/screenshot.png)
<sub>Real output of `npx github:blitzhash360-web/supabase-rls-check --demo`, which scans the example schema in [fixtures/](fixtures).</sub>

## Using an AI coding agent? Paste this prompt

```text
Set up https://github.com/blitzhash360-web/supabase-rls-check in this project (check, fixes in new migrations with my OK, CI gate) by following its AGENTS.md completely (every step, not just the install), then run the verification steps and tell me the results.
```

Works with Cursor, Claude Code, Codex, Copilot, Windsurf and other agents that read [`AGENTS.md`](AGENTS.md), which holds the full step-by-step procedure, a Definition of done and rollback steps.

## Quick start (3 steps)

You need [Node.js 18 or newer](https://nodejs.org). Nothing else.

```bash
# 1. See it work on the bundled example schema (nothing of yours is read)
npx -y github:blitzhash360-web/supabase-rls-check --demo

# 2. Run it on your own migrations (or a SQL dump)
npx -y github:blitzhash360-web/supabase-rls-check --sql ./supabase/migrations

# 3. Optional: also scan your frontend for service-role leaks, then fix CRITICAL / HIGH and re-run
npx -y github:blitzhash360-web/supabase-rls-check --sql ./supabase/migrations --frontend ./src
```

No account. No network call to your project. Never paste a **service-role** key into this tool or a public issue: it only needs your SQL files and (optionally) your frontend source. It exits with code `1` when it finds something at `--fail-on` severity (default `high`), so it drops straight into CI.

## What it checks

| Check | Severity | Why it matters |
|---|---|---|
| Table created without `ENABLE ROW LEVEL SECURITY` | critical | With the Data API on, the anon key can read/write the whole table |
| `USING (true)` / `WITH CHECK (true)` policies | critical | RLS is "on" but every row is still public to whoever can call the API |
| `storage.buckets` marked `public = true` | high | Anyone with the URL can download the files |
| `service_role` JWT or `NEXT_PUBLIC_*SERVICE_ROLE*` in frontend / `.env*` | critical | The service role bypasses RLS entirely — it must never ship to the browser |

All `--sql` files are read as one migration history in file-name order, so a table secured or a policy dropped in a later migration counts as fixed. Fix problems with a new migration; never edit one that already ran.

## Why this matters (plain English)

If you built with Lovable, Bolt, Cursor, v0, or Replit + Supabase, the preview can look perfect while your `orders` or `messages` table is wide open. AI scaffolds often suggest **"Enable read access for all users"** with `using (true)`. That turns Row Level Security into a decorative lock: the badge says secure, the door is open.

This checker reads your SQL migrations (or a dump) offline and lists the exact policies and tables to fix. Pair it with an **Empty-Account Test**: open the app in a private window with a brand-new user and confirm you cannot see anyone else's rows.

## GitHub Action

Copy the workflow from [`examples/rls-check.yml`](examples/rls-check.yml) into `.github/workflows/`, or use the composite action:

```yaml
- uses: blitzhash360-web/supabase-rls-check@main
  with:
    sql: supabase/migrations
    frontend: src
    fail-on: high
```

## Options

```text
--sql, -s <path>       SQL dump or migrations folder (repeatable)
--frontend, -f <path>  Frontend / env tree to scan (repeatable)
--json                 JSON report
--fail-on <level>      critical|high|medium|low (default: high)
--demo                 Scan the bundled example schema
--no-color             Disable ANSI colors
```

## Develop / test

```bash
git clone https://github.com/blitzhash360-web/supabase-rls-check
cd supabase-rls-check
npm test
node bin/supabase-rls-check.js --demo
```

Fixtures under `fixtures/bad` and `fixtures/good` are intentional demo schemas — not real client data.

## Credits

- Inspired by the Supabase docs on [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security) and the community pattern of auditing `USING (true)` policies.
- Related open-source work worth knowing (we are **not** a rebrand of these): [VibeRaven](https://github.com/ohad6k/VibeRaven), [supashield](https://github.com/Rodrigotari1/supashield), [supabase-rls-checker](https://github.com/hand-dot/supabase-rls-checker) (Chrome extension). This repo is a small offline CLI + Action focused on migrations/dumps and frontend service-role leaks.

## License

MIT © BlitzHash

---

Want a person to read your results? 15-minute launch review: [blitzhash.com/check?utm_source=github&utm_medium=readme&utm_campaign=supabase-rls-check](https://blitzhash.com/check?utm_source=github&utm_medium=readme&utm_campaign=supabase-rls-check)
