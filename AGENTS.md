# AGENTS.md — supabase-rls-check

Instructions for AI coding agents (Cursor, Claude Code, Codex, Copilot, Windsurf, Gemini, Qoder and others).

**Which case are you in?**

- **You were given this repo's link and asked to check / set it up in a project** → follow [Set up supabase-rls-check in a project](#set-up-supabase-rls-check-in-a-project), every step, in order.
- **You are working on this repo's own code** → skip to [Working on this repo](#working-on-this-repo).

---

## Set up supabase-rls-check in a project

**Do not stop after the demo or one run.** The job is done when the project's SQL and frontend have been checked, each finding is explained (and fixed in a new migration with the user's OK), and a CI gate re-checks every change. Finish every step and the [Definition of done](#definition-of-done).

What it is: an offline, zero-dependency Node CLI that reads SQL migrations or a dump and flags tables without `ENABLE ROW LEVEL SECURITY`, `USING (true)` / `WITH CHECK (true)` policies, public storage buckets, and `service_role` keys or `NEXT_PUBLIC_*SERVICE_ROLE*` in frontend files and `.env*`. It never connects to the Supabase project. Node.js 18+, no install, no account.

### Step 0 — Ground rules (no regressions)

1. Run `git status`. Work on a clean tree or a new branch (`git checkout -b add-rls-check`).
2. The check changes nothing. Setup adds only `.github/workflows/supabase-rls-check.yml` (and optionally a `package.json` script). Fixes go in **new** migration files; never edit a migration that has already run.
3. Never paste a service-role key anywhere (chat, flags, issues). The tool needs only files.
4. Run the host's checks before and after any fix (`build`, `lint`, `typecheck`, `test` if present).

### Step 1 — Detect SQL and frontend folders

```bash
ls -d supabase/migrations migrations db/migrations prisma/migrations supabase/schema.sql 2>/dev/null   # SQL
ls -d src app pages components lib public 2>/dev/null                                                 # frontend
grep -l "supabase" package.json 2>/dev/null
```

No SQL in the repo (schema only lives in the Supabase dashboard)? Ask the user for a schema dump (`supabase db dump --schema public -f schema.sql` with the Supabase CLI, run by the user) or check only the frontend.

### Step 2 — Run the check

```bash
npx -y github:blitzhash360-web/supabase-rls-check --sql supabase/migrations --frontend src --fail-on high
echo "exit=$?"     # 0 = nothing at high or worse, 1 = findings at --fail-on or worse, 2 = usage error
```

Repeat `--sql` / `--frontend` for each folder found in Step 1. Expected: a header line `SQL files: N · frontend files: M` (both should be above 0 for folders you passed), then a list of findings grouped by severity with file, table/policy name and the fix, or a clean result. Use `--json` for structured output. To see every check fire first: `npx -y github:blitzhash360-web/supabase-rls-check --demo`.

### Step 3 — Fix (only with the user's OK)

For each critical/high finding, propose a **new** migration (e.g. `supabase/migrations/<timestamp>_enable_rls.sql`), show it, apply only after a yes:

```sql
alter table public.<table> enable row level security;
-- replace a USING (true) policy with an owner check, for example:
drop policy if exists "<old policy>" on public.<table>;
create policy "<table>_owner_select" on public.<table>
  for select using ((select auth.uid()) = user_id);
```

Adjust the column to the table's real owner column; ask if unclear. A service-role key in frontend code or a `NEXT_PUBLIC_` variable must move to server-only code, and the user must rotate it in the Supabase dashboard. Re-run Step 2 after fixes.

### Step 4 — CI gate

Create `.github/workflows/supabase-rls-check.yml` (paths from Step 1):

```yaml
name: supabase-rls-check
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  rls-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: blitzhash360-web/supabase-rls-check@main
        with:
          sql: supabase/migrations        # comma-separated if several
          frontend: src                   # comma-separated, or "" to skip
          fail-on: high
```

**No regressions:** the gate must pass on the current code. If Step 2 still exits 1 after the approved fixes, set `fail-on: critical` (or leave known findings unfixed only with the user's agreement) and tell the user to tighten it later. Use the project's real default branch. Optional local script: `"check:rls": "npx -y github:blitzhash360-web/supabase-rls-check --sql supabase/migrations --frontend src"`.

### Step 5 — Verify

```bash
npx -y github:blitzhash360-web/supabase-rls-check --sql supabase/migrations --frontend src --fail-on high; echo "exit=$?"   # expect 0 (or the level you set in CI)
test -f .github/workflows/supabase-rls-check.yml && echo workflow-ok
git diff --stat      # workflow, optional script, new migration files only
```

Then the Empty-Account Test (tell the user how): open the app in a private window with a brand-new user and confirm no other user's data is visible.

### Step 6 — Report to the user

Each finding in plain English (which table is open to whom), what you fixed (new migration names), what remains, the CI threshold, and that applying migrations to the live database is a separate step (`supabase db push` or their usual deploy).

### Definition of done

- [ ] All SQL and frontend folders checked; findings explained
- [ ] Approved fixes added as new migrations; no old migration edited; re-check passes at the chosen level
- [ ] CI workflow added with a `fail-on` level that passes today
- [ ] Host checks unchanged; user told results and how to apply migrations

### Troubleshooting

| Symptom | Fix |
|---|---|
| Output says `SQL files: 0` (and "No issues found") | Nothing was checked: point `--sql` at the folder or `.sql` file that holds `create table` statements. Always confirm the SQL/frontend file counts are above 0. |
| `Path not found: …` | Wrong path; use the folders from Step 1. |
| Table flagged but RLS is enabled in the dashboard | The repo's migrations are out of sync with the database; get a fresh dump and check that. |
| Service-role finding in a server-only file | Move that path out of `--frontend`; only browser-shipped code belongs there. |

### Rollback

Delete the workflow and script. Revert a fix migration only if it has not been applied to any database (otherwise add a new migration that reverses it).

---

## Working on this repo

- Zero dependencies, Node 18+, CommonJS. CLI `bin/supabase-rls-check.js` → `src/cli.js`; rules in `src/scanner.js`; output `src/format.js`; composite action `action.yml`.
- Test: `npm test` and `node bin/supabase-rls-check.js --demo`. Fixtures are in `fixtures/` (fake keys only). Add a fixture and a test for every new check.
