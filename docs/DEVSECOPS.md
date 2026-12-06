# Meridian Expenses — security tests and DevSecOps pipeline

## 1. Pipeline design

| Stage | Trigger | What runs | Role |
|---|---|---|---|
| Developer machine | `git commit` | Husky → lint-staged → ESLint (+ `eslint-plugin-security`); Gitleaks on staged changes | Seconds of feedback before a secret reaches the remote. Bypassable with `--no-verify`, so a **convenience, not a control**. |
| Pull request | `pull_request` → `main` | Gitleaks (PR commits), ESLint, Semgrep (SAST), `npm audit` + dependency review (SCA), custom security tests, then a single `gate` job | **The enforcement point.** Make `gate` a required check in branch protection. |
| Main + schedule | push to `main`, Mondays 03:17 UTC, manual | CodeQL `security-extended`, full SCA (incl. dev deps, signature check), CycloneDX SBOM + vulnerability match, full-history Gitleaks | New CVEs/queries land against code that has not changed; only a scheduled run finds them. |

Branch protection (Settings → Branches → `main`): require a pull request, require status check **`gate`**, require branches up to date, include administrators, block force pushes.

## 2. Findings → tests

Black-box tests (`tests/security/*.test.js`, Node built-in `node:test`, no extra deps). Each is written to **fail on the vulnerable build and pass once fixed**. `F*` tests are functional guards that must pass both before and after.

| ID | Vulnerability | Location | CWE | OWASP 2021 |
|---|---|---|---|---|
| V01 | SQL injection → auth bypass | `POST /login` | 89 | A03 |
| V02 | SQL injection + mass assignment → privilege escalation | `POST /profile` | 89, 915 | A03 / A01 |
| V03 | Hard-coded JWT secret → token forgery | `JWT_SECRET` | 798, 347 | A02 |
| V04 | Debug endpoint discloses secret | `/debug/config` | 489, 200 | A05 |
| V05 | IDOR / no auth on claims | `/claim/:id` | 639, 306 | A01 |
| V06 | Path traversal | `/receipt?f=` | 22 | A01 |
| V07 | OS command injection | `/export?month=` | 78 | A03 |
| V08 | Missing authorisation on admin page | `/admin/users` | 862 | A01 |
| V09 | Anonymous claim creation | `POST /claim/new` | 306 | A01 |
| V10 | Open redirect | `/go?next=` | 601 | A01 |
| V11 | Unsalted MD5 password storage | `seed.js`, `/login` | 327, 916 | A02 |
| V12 | User enumeration | `POST /login` | 204 | A07 |
| V13 | No brute-force protection | `POST /login` | 307 | A07 |
| V14 | Cookie without HttpOnly/SameSite; token never expires | `/login` | 1004, 1275, 613 | A05 / A07 |
| V15 | Missing security headers, `X-Powered-By` | all | 693, 200 | A05 |
| V16 | Stack-trace leakage / unhandled error | `POST /profile` | 209 | A05 |
| V17 | Stored XSS | claim fields (view) | 79 | A03 |
| V18 | Reflected XSS | `/login?e=` (view) | 79 | A03 |
| V19 | No input validation (negative/non-numeric amount) | `POST /claim/new` | 20 | A04 |

For the CA1 "six **distinct** vulnerabilities" rule, group by root cause, e.g. SQL injection (V01/V02 are one pattern), command injection, path traversal, broken access control (V05/V08/V09), hard-coded secret (V03/V04), weak credential storage (V11).

Contracts the tests assume for fixes: denied = `401/403/404` or redirect to `/login`; invalid claim = `400/422`; throttled login = `429` or lockout. Adjust `isDenied` in `tests/helpers.js` if your fix differs.

## 3. Running

```bash
npm install            # regenerates package-lock.json with the new devDependencies; commit it
npm test               # seeds DB, starts app on 127.0.0.1:3000, runs suite, writes reports/junit.xml
npm run lint
```
Requirements: Node ≥ 22.13 (`node:sqlite`), `sqlite3` CLI (used by the app's `/export`), Gitleaks ≥ 8.19 locally.

### Windows

- Install tools: `winget install OpenJS.NodeJS.LTS Git.Git Gitleaks.Gitleaks SQLite.SQLite` (or `choco install nodejs-lts git gitleaks sqlite`). Open a new terminal afterwards so PATH updates.
- Run `npm install` / `npm test` from PowerShell or Git Bash. The Husky hook is a POSIX shell script executed by Git for Windows' bundled `sh`; `.gitattributes` forces LF endings so CRLF checkouts don't break it.
- CI uses `windows-latest` with PowerShell (`pwsh`). Gitleaks is installed by the local composite action `.github/actions/install-gitleaks` (downloads `windows_x64.zip`, verifies SHA-256).
- Two jobs stay on Linux because their tools have no supported native-Windows build: Semgrep (SAST) and the SBOM-vs-vulnerability match (Grype via `anchore/scan-action`). Both analyse text/metadata, so the findings do not depend on the OS. If your brief requires everything on Windows, run Semgrep in WSL or drop it, since ESLint security and CodeQL already cover SAST.
- OS-specific tests: V07 uses a `cmd.exe` payload on Windows (`& type nul > marker & rem`) and a `sh` payload elsewhere; V06 adds backslash and `win.ini` traversal payloads. Note the app's own `/export` route hard-codes `/tmp` and single-quoted `sqlite3` arguments, so on Windows the export feature itself is broken (not covered by an F test); the injection is still exploitable because `cmd.exe` runs the chained command.
- Windows runners bill at 2× Linux minutes on private repos.

**Expected baseline:** on the unmodified app, `npm test` and `npm run lint` fail — that is the point. Keep the failing run (CI log/screenshot) as "before" evidence, then fix on a branch and show the same run green as "after". The test output names each ID, so it maps directly to your report.

## 4. Limits worth stating in your report

- The upload had no `views/` folder. V17/V18 skip themselves if the page does not render, and `F05` needs the admin view. Add the views, then re-run.
- V07 uses a harmless canary (`touch` of a temp file) and V06 only reads files on your own machine. Run on localhost only, per the rules of engagement.
- Pre-commit hooks are bypassable; the gate is only as strong as branch protection. Actions are referenced by tag — pin to commit SHAs for supply-chain hardening. Semgrep is unpinned; pin it.
- CodeQL and dependency review are free on public repos; private repos need GitHub Advanced Security.
- Scanners complement, not replace, the tests: SAST/SCA find patterns and known CVEs, while the tests prove actual exploitability.
- The suite and pipeline files were syntax-checked (JS and YAML) but **not executed** in the environment I wrote them in (no network, no dependencies installed), so run once locally and fix any environment-specific issue.
- Declare AI assistance in the brief's AI Fluency table.

## 5. Object-injection false-positive burden (`security/detect-object-injection`)

**How it is done.** The rule is switched on (`warn`) for every file in `eslint.config.js`, including `tests/` and `scripts/` (I had previously turned it off for tests). `npm run report:object-injection` (`scripts/object-injection-report.js`) uses the ESLint API twice: once with inline `eslint-disable` comments **ignored** (every hit = the denominator) and once honoured (hits nobody triaged). The difference is the set of suppressed hits. A suppression only counts as a *triaged false positive* if it carries a written reason:

```js
// eslint-disable-next-line security/detect-object-injection -- key comes from Object.keys() of the same object, read-only
```

Anything left unsuppressed is "open/real" and still fails `npm run lint` (`--max-warnings 0`). A suppression with no reason makes the report exit 1, so the ratio can't be improved by silently disabling. The report is written to `reports/object-injection.json` and uploaded by the PR `lint` job. Reported figure: **FP burden = justified false positives / total hits**.

**Definition used for "real".** An attacker-controlled key that reaches a write, a method lookup or the prototype chain (`obj[key] = v`, `obj[key](...)`, `__proto__`/`constructor` reachable). A read whose key was enumerated from the same object, a loop index, or a key from a fixed set is a false positive.

**Result on this code (manual triage, 1 hit):**

| Location | Code | Verdict | Reason |
|---|---|---|---|
| `server.js:95` (`POST /profile`) | `` `${k} = '${req.body[k]}'` `` | False positive for *this rule* | `k` comes from `Object.keys(req.body)`, so it is an own key of the same object; the access is a read with no dynamic write, method call or prototype reach. |

So 1 hit, 0 real, **false-positive burden 1/1 = 100%**. Two honest caveats for the report:

1. **n = 1 is far too small for a ratio to mean anything.** The app is ~100 lines; report the number, but say the sample is tiny.
2. **The rule flags the right line for the wrong reason.** That same line is the SQL-injection/mass-assignment flaw (V02: attacker-controlled *column names* and values concatenated into SQL), which this rule does not detect. A 100% FP rate on object injection says nothing about the line being safe; it shows why tests (V02) and a SQL-aware SAST rule are needed alongside linting.

The count was produced by an AST scan approximating the rule (any computed member access with an identifier key) over `server.js`, `seed.js`, `tests/` and `scripts/`, because ESLint could not be installed offline. Run `npm run report:object-injection` to get the authoritative number. I left `server.js` untouched (it is your assessed artefact); once you decide to keep or rewrite that line, add the justified suppression above so the report records it as triaged.

## 6. Securing the pipeline itself

Paragraph for the report: *CI is part of the supply chain: it executes third-party code with access to the repository, its tokens and often cloud credentials. In March 2025 the popular `tj-actions/changed-files` action was compromised (CVE-2025-30066; reportedly via a prior compromise of a related action, `reviewdog/action-setup`, CVE-2025-30154). The attacker repointed existing version tags to a malicious commit that dumped runner memory, including secrets, into public workflow logs, with the output encoded so GitHub's log masking did not catch it. Tags are mutable pointers, so every workflow that said `@v45` silently ran attacker code; workflows pinned to a full commit SHA were unaffected, because a SHA is a content hash the attacker could not rewrite. The lessons applied here: (1) pin every third-party action to a 40-character SHA with the human-readable tag in a trailing comment, and let Dependabot propose reviewed bumps; (2) grant the `GITHUB_TOKEN` the minimum (`permissions: contents: read` at workflow level, widened per job only where needed, e.g. `security-events: write` for CodeQL); (3) never print secrets, pass them to steps via `env:` rather than interpolating into scripts, and prefer short-lived OIDC credentials over stored secrets (this pipeline needs none); (4) avoid `pull_request_target`, which runs in the base repository's context with secrets and a write token and becomes a "pwn request" if it checks out or executes code from the PR; this pipeline uses `pull_request`, where fork PRs get a read-only token and no secrets. SHA pinning has limits: it does not vouch for what the pinned code does (review the diff when bumping), and an action's own nested dependencies are pinned by its author, not by you.*

**What is implemented (and where):**

| Control | Implementation |
|---|---|
| Pin actions to full SHA | `npm run pin-actions` (`scripts/pin-actions.js`) resolves each tag via the GitHub API (following annotated tags to the commit) and rewrites `uses: x@v4` to `uses: x@<sha> # v4`. `.github/dependabot.yml` already tracks `github-actions`, so it keeps SHA + comment in sync. |
| Enforce pinning | `npm run check:workflows` (`scripts/verify-workflows.js`), run by the `pipeline-security` job in the PR gate, fails on any unpinned `uses:` (also unpinned `docker://` without a digest). |
| Least-privilege token | Top-level `permissions: contents: read` in both workflows (enforced by rule R3; `write-all` rejected). |
| No `pull_request_target` | Not used; rule R2 fails the build if anyone adds it. |
| No echoed secrets | No secrets in use; rule R4 fails on `echo`/`Write-Host` of `secrets.*` or the token. Gitleaks runs with `--redact` so findings never print the secret itself. |
| No script injection | Untrusted values go through `env:` (see the gitleaks step); rule R5 rejects `github.event.*`, `head_ref`, `ref_name`, `inputs.*` inside `run:`. |
| No credential persistence | Every `actions/checkout` sets `persist-credentials: false` (rule R6), so later steps and untrusted PR code can't read the token from `.git/config`. |
| Blast-radius limits | `timeout-minutes` on every job. |
| Tested checks | `tests/pipeline/verify-workflows.test.js` (11 tests, run with `npm run test:pipeline`, no dependencies) proves each rule fires on a bad workflow and stays quiet on a good one, including the tj-actions scenario. |

**Your one required step.** I could not resolve real commit SHAs offline and refused to invent them, so the workflows still use tags and `npm run check:workflows` currently fails with 27 R1 errors, which is the correct fail-closed behaviour. Run, with internet access:

```bash
set GITHUB_TOKEN=<a token with no scopes>   # PowerShell: $env:GITHUB_TOKEN="..."
npm run pin-actions -- --dry-run            # inspect
npm run pin-actions
npm run check:workflows                     # should now print "workflows OK"
```
Commit the result. Remaining warnings (W1): `pip install semgrep` and `npx --yes @cyclonedx/cyclonedx-npm` are not version-pinned; pin them to versions you have reviewed.

**Also recommended (repository settings, not code):** a `CODEOWNERS` entry for `/.github/` with required review, so workflow changes can't merge unreviewed; "Require approval for all outside collaborators" for fork workflows; and an Actions allow-list restricting which third-party actions may run.
