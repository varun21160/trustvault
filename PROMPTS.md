# PROMPTS.md: how I used AI on TrustVault

**Tools:** Antigravity (Gemini) to build the code. Claude in chat to plan, and to review what Antigravity produced.
**Approach:** I wrote a phased master prompt. After each phase I made Antigravity review its own code, then I ran the tests myself and attacked the live site with two browsers.

---

## Entry 1: 2026-12-06 (setup, Phase 1)
**Area:** Auth and sessions
**Asked:** Build auth with Argon2, hashed server-side sessions, CSRF and rate limiting.
**Produced:** Models, migration, auth service, routes and tests.
**What was wrong or risky:** Antigravity said Phase 1 was done but had not run pytest, because its sandbox was offline. It also set `COOKIE_SECURE=True` by default, which stops the session cookie working on http://localhost.
**What I did:** I installed the dependencies and ran pytest myself. I set `COOKIE_SECURE=false` only in my local `.env`.
**Commit:** [link]

## Entry 2: 2026-12-06 (Phases 2 and 3)
**Area:** Authorisation and access control (G1 to G4)
**Asked:** One `require_access()` function that every document route must call, returning 404 for anything unauthorised.
**Produced:** `authz.py`, upload, share, revoke and delete routes, and tests.
**What was wrong or risky:** Antigravity's own review missed several gaps. On review with Claude we found these: soft-deleted documents still held their file bytes, PDFs were served inline, there was no test that the denied-access audit row survives the 404, and the revoke-vs-download case was untested.
**What I did:** I sent the gaps back as a fix list. The result was: data nulled on delete, a sandbox CSP on inline views, PDFs download-only, one transaction for the grant check and byte read, and new tests for each.
**Commit:** [link]

## Entry 3: 2026-12-06 (Phase 4)
**Area:** Audit trail (G5)
**Asked:** A hash-chained, append-only `audit_log` with database triggers.
**Produced:** The chain, advisory lock, triggers, `/audit` and `/audit/verify`.
**What was wrong or risky:** The tests that passed ran on SQLite, which has no triggers or advisory locks, so they did not prove G5. The Postgres tests were skipped until I set `TEST_DATABASE_URL`. Antigravity's deploy steps also ran migrations and the seed in the Render start command, which would fail under a restricted database role.
**What I did:** I created a Postgres test database and ran the Postgres tests myself. Both passed: UPDATE, DELETE and TRUNCATE are blocked, and parallel inserts keep the chain valid. I ran migrations and the seed once from my laptop and kept them out of the start command.
**Commit:** [link]

## Entry 4: 2026-12-06 (deployment)
**Area:** Audit trail and access control, live
**Asked:** Deploy to Render and Neon, with the app running as a restricted database role.
**Produced:** A live app. Antigravity's summary had said the Postgres checks were not run.
**What was wrong or risky:** When I first switched Render to the restricted `trustvault_app` role, the site returned a 500 error. The role was missing grants.
**What I did:** I reset the role's password and grants in Neon, and revoked UPDATE, DELETE and TRUNCATE on `audit_log`. Then I ran a script as that role against the live database. All three statements were blocked.
**Commit:** [link, or "database change, no commit"]

## Entry 5: 2026-12-06 (live testing)
**Area:** Access control (G1 to G4), live
**Asked:** Nothing new. I tested it myself.
**What happened:** With two browsers and two accounts, user B got 404 on A's document and on `/download`. After A shared it at view, B could open it but not download it. After A revoked, the same address gave 404 again. At first two private windows showed the same account, which I found was shared cookies and not a bug, so I repeated the test with two different browsers.
**Commit:** none (manual test) [add screenshot names]

## Entry 6: 2026-12-06 (AI analyst)
**Area:** AI integration
**Asked:** An advisory AI audit analyst that sends metadata only.
**Produced:** An endpoint with a graceful fallback.
**What was wrong or risky:** On the live site it showed "not configured" with no key, and after I added a Gemini key it showed "temporarily unavailable" while the server logged a 200, so the real error was invisible. The code also still expected an Anthropic key.
**What I did:** [what you actually did, e.g. asked Antigravity to log the error type safely and switch to Gemini. Say what happened.]
**Commit:** [link]

---

## Things I did not delegate to the AI
I ran pytest and the Postgres tests myself, did the two-browser attack test, created the restricted database role, and checked it with a script run as that role.

## Unfinished or weak (update before submitting)
- [AI analyst status: working or not working]
- THREATS.md rows for path traversal and the concurrent revoke race need real tests.
- [anything else you know is incomplete]