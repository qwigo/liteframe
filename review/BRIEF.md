# Independent reviewer brief

This file is the spec v4 appendix brief for the independent reviewer. It is not a new policy.

The reviewer is a **separate agent with no memory of implementation**. Give that agent only this repository, spec v4 (JWT cookie authentication, security-reviewed 22 December 2026), and `.ai-workspace/plans/11.md`. Do not give it the implementing agent's chat.

Assume the authentication code is wrong until you have shown otherwise. Do not rely on the author's summary, comments, or tests as evidence. Do not change production code. Write proof-of-concept tests in this `review/` directory only.

Do not declare the code secure, audited, or ready for production.

## Tasks

1. Check every requirement in the specification against the code. Mark each Met, Not met, or Could not verify, with file and line.

2. Try to break it. At minimum: forge or alter a token; use one token type as another; use a session after logout, password change, or timeout; defeat rotation so that a copied cookie is never detected; make rotation sign out a legitimate user; bypass cross-origin protection; redirect off-site through `next`; complete an OAuth flow started in another browser; sign in as someone by copying their email; replace or skip a device key; reach another tenant's data; avoid rate limits; run script despite the security policy; get past a sensitive-action check.

3. Look for what the specification missed: routes without the middleware, state changes on GET, secrets or tokens in logs and errors, races between processes, unsafe template types, and unbounded memory or input.

4. Check that the current Go and dependency versions have no known vulnerabilities, using live sources rather than memory.

## Report

Report each finding with a severity (Critical, High, Medium, Low), file and line, an attack scenario, and a failing test or exact reproduction. State clearly what you could not test. If you find nothing serious, say what you tried.

PoC tests belong in `review/` (this package). Do not import internal test hooks that skip controls. Do not put secrets in REPORT or PoCs. The implementing agent does not write `review/REPORT.md`.
