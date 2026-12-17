# CLAUDE.md

A public, append-only mirror of the resumarsh seal log's signed tree heads, with
OpenTimestamps proofs. Written by the `anchor` workflow; humans and agents change only
the scripts and docs.

- **⛔ Append-only.** Never edit or delete anything under `heads/`, never remove a key
  from `keys/`, never rewrite history or force-push. A wrong head is answered by a
  new commit that explains it, not by changing the record.
- **⛔ No secrets.** Everything read is public; the workflow pushes with its own
  `GITHUB_TOKEN`. Do not add credentials of any kind.
- **Verification must stay independent of the server.** `scripts/verify.mjs` uses
  @noble, not the server's Go code, and mirrors the server's rules: canonical
  envelope under the signature's own algorithm, every signature must verify.
- Run `npm test` and `npm run check` before pushing script changes.
