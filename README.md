# resumarsh seal log — public mirror

An independent, append-only record of the **signed tree heads** of the
[resumarsh](https://resumarsh.com) seal log, verified on arrival and timestamped in
Bitcoin with [OpenTimestamps](https://opentimestamps.org).

## Why this exists

resumarsh seals claims, project snapshots and prior-invention schedules. Every seal
is a leaf in a Merkle log (RFC 6962), and the platform notary signs the log's tree
heads with Ed25519 and, when configured, ML-DSA-87 (post-quantum). A signature
alone only says *the notary said so*. This repository adds evidence that does not
depend on resumarsh or its keys:

- **Existence by a date.** Each tree head committed here is stamped with
  OpenTimestamps, which anchors its hash in a Bitcoin block. Anyone can prove the
  head existed no later than that block, without trusting resumarsh.
- **Append-only.** Each new head is accepted only with an RFC 9162 consistency
  proof that the previous mirrored head is a prefix of it. If the log were ever
  rewritten, the next run here would fail loudly instead of recording it.
- **Keys over time.** `keys/` keeps every notary public key ever published. A key
  never disappears from here, even if it is rotated out, so old seals stay
  checkable.

## Layout

| Path | What |
|---|---|
| `heads/<size>.json` | One tree head: size, root hash, time, every notary signature with its signed envelope, and the consistency proof linking it to the previous mirrored head |
| `heads/<size>.json.ots` | Its OpenTimestamps proof, upgraded to a Bitcoin attestation once confirmed |
| `keys/claim-notary.jwks`, `keys/claim-notary-pq.jwks` | Every Ed25519 and ML-DSA-87 notary key ever published |
| `scripts/verify.mjs` | Signature and consistency verification, independent of the server's Go code |
| `.github/workflows/anchor.yml` | Hourly: verify and mirror new heads, stamp, upgrade, commit. No secrets |

## Verify it yourself

Everything here re-verifies offline:

```bash
npm ci
```

```bash
npm run check
```

That checks every head's signatures against `keys/` and the whole consistency chain
from the stored proofs. To check a timestamp, use the OpenTimestamps client (it needs
a Bitcoin node, or use the verifier at opentimestamps.org):

```bash
ots verify heads/0000000001.json.ots
```

To check that a specific seal is in the log, ask resumarsh for an inclusion proof
against a head mirrored here (`GET https://api.resumarsh.com/v1/sealLogTreeHeads/<size>:proveSealLogInclusion`)
and verify it against that head's `rootHash`. The site's own disclosure verifier
(`resumarsh.com/verify/disclosure`) does this for an opened prior-invention item.

## Rules

This repository is append-only: heads are never edited, deleted or force-pushed
over. Design: `docs/claims-pq-notary.md` and issue #691 in the (private) server
repository.

MIT licensed.
