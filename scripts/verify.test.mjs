import { test } from "node:test";
import assert from "node:assert/strict";
import { sha256 } from "@noble/hashes/sha2.js";
import { nodeHash, verifyConsistency, verifyHead } from "./verify.mjs";

// ---- consistency proofs, checked against an independent RFC 6962 tree ----

const leafHash = (i) => sha256(Uint8Array.of(0x00, i));
function mth(leaves) {
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
// RFC 6962 §2.1.2 SUBPROOF, written from the RFC rather than from verify.mjs.
function subproof(m, leaves, complete) {
  const n = leaves.length;
  if (m === n) return complete ? [] : [mth(leaves)];
  let k = 1;
  while (k * 2 < n) k *= 2;
  if (m <= k) return [...subproof(m, leaves.slice(0, k), complete), mth(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
}

test("consistency proofs verify for every 1 <= m <= n <= 33, and tampering fails", () => {
  const all = Array.from({ length: 33 }, (_, i) => leafHash(i));
  for (let n = 1; n <= 33; n++) {
    const second = mth(all.slice(0, n));
    for (let m = 1; m <= n; m++) {
      const first = mth(all.slice(0, m));
      const proof = m === n ? [] : subproof(m, all.slice(0, n), true);
      assert.ok(verifyConsistency(m, n, first, second, proof), `m=${m} n=${n}`);
      if (m < n) {
        assert.ok(!verifyConsistency(m, n, leafHash(99), second, proof), `bad first root m=${m} n=${n}`);
        const bad = proof.map((p, i) => (i === 0 ? leafHash(98) : p));
        assert.ok(!verifyConsistency(m, n, first, second, bad), `bad proof m=${m} n=${n}`);
      }
    }
  }
});

// ---- the first real production head (2026-12-17) ----

const keys = {
  jwks: { keys: [{ alg: "EdDSA", crv: "Ed25519", kid: "notary-2026-12", kty: "OKP", x: "XZ59lj0GRm-DP-e7QZBxKIcDnlgb10BsWbjbUrlmLEI" }] },
  pqJwks: { keys: [] },
};
const head1 = {
  name: "sealLogTreeHeads/1",
  treeSize: "1",
  rootHash: "1819b73e8164eb0ff976c270993d42e6935356379a09b06d1846056990a709a6",
  createTime: "2026-12-17T20:37:30Z",
  signatures: [{
    algorithm: "ed25519",
    kid: "notary-2026-12",
    signature: "bqCmenVBX5BQWbKZqquBLb0wbaPn8CxhuVslhdVgy5V0xkT_uMMalm4HSM4zb0v8YsYIgG3GaeswFJVD6SJTDQ",
    envelope: '{"alg":"ed25519","content_hash":"1819b73e8164eb0ff976c270993d42e6935356379a09b06d1846056990a709a6","hash_alg":"rfc6962-sha256","name":"sealLogTreeHeads/1","sealed_at":"2026-12-17T20:37:30Z"}',
  }],
};

test("the first production tree head verifies with the published key", () => {
  assert.deepEqual(verifyHead(head1, keys), { result: "valid", pqProtected: false, each: ["valid"] });
});

test("a different root, time or kid does not verify", () => {
  assert.equal(verifyHead({ ...head1, rootHash: "00".repeat(32) }, keys).result, "invalid");
  assert.equal(verifyHead({ ...head1, createTime: "2026-12-17T20:37:31Z" }, keys).result, "invalid");
  const otherKid = { ...head1, signatures: [{ ...head1.signatures[0], kid: "unknown" }] };
  assert.equal(verifyHead(otherKid, keys).result, "unavailable");
  assert.equal(verifyHead({ ...head1, signatures: [] }, keys).result, "unavailable");
});
