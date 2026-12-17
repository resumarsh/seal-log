// Re-verify everything in this repository OFFLINE: every mirrored head's
// signatures against keys/, and the consistency chain between consecutive
// heads from the proofs stored with them. Needs no network and does not trust
// the resumarsh API. Exit 0 = all good, 1 = something does not verify.
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { hexToBytes, verifyConsistency, verifyHead } from "./verify.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const read = (p) => JSON.parse(readFileSync(path.join(ROOT, p), "utf8"));
const keys = { jwks: read("keys/claim-notary.jwks"), pqJwks: read("keys/claim-notary-pq.jwks") };
const files = readdirSync(path.join(ROOT, "heads")).filter((f) => /^\d{10}\.json$/.test(f)).sort();

let bad = 0;
let prev = null;
for (const f of files) {
  const h = read(`heads/${f}`);
  const v = verifyHead(h, keys);
  if (v.result !== "valid") {
    console.error(`${h.name}: signatures ${v.result}`);
    bad++;
  }
  if (prev) {
    if (h.mirror?.consistentWith !== Number(prev.treeSize)) {
      console.error(`${h.name}: chain gap — consistent with ${h.mirror?.consistentWith}, previous mirrored head is ${prev.treeSize}`);
      bad++;
    } else if (!verifyConsistency(Number(prev.treeSize), Number(h.treeSize), hexToBytes(prev.rootHash), hexToBytes(h.rootHash), (h.mirror.consistencyProof ?? []).map(hexToBytes))) {
      console.error(`${h.name}: NOT consistent with ${prev.name}`);
      bad++;
    }
  }
  prev = h;
}
console.log(`${files.length} head(s) checked offline: ${bad ? `${bad} problem(s)` : "all signatures valid, chain consistent"}`);
process.exit(bad ? 1 : 0);
