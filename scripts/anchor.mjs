// Mirror new resumarsh signed tree heads into heads/, after verifying them.
//
// For every tree head the public API lists that is not yet in heads/:
//   1. every signature must verify against the published notary keys;
//   2. the head must be consistent with the newest head already mirrored
//      (an RFC 9162 consistency proof from the API, checked here);
//   3. only then is heads/<size>.json written.
// Any failure exits non-zero and writes nothing for that head, so the
// workflow goes red instead of recording a head it could not check.
// The workflow then stamps new files with OpenTimestamps.
//
// ⛔ APPEND-ONLY. This never rewrites or deletes a mirrored head, and key
// files only ever gain keys: a kid that disappears from the live JWKS stays
// here, because seals made with it still need checking.
import { mkdirSync, readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { hexToBytes, verifyConsistency, verifyHead } from "./verify.mjs";

const API = (process.env.SEAL_LOG_API ?? "https://api.resumarsh.com").replace(/\/$/, "");
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const HEADS = path.join(ROOT, "heads");
const KEYS = path.join(ROOT, "keys");

async function getJSON(url) {
  const res = await fetch(url, { headers: { accept: "application/json", "user-agent": "resumarsh-seal-log-mirror" } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

const headFile = (size) => path.join(HEADS, `${String(size).padStart(10, "0")}.json`);

/** Union the live key set into keys/<file>, never dropping a kid. */
function mergeKeys(file, live) {
  const p = path.join(KEYS, file);
  const stored = existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : { keys: [] };
  const byKid = new Map(stored.keys.map((k) => [k.kid, k]));
  let added = 0;
  for (const k of live.keys ?? []) {
    const prev = byKid.get(k.kid);
    if (prev && JSON.stringify(prev) !== JSON.stringify(k)) {
      // ⛔ A kid's key must never change: that would re-point old signatures.
      throw new Error(`key ${k.kid} in ${file} changed since it was first mirrored`);
    }
    if (!prev) {
      byKid.set(k.kid, k);
      added++;
    }
  }
  if (added || !existsSync(p)) writeFileSync(p, JSON.stringify({ keys: [...byKid.values()] }, null, 2) + "\n");
  return { added, set: { keys: [...byKid.values()] } };
}

async function listHeads() {
  const out = [];
  let token = "";
  do {
    const q = new URLSearchParams({ pageSize: "100", ...(token ? { pageToken: token } : {}) });
    const page = await getJSON(`${API}/v1/sealLogTreeHeads?${q}`);
    out.push(...(page.sealLogTreeHeads ?? []));
    token = page.nextPageToken ?? "";
  } while (token);
  return out.map((h) => ({ ...h, treeSize: Number(h.treeSize) })).sort((a, b) => a.treeSize - b.treeSize);
}

function newestMirrored() {
  const files = existsSync(HEADS) ? readdirSync(HEADS).filter((f) => /^\d{10}\.json$/.test(f)).sort() : [];
  if (!files.length) return null;
  const h = JSON.parse(readFileSync(path.join(HEADS, files.at(-1)), "utf8"));
  return { size: Number(h.treeSize), root: h.rootHash };
}

async function main() {
  mkdirSync(HEADS, { recursive: true });
  mkdirSync(KEYS, { recursive: true });
  const ed = mergeKeys("claim-notary.jwks", await getJSON(`${API}/.well-known/claim-notary.jwks`));
  const pq = mergeKeys("claim-notary-pq.jwks", await getJSON(`${API}/.well-known/claim-notary-pq.jwks`));
  const keys = { jwks: ed.set, pqJwks: pq.set };

  let prev = newestMirrored();
  const heads = (await listHeads()).filter((h) => !existsSync(headFile(h.treeSize)) && (!prev || h.treeSize > prev.size));
  let written = 0;
  for (const head of heads) {
    const v = verifyHead(head, keys);
    if (v.result !== "valid") {
      throw new Error(`${head.name}: signatures ${v.result} (${v.each.join(", ")}); not mirrored`);
    }
    let consistencyFrom = null;
    let consistencyProof = [];
    if (prev) {
      const proof = await getJSON(`${API}/v1/${head.name}:proveSealLogConsistency?firstTreeSize=${prev.size}`);
      if (Number(proof.treeSize) !== head.treeSize || proof.rootHash !== head.rootHash) {
        throw new Error(`${head.name}: the consistency proof is for a different tree`);
      }
      const ok = verifyConsistency(prev.size, head.treeSize, hexToBytes(prev.root), hexToBytes(head.rootHash), (proof.proof ?? []).map(hexToBytes));
      if (!ok) throw new Error(`${head.name}: NOT consistent with mirrored head ${prev.size}; the log was rewritten`);
      consistencyFrom = prev.size;
      consistencyProof = proof.proof ?? [];
    }
    const record = {
      name: head.name,
      treeSize: String(head.treeSize),
      rootHash: head.rootHash,
      createTime: head.createTime,
      signatures: head.signatures,
      // The proof is stored so the whole chain re-verifies offline (check.mjs).
      mirror: { verified: v.result, pqProtected: v.pqProtected, consistentWith: consistencyFrom, consistencyProof, source: `${API}/v1/${head.name}` },
    };
    writeFileSync(headFile(head.treeSize), JSON.stringify(record, null, 2) + "\n");
    console.log(`mirrored ${head.name} (root ${head.rootHash.slice(0, 12)}…, ${v.pqProtected ? "Ed25519 + ML-DSA-87" : "Ed25519"}${consistencyFrom ? `, consistent with ${consistencyFrom}` : ""})`);
    prev = { size: head.treeSize, root: head.rootHash };
    written++;
  }
  console.log(`${written} new head(s); keys +${ed.added} Ed25519, +${pq.added} ML-DSA`);
}

main().catch((err) => {
  console.error(`::error::${err.message}`);
  process.exit(1);
});
