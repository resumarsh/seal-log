// Independent verification of resumarsh signed tree heads (STHs).
//
// This code shares nothing with the server that signs (Go: stdlib Ed25519,
// CIRCL ML-DSA-87). It uses @noble, the same libraries as the site's own
// independent verifier (resumarsh/resumarsh frontend/lib/notary-verify.ts),
// and mirrors the server's rules (internal/notary VerifyStored):
//
// ⛔ The envelope must be the CANONICAL envelope for this head under the
// signature's OWN algorithm (no cross-algorithm replay), and only `signed_at`
// may be added. A signature that verifies over some other bytes is not a
// signature over this head.
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";

/** The hash a tree head's envelope names (seallog.TreeHeadHashAlg). */
export const TREE_HEAD_HASH_ALG = "rfc6962-sha256";

export function b64urlDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not unpadded base64url");
  return new Uint8Array(Buffer.from(s, "base64url"));
}

export const hexToBytes = (h) => {
  if (!/^([0-9a-f]{2})*$/.test(h)) throw new Error(`not lowercase hex: ${h}`);
  return new Uint8Array(Buffer.from(h, "hex"));
};
export const bytesToHex = (b) => Buffer.from(b).toString("hex");

/** RFC 8785 for the flat, string-valued objects the notary signs. */
export function canonicalEnvelope(doc) {
  return "{" + Object.keys(doc).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(doc[k])}`).join(",") + "}";
}

const ALLOWED = new Set(["alg", "content_hash", "hash_alg", "name", "sealed_at", "signed_at"]);

/** The subject a tree head's signatures must cover. */
export function headSubject(head) {
  return {
    name: head.name,
    content_hash: head.rootHash,
    hash_alg: TREE_HEAD_HASH_ALG,
    // The server signs whole seconds, RFC 3339, UTC.
    sealed_at: new Date(head.createTime).toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
}

export function checkEnvelope(alg, envelope, subject) {
  const obj = JSON.parse(envelope);
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("envelope is not an object");
  for (const [k, v] of Object.entries(obj)) {
    if (!ALLOWED.has(k)) throw new Error(`envelope has unexpected key ${k}`);
    if (typeof v !== "string") throw new Error(`envelope ${k} is not a string`);
  }
  const want = { alg, ...subject };
  if (typeof obj.signed_at === "string") want.signed_at = obj.signed_at;
  if (canonicalEnvelope(want) !== envelope) throw new Error("envelope does not match the tree head");
}

/** "valid" | "invalid" | "unavailable" (no published key for this kid). */
export function verifySignature(sig, subject, keys) {
  try {
    checkEnvelope(sig.algorithm, sig.envelope, subject);
  } catch {
    return "invalid";
  }
  let raw;
  try {
    raw = b64urlDecode(sig.signature);
  } catch {
    return "invalid";
  }
  const msg = new TextEncoder().encode(sig.envelope);
  if (sig.algorithm === "ed25519") {
    const k = keys.jwks?.keys?.find((x) => x.kid === sig.kid && x.kty === "OKP");
    if (!k || k.crv !== "Ed25519" || !k.x) return "unavailable";
    return ed25519.verify(raw, msg, b64urlDecode(k.x)) ? "valid" : "invalid";
  }
  if (sig.algorithm === "ml-dsa-87") {
    const k = keys.pqJwks?.keys?.find((x) => x.kid === sig.kid && x.kty === "AKP");
    if (!k || k.alg !== "ML-DSA-87" || !k.pub) return "unavailable";
    // Pure ML-DSA, empty context: what the server signs locally and via KMS.
    return ml_dsa87.verify(raw, msg, b64urlDecode(k.pub)) ? "valid" : "invalid";
  }
  return "unavailable";
}

/**
 * Every signature must verify (the server's P5 rule): valid only if all are
 * valid; invalid if any is invalid; otherwise unavailable.
 */
export function verifyHead(head, keys) {
  const subject = headSubject(head);
  const each = (head.signatures ?? []).map((s) => verifySignature(s, subject, keys));
  let result = "valid";
  if (each.length === 0) result = "unavailable";
  else if (each.includes("invalid")) result = "invalid";
  else if (each.includes("unavailable")) result = "unavailable";
  const pqProtected = result === "valid" && (head.signatures ?? []).some((s) => s.algorithm === "ml-dsa-87");
  return { result, pqProtected, each };
}

/** RFC 6962 interior node hash. */
export const nodeHash = (l, r) => sha256(Uint8Array.of(0x01, ...l, ...r));

const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/**
 * RFC 9162 §2.1.4.2: does `proof` show that the tree of size `first` with root
 * `firstRoot` is a prefix of the tree of size `second` with root `secondRoot`?
 * This is the property that makes the log append-only.
 */
export function verifyConsistency(first, second, firstRoot, secondRoot, proof) {
  if (first < 1 || first > second) return false;
  if (first === second) return proof.length === 0 && eq(firstRoot, secondRoot);
  if (proof.length === 0) return false;
  let path = proof;
  if ((first & (first - 1)) === 0) path = [firstRoot, ...proof];
  let fn = first - 1;
  let sn = second - 1;
  while (fn & 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr = path[0];
  let sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn & 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if (!(fn & 1)) {
        do {
          fn >>= 1;
          sn >>= 1;
        } while (!(fn & 1) && fn !== 0);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && eq(fr, firstRoot) && eq(sr, secondRoot);
}
