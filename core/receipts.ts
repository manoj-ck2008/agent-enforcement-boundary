import { createHash, generateKeyPairSync, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import type { Receipt } from './types.js';
import { canonicalize } from './capability.js';

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

export function hashValue(v: unknown): string {
  return sha256Hex(canonicalize(v));
}

export interface Keypair {
  publicKey: string;
  privateKey: string;
  kid: string;
}

export interface VerifyReceiptOpts {
  now?: number;
  enforceExpiry?: boolean;
  allowMissingExpiry?: boolean;
}

export interface VerifyReceiptChainOpts extends VerifyReceiptOpts {
  /** Expected sequence number of receipts[0] (defaults to 0 for full chains from genesis). */
  startSequence?: number;
  /** Expected prev_receipt_hash of receipts[0] (defaults to null for genesis). */
  anchorPrevHash?: string | null;
  /** Optional key resolver for key-rotation verification by receipt kid. */
  resolvePublicKey?: (kid?: string) => string | undefined;
}

export interface ReceiptChainVerification {
  valid: boolean;
  brokenAtIndex?: number;
  reason?: string;
}

export function generateEd25519(kid = 'v0.1-local'): Keypair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    kid,
  };
}

export function signReceipt(unsigned: Omit<Receipt, 'signature'>, privateKeyPem: string): string {
  const payload = Buffer.from(canonicalize(unsigned), 'utf8');
  const key = createPrivateKey(privateKeyPem);
  return sign(null, payload, key).toString('base64');
}

/** Default 24h receipt lifetime (ADR-0005 U6). Old receipts without expires_at verify with a warning. */
export function defaultExpiry(fromIso?: string, hours = 24): string {
  const base = fromIso ? Date.parse(fromIso) : Date.now();
  return new Date((Number.isNaN(base) ? Date.now() : base) + hours * 3600_000).toISOString();
}

export function verifyReceipt(r: Receipt, publicKeyPem: string, opts?: VerifyReceiptOpts): boolean {
  if (!r || typeof r !== 'object' || Array.isArray(r) || typeof r.signature !== 'string' || r.signature.length === 0) {
    return false;
  }
  if (typeof publicKeyPem !== 'string' || publicKeyPem.length === 0) {
    return false;
  }
  const { signature, ...unsigned } = r;
  try {
    const payload = Buffer.from(canonicalize(unsigned), 'utf8');
    const ok = verify(null, payload, createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
    if (!ok) return false;
  } catch {
    return false;
  }
  if (opts?.enforceExpiry === false) return true; // explicit opt-out (testing only, never prod)
  // F20: strict by default; a receipt without expiry would otherwise verify forever.
  if (!r.expires_at) return opts?.allowMissingExpiry === true;
  const now = opts?.now ?? Date.now();
  const exp = Date.parse(r.expires_at);
  if (Number.isNaN(exp) || now > exp) return false;
  return true;
}

/** Verify cryptographic integrity and continuity of an ordered receipt hash-chain or anchored segment. */
export function verifyReceiptChain(
  receipts: Receipt[],
  publicKeyPem: string,
  opts?: VerifyReceiptChainOpts,
): ReceiptChainVerification {
  if (!Array.isArray(receipts)) {
    return { valid: false, brokenAtIndex: 0, reason: 'receipts must be an array' };
  }
  const startSeq = opts?.startSequence ?? 0;
  const anchorPrev = opts?.anchorPrevHash !== undefined ? opts.anchorPrevHash : null;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (!r || typeof r !== 'object' || Array.isArray(r)) {
      return { valid: false, brokenAtIndex: i, reason: `receipt at index ${i} is not an object` };
    }
    const keyForReceipt = opts?.resolvePublicKey ? opts.resolvePublicKey(r.kid) : publicKeyPem;
    if (!keyForReceipt || !verifyReceipt(r, keyForReceipt, opts)) {
      return { valid: false, brokenAtIndex: i, reason: `receipt signature or expiry invalid at index ${i}` };
    }
    const expectedSeq = startSeq + i;
    if (r.sequence !== expectedSeq) {
      return {
        valid: false,
        brokenAtIndex: i,
        reason: `sequence mismatch at index ${i}: expected ${expectedSeq}, got ${String(r.sequence)}`,
      };
    }
    const expectedPrev = i === 0 ? anchorPrev : hashValue(receipts[i - 1]);
    if (r.prev_receipt_hash !== expectedPrev) {
      return {
        valid: false,
        brokenAtIndex: i,
        reason: `prev_receipt_hash mismatch at index ${i}`,
      };
    }
  }
  return { valid: true };
}
