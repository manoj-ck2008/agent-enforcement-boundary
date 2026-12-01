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
  const { signature, ...unsigned } = r;
  const payload = Buffer.from(canonicalize(unsigned), 'utf8');
  try {
    const ok = verify(null, payload, createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
    if (!ok) return false;
  } catch {
    return false;
  }
  if (opts?.enforceExpiry === false) return true; // explicit opt-out (testing only, never prod)
  // F20: strict by default — a receipt without expiry verifies FOREVER otherwise.
  if (!r.expires_at) return opts?.allowMissingExpiry === true;
  const now = opts?.now ?? Date.now();
  const exp = Date.parse(r.expires_at);
  if (Number.isNaN(exp) || now > exp) return false;
  return true;
}

/** Verify cryptographic integrity and continuity of an ordered receipt hash-chain. */
export function verifyReceiptChain(
  receipts: Receipt[],
  publicKeyPem: string,
  opts?: VerifyReceiptOpts,
): ReceiptChainVerification {
  if (!Array.isArray(receipts)) {
    return { valid: false, brokenAtIndex: 0, reason: 'receipts must be an array' };
  }
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (!verifyReceipt(r, publicKeyPem, opts)) {
      return { valid: false, brokenAtIndex: i, reason: `receipt signature or expiry invalid at index ${i}` };
    }
    if (r.sequence !== i) {
      return {
        valid: false,
        brokenAtIndex: i,
        reason: `sequence mismatch at index ${i}: expected ${i}, got ${String(r.sequence)}`,
      };
    }
    const expectedPrev = i === 0 ? null : hashValue(receipts[i - 1]);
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
