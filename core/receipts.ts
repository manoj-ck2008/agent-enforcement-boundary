import { createHash, generateKeyPairSync, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import type { Receipt } from './types.js';
import { canonicalize } from './capability.js';

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

export function hashValue(v: unknown): string {
  return sha256Hex(canonicalize(v));
}

export interface Keypair { publicKey: string; privateKey: string; kid: string }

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

export function verifyReceipt(r: Receipt, publicKeyPem: string): boolean {
  const { signature, ...unsigned } = r;
  const payload = Buffer.from(canonicalize(unsigned), 'utf8');
  try {
    return verify(null, payload, createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
  } catch {
    return false;
  }
}
