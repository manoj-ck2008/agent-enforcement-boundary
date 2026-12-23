// Cryptographic human-in-the-loop approval tokens (I5).
// Single-use, time-bounded, Ed25519-signed grants bound to exact request payload & policy hash.
import { createPrivateKey, createPublicKey, randomUUID, sign, verify } from 'node:crypto';
import { canonicalize, sha256Hex } from './capability.js';
import { policyHash } from './policy.js';
import type { AgentRequest, PolicyFile } from './types.js';

export interface ApprovalToken {
  token_version: '1';
  approval_id: string;
  approver: string;
  principal: string;
  tenant: string;
  resource: string;
  operation: string;
  purpose?: string;
  destination?: string;
  classification?: string;
  input_hash: string;
  policy_hash: string;
  issued_at: string;
  expires_at: string;
  kid?: string;
  signature: string;
}

export interface CreateApprovalOpts {
  approver: string;
  privateKeyPem: string;
  ttlSeconds?: number;
  kid?: string;
  now?: number;
}

export function computeRequestInputHash(req: Pick<AgentRequest, 'sql' | 'args'>): string {
  return sha256Hex(canonicalize({ sql: req.sql?.trim(), args: req.args }));
}

export function createApprovalToken(
  req: AgentRequest,
  policy: PolicyFile | string,
  opts: CreateApprovalOpts,
): ApprovalToken {
  if (!opts.approver || typeof opts.approver !== 'string') {
    throw new Error('approver id is required');
  }
  const nowMs = opts.now ?? Date.now();
  const ttlSec = opts.ttlSeconds ?? 900; // 15 minutes default
  const pHash = typeof policy === 'string' ? policy : policyHash(policy);

  const unsigned: Omit<ApprovalToken, 'signature'> = {
    token_version: '1',
    approval_id: randomUUID(),
    approver: opts.approver,
    principal: req.principal.id,
    tenant: req.principal.tenant ?? 'default',
    resource: req.resource,
    operation: req.operation,
    ...(req.purpose !== undefined ? { purpose: req.purpose } : {}),
    ...(req.destination !== undefined ? { destination: req.destination } : {}),
    ...(req.classification !== undefined ? { classification: req.classification } : {}),
    input_hash: computeRequestInputHash(req),
    policy_hash: pHash,
    issued_at: new Date(nowMs).toISOString(),
    expires_at: new Date(nowMs + ttlSec * 1000).toISOString(),
    ...(opts.kid ? { kid: opts.kid } : {}),
  };

  const payload = Buffer.from(canonicalize(unsigned), 'utf8');
  const signature = sign(null, payload, createPrivateKey(opts.privateKeyPem)).toString('base64');
  return { ...unsigned, signature };
}

export function verifyApprovalToken(
  token: ApprovalToken,
  req: AgentRequest,
  expectedPolicyHash: string,
  publicKeyPem: string,
  opts?: { now?: number },
): { ok: boolean; reason?: string } {
  if (!token || typeof token !== 'object' || token.token_version !== '1') {
    return { ok: false, reason: 'invalid approval token format' };
  }
  if (!token.approval_id || !token.approver || !token.signature) {
    return { ok: false, reason: 'missing required approval token fields' };
  }

  const { signature, ...unsigned } = token;
  const payload = Buffer.from(canonicalize(unsigned), 'utf8');
  try {
    const validSig = verify(null, payload, createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
    if (!validSig) return { ok: false, reason: 'approval token Ed25519 signature invalid' };
  } catch {
    return { ok: false, reason: 'approval token signature verification failed' };
  }

  const now = opts?.now ?? Date.now();
  const exp = Date.parse(token.expires_at);
  if (Number.isNaN(exp) || now > exp) {
    return { ok: false, reason: 'approval token expired' };
  }
  const iat = Date.parse(token.issued_at);
  if (Number.isNaN(iat) || iat > now + 60_000) {
    return { ok: false, reason: 'approval token issued_at invalid or in future' };
  }

  const reqTenant = req.principal.tenant ?? 'default';
  if (token.principal !== req.principal.id) {
    return { ok: false, reason: `approval principal mismatch (${token.principal} !== ${req.principal.id})` };
  }
  if (token.tenant !== reqTenant) {
    return { ok: false, reason: `approval tenant mismatch (${token.tenant} !== ${reqTenant})` };
  }
  if (token.resource !== req.resource) {
    return { ok: false, reason: `approval resource mismatch (${token.resource} !== ${req.resource})` };
  }
  if (token.operation !== req.operation) {
    return { ok: false, reason: `approval operation mismatch (${token.operation} !== ${req.operation})` };
  }
  if (token.purpose !== undefined && token.purpose !== req.purpose) {
    return { ok: false, reason: `approval purpose mismatch (${token.purpose} !== ${String(req.purpose)})` };
  }
  if (token.destination !== undefined && token.destination !== req.destination) {
    return { ok: false, reason: `approval destination mismatch (${token.destination} !== ${String(req.destination)})` };
  }
  if (token.classification !== undefined && token.classification !== req.classification) {
    return { ok: false, reason: `approval classification mismatch (${token.classification} !== ${String(req.classification)})` };
  }
  if (expectedPolicyHash && token.policy_hash !== expectedPolicyHash) {
    return { ok: false, reason: 'approval policy_hash mismatch (policy changed after approval)' };
  }

  const reqInputHash = computeRequestInputHash(req);
  if (token.input_hash !== reqInputHash) {
    return { ok: false, reason: 'approval input_hash mismatch (request arguments differ from approved payload)' };
  }

  return { ok: true };
}
