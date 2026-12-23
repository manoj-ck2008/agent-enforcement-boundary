// Central domain types. Stable public API for v1.0; do not break without a major bump.
export type Classification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET';
export type EffectType = 'READ' | 'OBSERVE' | 'TRANSFORM' | 'WRITE' | 'SEND' | 'DELETE' | 'EXECUTE' | 'DEPLOY' | 'PAY' | 'MUTATE';
export type Decision = 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL' | 'TRANSFORM' | 'REQUIRE_STEP_UP';
export type ActionState =
  | 'RECEIVED' | 'IDENTIFIED' | 'NORMALIZED' | 'AUTHORIZED' | 'TRANSFORMED'
  | 'EXECUTING' | 'OBSERVED' | 'FILTERED' | 'COMMITTING' | 'COMMITTED' | 'RECEIPTED'
  | 'DENIED' | 'INVALID' | 'POLICY_ERROR' | 'TRANSFORMATION_ERROR' | 'EXECUTION_ERROR'
  | 'RESPONSE_POLICY_ERROR' | 'EFFECT_COMMIT_ERROR' | 'RECEIPT_ERROR' | 'TIMEOUT' | 'CANCELLED'
  | 'RECOVERY_REQUIRED' | 'UNKNOWN';

export interface Principal {
  type: 'agent' | 'human' | 'service' | 'tool';
  id: string;
  tenant?: string;
  region?: string;
  delegated_from?: string[];
}

export interface Capability {
  capability_version: '1';
  id: string;
  principal: { type: string; id: string };
  purpose?: { id: string };
  resource: { type: string; scope?: Record<string, string> };
  operation: { type: string };
  constraints?: {
    max_rows?: number;
    allowed_fields?: string[];
    allowed_filter_fields?: string[];
    denied_fields?: string[];
    allowed_tables?: string[];
    tenant_field?: string;
    tenant_mode?: 'enforce' | 'none';
    mask_fields?: string[];
    where_tenant_field?: string;
  };
  data_policy?: { maximum_classification: Classification };
  egress?: { allowed_destinations?: string[] };
  effects?: { type: EffectType };
  temporal?: { not_before?: string | null; not_after?: string | null };
  rate?: { max_per_minute?: number | null };
  approval?: { required?: boolean };
  policy_version?: string;
  evidence?: { receipt?: 'required' | 'optional' };
}

export type ArgPredicate =
  | string
  | number
  | boolean
  | {
      eq?: unknown;
      ne?: unknown;
      gt?: number;
      gte?: number;
      lt?: number;
      lte?: number;
      in?: unknown[];
    };

export interface PolicyRule {
  id: string;
  permit: boolean; // true=permit, false=forbid
  principal?: string; // agent id, glob, or '*'
  resource?: string; // resource id, glob, or '*'
  operation?: string; // e.g. customer.search, billing.*, or '*'
  when?: {
    purpose?: string;
    tenant?: string;
    classification_lte?: Classification;
    args?: Record<string, ArgPredicate>;
  };
  transform?: {
    max_rows?: number;
    allowed_fields?: string[];
    allowed_filter_fields?: string[];
    denied_fields?: string[];
    allowed_tables?: string[];
    tenant_field?: string;
    tenant_mode?: 'enforce' | 'none';
    mask_fields?: string[];
    tenant_scope?: string;
  };
  egress?: { allowed_destinations?: string[] };
  effects?: EffectType; // explicit; omitted => heuristic fallback (linted)
  require_approval?: boolean;
  description?: string;
}

export interface PolicyFile {
  policy_version: string;
  default_deny?: boolean;
  on_error?: 'deny' | 'allow';
  rules: PolicyRule[];
}

export interface AgentRequest {
  action_id: string;
  principal: Principal;
  purpose?: string;
  resource: string;
  operation: string;
  args?: Record<string, unknown>;
  sql?: string;
  destination?: string;
  classification?: Classification;
  idempotency_key?: string;
  approval_token?: import('./approval.js').ApprovalToken;
}

export interface Evaluation {
  decision: Decision;
  matched: string[];
  unmatched: string[];
  capability: Capability | null;
  transformations: Record<string, unknown>;
  approval_required: boolean;
  side_effects: EffectType | null;
  reason: string;
}

export interface Receipt {
  receipt_version: '1';
  action_id: string;
  principal: string;
  capability: string;
  resource: string;
  operation: string;
  policy_hash: string;
  input_hash: string;
  effective_request_hash: string;
  output_hash: string;
  decision: Decision;
  effect_status: string;
  timestamp: string;
  expires_at?: string;
  runtime_identity: string;
  kid?: string;
  approval_id?: string;
  sequence?: number;
  prev_receipt_hash?: string | null;
  signature: string;
}

export type AuditEventType =
  | 'authorization' | 'denial' | 'transformation' | 'data-filter'
  | 'effect' | 'approval' | 'delegation' | 'policy-change'
  | 'receipt' | 'security-violation' | 'transition';

export interface AuditEvent {
  event: AuditEventType;
  timestamp: string;
  request_id: string;
  trace_id?: string;
  component: string;
  principal?: string;
  capability?: string;
  resource?: string;
  operation?: string;
  policy_version?: string;
  decision?: string;
  state?: ActionState;
  detail?: Record<string, unknown>;
}
