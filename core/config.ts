// Boundary configuration schema (§88): fail early with field/problem/expected/correction.
import { readFileSync, existsSync } from 'node:fs';
import type { Classification } from './types.js';
import { Errors } from './errors.js';

export interface BoundaryConfig {
  policy_path: string;
  sinkMax?: Classification;
  kid?: string;
  runtime_identity?: string;
  effect_snapshot_path?: string;
  log_level?: 'debug' | 'info' | 'warn' | 'error' | 'silent';
}

export interface ConfigError {
  field: string;
  problem: string;
  expected: string;
  correction: string;
}

const CLASSIFICATIONS: Classification[] = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET'];
const LOG_LEVELS = ['debug', 'info', 'warn', 'error', 'silent'];

function err(field: string, problem: string, expected: string, correction: string): ConfigError {
  return { field, problem, expected, correction };
}

/** Pure validator: returns errors (empty = valid). Never throws, never reads disk. */
export function validateBoundaryConfig(raw: unknown): ConfigError[] {
  const errors: ConfigError[] = [];
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return [err('(root)', 'config is not an object', 'JSON object', 'write {"policy_path": "examples/demo/policy.json"}')];
  }
  const c = raw as Record<string, unknown>;
  if (typeof c.policy_path !== 'string' || c.policy_path.length === 0) {
    errors.push(err('policy_path', 'missing or not a string', 'non-empty string path', 'set "policy_path": "examples/demo/policy.json"'));
  } else if (c.policy_path.length > 1024) {
    errors.push(err('policy_path', 'exceeds 1024 chars', 'path ≤ 1024 chars', 'shorten the path'));
  }
  if (c.sinkMax !== undefined && !CLASSIFICATIONS.includes(c.sinkMax as Classification)) {
    errors.push(err('sinkMax', `unknown classification ${JSON.stringify(c.sinkMax)}`, `one of ${CLASSIFICATIONS.join('|')}`, 'set "sinkMax": "INTERNAL"'));
  }
  for (const f of ['kid', 'runtime_identity', 'effect_snapshot_path'] as const) {
    if (c[f] !== undefined && (typeof c[f] !== 'string' || (c[f] as string).length === 0)) {
      errors.push(err(f, 'present but not a non-empty string', 'non-empty string', `remove "${f}" or give it a value`));
    }
    if (typeof c[f] === 'string' && (c[f] as string).length > 1024) {
      errors.push(err(f, 'exceeds 1024 chars', 'string ≤ 1024 chars', 'shorten the value'));
    }
  }
  if (c.log_level !== undefined && !LOG_LEVELS.includes(c.log_level as string)) {
    errors.push(err('log_level', `unknown level ${JSON.stringify(c.log_level)}`, `one of ${LOG_LEVELS.join('|')}`, 'set "log_level": "info"'));
  }
  for (const k of Object.keys(c)) {
    if (!['policy_path', 'sinkMax', 'kid', 'runtime_identity', 'effect_snapshot_path', 'log_level'].includes(k)) {
      errors.push(err(k, 'unknown field', 'known config field', `remove "${k}" (typo?)`));
    }
  }
  return errors;
}

/** Load + validate a boundary.json file. Throws ConfigurationError with full detail. */
export function loadBoundaryConfig(path: string): BoundaryConfig {
  if (!existsSync(path)) throw Errors.config(`config file not found: ${path}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    throw Errors.config(`config file is not valid JSON: ${path}`);
  }
  const errors = validateBoundaryConfig(parsed);
  if (errors.length > 0) {
    const detail = errors.map((e) => `${e.field}: ${e.problem} (expected ${e.expected}; fix: ${e.correction})`).join('; ');
    throw Errors.config(`invalid config ${path}: ${detail}`);
  }
  return parsed as BoundaryConfig;
}

export function formatConfigErrors(errors: ConfigError[]): string {
  return errors.map((e) => `- ${e.field}: ${e.problem}. Expected ${e.expected}. Fix: ${e.correction}.`).join('\n');
}
