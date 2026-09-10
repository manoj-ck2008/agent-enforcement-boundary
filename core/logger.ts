// Structured logger (§54): JSON lines, severity+timestamp+request/trace/component/event. Never dumps bodies by default.
// All lines go to STDERR: stdout is reserved for command output (--json stays parseable).
import { redactObject } from './audit.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';
export interface LogFields {
  requestId?: string;
  traceId?: string;
  component: string;
  event: string;
  [k: string]: unknown;
}

const LEVEL_RANK: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };
const MIN_LEVEL: LogLevel = (process.env.BOUNDARY_LOG_LEVEL as LogLevel) || 'info';

export function log(level: LogLevel, fields: LogFields): void {
  if (LEVEL_RANK[level] < LEVEL_RANK[MIN_LEVEL]) return;
  const { requestId, traceId, component, event, ...rest } = fields;
  const safe = redactObject(rest as Record<string, unknown>);
  const line = {
    level,
    timestamp: new Date().toISOString(),
    ...(requestId ? { request_id: requestId } : {}),
    ...(traceId ? { trace_id: traceId } : {}),
    component,
    event,
    ...safe,
  };
  const out = JSON.stringify(line);
  console.error(out);
}

export const logger = {
  debug: (f: LogFields) => log('debug', f),
  info: (f: LogFields) => log('info', f),
  warn: (f: LogFields) => log('warn', f),
  error: (f: LogFields) => log('error', f),
};
