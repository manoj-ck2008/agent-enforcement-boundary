// Structured logger (§54): JSON lines, severity+timestamp+request/trace/component/event. Never dumps bodies by default.
// All lines go to STDERR: stdout is reserved for command output (--json stays parseable).
import { redactObject } from './audit.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

export interface LogFields {
  requestId?: string;
  traceId?: string;
  component: string;
  event: string;
  [k: string]: unknown;
}

const LEVEL_RANK: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };

function resolveDefaultLevel(): LogLevel {
  const env = process.env.BOUNDARY_LOG_LEVEL as LogLevel | undefined;
  return env && env in LEVEL_RANK ? env : 'info';
}

export function log(level: Exclude<LogLevel, 'silent'>, fields: LogFields, minLevel?: LogLevel): void {
  const threshold = minLevel && minLevel in LEVEL_RANK ? minLevel : resolveDefaultLevel();
  if (LEVEL_RANK[level] < LEVEL_RANK[threshold]) return;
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
  console.error(JSON.stringify(line));
}

export interface Logger {
  debug: (f: LogFields) => void;
  info: (f: LogFields) => void;
  warn: (f: LogFields) => void;
  error: (f: LogFields) => void;
}

export function createLogger(minLevel?: LogLevel): Logger {
  return {
    debug: (f: LogFields) => log('debug', f, minLevel),
    info: (f: LogFields) => log('info', f, minLevel),
    warn: (f: LogFields) => log('warn', f, minLevel),
    error: (f: LogFields) => log('error', f, minLevel),
  };
}

export const logger: Logger = createLogger();
