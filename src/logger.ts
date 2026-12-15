/**
 * Structured logger. Deliberately free of @predictive/* dependencies so the
 * Docker build context stays limited to this folder, but the shape of a record
 * (level, time, msg, plus flat fields) matches what the other applications emit.
 *
 * 1.4.0: stdout is always the primary output; with LOG_GELF_ENABLED a copy of
 * every line at or above LOG_GELF_LEVEL also goes to Graylog
 * (src/logging/gelf.ts). Both outputs share one redaction list.
 */
// levels, destination and multistream as named imports: on the named `pino`
// they are typed only from pino 10.4.0, and package.json accepts ^10.0.0.
import { destination, levels, multistream, pino, type Logger, type LoggerOptions } from 'pino';

import type { GelfConfig } from './config.js';
import { createGelfStream, type GelfStream } from './logging/gelf.js';

export type { Logger };

/**
 * Field paths whose value is never written anywhere, stdout included. No log
 * line carries them today: this is the lock for the day one would, before the
 * line leaves the machine for Graylog.
 */
export const REDACTED_LOG_PATHS = [
  'password',
  'otp',
  'client_secret',
  '*.password',
  '*.otp',
  '*.client_secret',
  'headers.authorization',
  'headers.cookie',
  'req.headers.authorization',
  'req.headers.cookie',
];

/** The GELF stream behind a logger, so the process can flush it at shutdown. */
const gelfStreams = new WeakMap<Logger, GelfStream>();

function baseOptions(level: string): LoggerOptions {
  return {
    level,
    base: { app: 'auth-server' },
    formatters: {
      level: (label) => ({ level: label }),
    },
    timestamp: pino.stdTimeFunctions.isoTime,
    redact: { paths: REDACTED_LOG_PATHS, censor: '[redacted]' },
  };
}

export function createLogger(level: string, gelf?: GelfConfig): Logger {
  if (!gelf?.enabled) return pino(baseOptions(level));

  const stream = createGelfStream(gelf);
  const values = levels.values;
  const outputs: Array<{ level: string; stream: { write(line: string): void } }> = [
    { level: gelf.level, stream },
  ];
  if (level !== 'silent') outputs.push({ level, stream: destination(1) });
  // The logger itself must let through the lower of the two thresholds; each
  // output then keeps only its own.
  const lowest = level === 'silent' || values[gelf.level]! < (values[level] ?? Infinity) ? gelf.level : level;

  const logger = pino(baseOptions(lowest), multistream(outputs));
  gelfStreams.set(logger, stream);
  logger.info(
    {
      graylog: `${gelf.protocol}://${gelf.host}:${gelf.port}`,
      gelfLevel: gelf.level,
      facility: gelf.facility,
      excludeFields: gelf.excludeFields,
    },
    'log copy to Graylog (GELF) enabled',
  );
  return logger;
}

/**
 * Lets the GELF output send what it holds (TCP: a short grace) and closes it.
 * A no-op for a logger without one. Never throws.
 */
export async function closeLogger(logger: Logger): Promise<void> {
  const stream = gelfStreams.get(logger);
  if (!stream) return;
  gelfStreams.delete(logger);
  await stream.close().catch(() => undefined);
}

/** A logger that swallows everything; used by tests that assert on behaviour, not noise. */
export function createSilentLogger(): Logger {
  return pino({ level: 'silent' });
}
