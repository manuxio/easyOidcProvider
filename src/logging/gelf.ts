/**
 * GELF 1.1 output for the structured log (1.4.0): every pino line, also sent
 * to a Graylog input, over UDP (default) or TCP. Off unless LOG_GELF_ENABLED.
 *
 * Written here, not imported: the auth-server has no @predictive/* dependency
 * (the Docker build context is this folder, and the folder is published), so
 * the GELF client of the monorepo's logger package cannot be used. The record
 * shape follows that client on purpose — version, host, short_message,
 * timestamp, syslog level, facility, `_`-prefixed extra fields — so the same
 * Graylog streams and dashboards read every component.
 *
 * Logging is not a security limit. Whatever happens to Graylog — unreachable,
 * unresolvable, slow — nothing here throws into the caller, blocks a request
 * or keeps the process alive; stdout stays the primary output. A failing
 * transport says so on stderr at most once a minute, with the count of
 * messages it lost.
 */
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { randomBytes } from 'node:crypto';
import { hostname } from 'node:os';
import { connect, type Socket as TcpSocket } from 'node:net';
import { deflateSync } from 'node:zlib';

import type { GelfConfig } from '../config.js';

/** GELF chunk payload that fits a 1500-byte MTU with the IP/UDP headers. */
export const GELF_UDP_CHUNK_SIZE = 1420;
/** Graylog drops a message split into more chunks than this. */
export const GELF_MAX_CHUNKS = 128;
const CHUNK_HEADER_BYTES = 12;
/** Messages a TCP transport holds while (re)connecting; the oldest go first. */
export const GELF_TCP_MAX_QUEUE = 1000;
const REPORT_INTERVAL_MS = 60_000;

/** pino level label → syslog severity, as GELF wants it. */
const SYSLOG_LEVEL: Record<string, number> = {
  fatal: 2,
  error: 3,
  warn: 4,
  info: 6,
  debug: 7,
  trace: 7,
};

/** Fields of the pino line that become GELF's own, never an `_` field. */
const CONSUMED = new Set(['level', 'time', 'msg', 'v', 'hostname', 'pid']);

export type GelfMessage = Record<string, string | number>;

export interface GelfFormatOptions {
  facility: string;
  /** The `host` field: who sent it. */
  source: string;
  /** Top-level fields never sent (e.g. `memberOf`). */
  excludeFields: ReadonlySet<string>;
}

/** An additional field name GELF accepts: `^[\w.-]+$`, and never `_id`. */
function fieldName(key: string): string {
  const safe = key.replace(/[^\w.-]/g, '_');
  return safe === 'id' ? '_field_id' : `_${safe}`;
}

function fieldValue(value: unknown): string | number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value);
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return '[unserializable]';
  }
}

/** One parsed pino record → one GELF 1.1 message. */
export function toGelf(record: Record<string, unknown>, options: GelfFormatOptions): GelfMessage {
  const level = typeof record.level === 'string' ? record.level : 'info';
  const time = typeof record.time === 'string' ? Date.parse(record.time) : Number.NaN;
  const message: GelfMessage = {
    version: '1.1',
    host: options.source,
    short_message: typeof record.msg === 'string' && record.msg !== '' ? record.msg : '(no message)',
    timestamp: (Number.isFinite(time) ? time : Date.now()) / 1000,
    level: SYSLOG_LEVEL[level] ?? 6,
    facility: options.facility,
  };
  const err = record.err as { stack?: unknown } | undefined;
  if (err && typeof err.stack === 'string') message.full_message = err.stack;

  for (const [key, value] of Object.entries(record)) {
    if (CONSUMED.has(key) || options.excludeFields.has(key)) continue;
    const converted = fieldValue(value);
    if (converted !== undefined) message[fieldName(key)] = converted;
  }
  // The pino label too, beside the numeric syslog level: what people search for.
  message._level_name = level;
  return message;
}

/**
 * One GELF message → the UDP datagrams carrying it: one zlib-compressed
 * datagram when it fits, otherwise GELF chunks (magic 0x1e 0x0f, 8-byte id,
 * sequence number, total). Over GELF_MAX_CHUNKS the message is reduced to its
 * essentials and marked `_truncated`, rather than silently lost in Graylog.
 */
export function encodeUdp(message: GelfMessage, chunkSize = GELF_UDP_CHUNK_SIZE): Buffer[] {
  const payload = chunkSize - CHUNK_HEADER_BYTES;
  let compressed = deflateSync(Buffer.from(JSON.stringify(message)));
  if (compressed.length <= chunkSize) return [compressed];

  if (Math.ceil(compressed.length / payload) > GELF_MAX_CHUNKS) {
    const reduced: GelfMessage = {
      version: message.version!,
      host: message.host!,
      short_message: String(message.short_message).slice(0, 1000),
      timestamp: message.timestamp!,
      level: message.level!,
      facility: message.facility!,
      _truncated: 'true',
      _original_bytes: compressed.length,
    };
    compressed = deflateSync(Buffer.from(JSON.stringify(reduced)));
    if (compressed.length <= chunkSize) return [compressed];
  }

  const total = Math.ceil(compressed.length / payload);
  const id = randomBytes(8);
  const chunks: Buffer[] = [];
  for (let sequence = 0; sequence < total; sequence += 1) {
    const header = Buffer.alloc(CHUNK_HEADER_BYTES);
    header[0] = 0x1e;
    header[1] = 0x0f;
    id.copy(header, 2);
    header[10] = sequence;
    header[11] = total;
    chunks.push(Buffer.concat([header, compressed.subarray(sequence * payload, (sequence + 1) * payload)]));
  }
  return chunks;
}

/** One GELF message → one TCP frame: the JSON, uncompressed, NUL-terminated. */
export function encodeTcp(message: GelfMessage): Buffer {
  return Buffer.concat([Buffer.from(JSON.stringify(message)), Buffer.from([0])]);
}

/** Where a transport reports trouble; the stream turns it into a rate-limited stderr line. */
type Report = (problem: string, error?: unknown) => void;

interface Transport {
  send(message: GelfMessage): void;
  close(): Promise<void>;
}

function udpTransport(host: string, port: number, report: Report, lost: () => void): Transport {
  const socket: UdpSocket = createSocket('udp4');
  socket.unref();
  socket.on('error', (error) => report('gelf udp socket error', error));
  return {
    send(message) {
      for (const datagram of encodeUdp(message)) {
        socket.send(datagram, port, host, (error) => {
          if (error) {
            lost();
            report('gelf udp send failed', error);
          }
        });
      }
    },
    async close() {
      await new Promise<void>((resolve) => {
        try {
          socket.close(() => resolve());
        } catch {
          resolve();
        }
      });
    },
  };
}

function tcpTransport(host: string, port: number, report: Report, lost: () => void): Transport {
  const queue: Buffer[] = [];
  let socket: TcpSocket | undefined;
  let connected = false;
  let closing = false;
  let backoffMs = 1000;
  let retry: NodeJS.Timeout | undefined;

  const flush = (): void => {
    while (connected && socket && queue.length > 0) {
      socket.write(queue.shift()!);
    }
  };

  const open = (): void => {
    if (closing) return;
    const current = connect({ host, port });
    socket = current;
    current.unref();
    current.setKeepAlive(true);
    current.on('connect', () => {
      connected = true;
      backoffMs = 1000;
      flush();
    });
    current.on('error', (error) => report('gelf tcp connection error', error));
    current.on('close', () => {
      connected = false;
      if (closing) return;
      retry = setTimeout(open, backoffMs);
      retry.unref();
      backoffMs = Math.min(backoffMs * 2, 30_000);
    });
  };
  open();

  return {
    send(message) {
      if (queue.length >= GELF_TCP_MAX_QUEUE) {
        queue.shift();
        lost();
      }
      queue.push(encodeTcp(message));
      flush();
    },
    async close() {
      closing = true;
      if (retry) clearTimeout(retry);
      const current = socket;
      if (!current) return;
      // A short grace for what is queued, then the socket goes regardless.
      await new Promise<void>((resolve) => {
        const done = (): void => resolve();
        const timer = setTimeout(() => {
          current.destroy();
          done();
        }, 2000);
        timer.unref();
        flush();
        current.end(() => {
          clearTimeout(timer);
          done();
        });
      });
      if (queue.length > 0) {
        for (let index = 0; index < queue.length; index += 1) lost();
        queue.length = 0;
      }
    },
  };
}

/** The pino destination: `write` takes one JSON line, as pino.multistream hands it. */
export interface GelfStream {
  write(line: string): void;
  close(): Promise<void>;
  /** Messages accepted and messages known lost, for the tests and the shutdown line. */
  readonly stats: { sent: number; lost: number };
}

export interface CreateGelfStreamOptions {
  /** Where trouble is reported; defaults to one JSON line on stderr. */
  stderr?: (line: string) => void;
}

export function createGelfStream(config: GelfConfig, options: CreateGelfStreamOptions = {}): GelfStream {
  const stats = { sent: 0, lost: 0 };
  const writeStderr = options.stderr ?? ((line: string) => process.stderr.write(line));
  let lastReport = 0;
  let lostAtLastReport = 0;

  const report: Report = (problem, error) => {
    const now = Date.now();
    if (now - lastReport < REPORT_INTERVAL_MS) return;
    lastReport = now;
    writeStderr(`${JSON.stringify({
      level: 'warn',
      time: new Date(now).toISOString(),
      app: 'auth-server',
      component: 'gelf',
      graylog: `${config.protocol}://${config.host}:${config.port}`,
      lostSinceLastReport: stats.lost - lostAtLastReport,
      err: error instanceof Error ? { message: error.message } : error,
      msg: `${problem}: log lines may not reach Graylog (stdout is unaffected)`,
    })}\n`);
    lostAtLastReport = stats.lost;
  };
  const lost = (): void => {
    stats.lost += 1;
  };

  const transport = config.protocol === 'tcp'
    ? tcpTransport(config.host!, config.port, report, lost)
    : udpTransport(config.host!, config.port, report, lost);
  const format: GelfFormatOptions = {
    facility: config.facility,
    source: config.source ?? hostname(),
    excludeFields: new Set(config.excludeFields),
  };

  return {
    stats,
    write(line) {
      try {
        transport.send(toGelf(JSON.parse(line) as Record<string, unknown>, format));
        stats.sent += 1;
      } catch (error) {
        lost();
        report('gelf could not encode a log line', error);
      }
    },
    close: () => transport.close(),
  };
}
