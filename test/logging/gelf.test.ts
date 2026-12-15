/**
 * The GELF copy of the log (1.4.0), against real local UDP and TCP listeners
 * on ephemeral ports: no Graylog needed.
 */
import { createSocket, type Socket as UdpSocket } from 'node:dgram';
import { createServer, type Server, type AddressInfo } from 'node:net';
import { inflateSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';

import { ConfigError, loadConfig, type GelfConfig } from '../../src/config.js';
import { closeLogger, createLogger } from '../../src/logger.js';
import {
  createGelfStream,
  encodeTcp,
  encodeUdp,
  GELF_MAX_CHUNKS,
  GELF_UDP_CHUNK_SIZE,
  toGelf,
} from '../../src/logging/gelf.js';

const FORMAT = { facility: 'auth-server', source: 'auth-prova', excludeFields: new Set(['memberOf']) };

function gelfConfig(port: number, extra: Partial<GelfConfig> = {}): GelfConfig {
  return {
    enabled: true,
    host: '127.0.0.1',
    port,
    protocol: 'udp',
    level: 'info',
    facility: 'auth-server',
    source: 'auth-prova',
    excludeFields: ['memberOf'],
    ...extra,
  };
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

async function udpListener(): Promise<{ port: number; messages: Array<Record<string, unknown>> }> {
  const socket: UdpSocket = createSocket('udp4');
  const messages: Array<Record<string, unknown>> = [];
  socket.on('message', (datagram) => {
    messages.push(JSON.parse(inflateSync(datagram).toString('utf8')) as Record<string, unknown>);
  });
  await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
  cleanups.push(() => new Promise<void>((resolve) => socket.close(() => resolve())));
  return { port: socket.address().port, messages };
}

async function tcpListener(): Promise<{ port: number; messages: Array<Record<string, unknown>>; server: Server }> {
  const messages: Array<Record<string, unknown>> = [];
  const server = createServer((connection) => {
    let pending = Buffer.alloc(0);
    connection.on('data', (data) => {
      pending = Buffer.concat([pending, data]);
      let end = pending.indexOf(0);
      while (end !== -1) {
        messages.push(JSON.parse(pending.subarray(0, end).toString('utf8')) as Record<string, unknown>);
        pending = pending.subarray(end + 1);
        end = pending.indexOf(0);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return { port: (server.address() as AddressInfo).port, messages, server };
}

async function until(condition: () => boolean, timeoutMs = 3000): Promise<void> {
  const started = Date.now();
  while (!condition()) {
    if (Date.now() - started > timeoutMs) throw new Error('condition not met in time');
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

// ---------------------------------------------------------------------------
describe('toGelf', () => {
  const record = {
    level: 'warn',
    time: '2026-12-12T10:00:00.500Z',
    app: 'auth-server',
    msg: 'login rejected',
    username: 'utente.prova',
    clientId: 'portale-prova',
    revoked: false,
    durationMs: 12,
    claims: ['remoteId', 'name'],
    id: 'x',
    'strange key': 1,
    memberOf: ['CN=Gruppo,DC=esempio,DC=test'],
    absent: null,
  };

  it('maps the pino line onto GELF 1.1, with `_` fields and the syslog level', () => {
    expect(toGelf(record, FORMAT)).toEqual({
      version: '1.1',
      host: 'auth-prova',
      short_message: 'login rejected',
      timestamp: Date.parse('2026-12-12T10:00:00.500Z') / 1000,
      level: 4,
      facility: 'auth-server',
      _app: 'auth-server',
      _username: 'utente.prova',
      _clientId: 'portale-prova',
      _revoked: 'false',
      _durationMs: 12,
      _claims: '["remoteId","name"]',
      _field_id: 'x',
      _strange_key: 1,
      _level_name: 'warn',
    });
  });

  it('never sends an excluded field, and puts an error stack in full_message', () => {
    const message = toGelf({ level: 'error', msg: 'boom', err: { message: 'm', stack: 'Error: m\n  at x' } }, FORMAT);
    expect(message.full_message).toBe('Error: m\n  at x');
    expect(message.level).toBe(3);
    expect(toGelf(record, FORMAT)).not.toHaveProperty('_memberOf');
  });
});

describe('encodeUdp / encodeTcp', () => {
  it('a small message is one compressed datagram', () => {
    const datagrams = encodeUdp(toGelf({ level: 'info', msg: 'hello' }, FORMAT));
    expect(datagrams).toHaveLength(1);
    expect(JSON.parse(inflateSync(datagrams[0]!).toString('utf8'))).toMatchObject({ short_message: 'hello' });
  });

  it('a large message is chunked per GELF: magic, shared id, sequence, total', () => {
    // Random hex compresses poorly, so this really needs several chunks.
    const noise = Array.from({ length: 4000 }, () => Math.random().toString(16).slice(2)).join('');
    const chunks = encodeUdp(toGelf({ level: 'info', msg: 'big', noise }, FORMAT));
    expect(chunks.length).toBeGreaterThan(1);
    const id = chunks[0]!.subarray(2, 10);
    chunks.forEach((chunk, index) => {
      expect(chunk.length).toBeLessThanOrEqual(GELF_UDP_CHUNK_SIZE);
      expect([chunk[0], chunk[1]]).toEqual([0x1e, 0x0f]);
      expect(chunk.subarray(2, 10).equals(id)).toBe(true);
      expect(chunk[10]).toBe(index);
      expect(chunk[11]).toBe(chunks.length);
    });
    const joined = Buffer.concat(chunks.map((chunk) => chunk.subarray(12)));
    expect(JSON.parse(inflateSync(joined).toString('utf8'))).toMatchObject({ short_message: 'big' });
  });

  it('over the chunk limit it is reduced and marked _truncated, never silently lost', () => {
    const noise = Array.from({ length: 40_000 }, () => Math.random().toString(16).slice(2)).join('');
    const datagrams = encodeUdp(toGelf({ level: 'info', msg: 'huge', noise }, FORMAT));
    expect(datagrams.length).toBeLessThanOrEqual(GELF_MAX_CHUNKS);
    const decoded = JSON.parse(inflateSync(datagrams[0]!).toString('utf8')) as Record<string, unknown>;
    expect(decoded).toMatchObject({ short_message: 'huge', _truncated: 'true' });
    expect(decoded).not.toHaveProperty('_noise');
  });

  it('a TCP frame is the JSON, uncompressed, NUL-terminated', () => {
    const frame = encodeTcp(toGelf({ level: 'info', msg: 'tcp' }, FORMAT));
    expect(frame.at(-1)).toBe(0);
    expect(JSON.parse(frame.subarray(0, -1).toString('utf8'))).toMatchObject({ short_message: 'tcp' });
  });
});

// ---------------------------------------------------------------------------
describe('createLogger with GELF on', () => {
  it('UDP: lines at or above the GELF level reach the listener; memberOf stays home; secrets are redacted', async () => {
    const { port, messages } = await udpListener();
    // stdout silent: only the GELF copy is under test.
    const logger = createLogger('silent', gelfConfig(port, { level: 'info' }));
    cleanups.push(() => closeLogger(logger));

    logger.debug({ username: 'utente.prova' }, 'below the threshold');
    logger.warn(
      { username: 'utente.prova', memberOf: ['CN=Gruppo,DC=esempio,DC=test'], password: 'Segreta1!' },
      'account gate rejected the request',
    );
    await until(() => messages.some((m) => m.short_message === 'account gate rejected the request'));

    const startup = messages.find((m) => m.short_message === 'log copy to Graylog (GELF) enabled');
    expect(startup).toMatchObject({ _graylog: `udp://127.0.0.1:${port}`, facility: 'auth-server', host: 'auth-prova' });
    const line = messages.find((m) => m.short_message === 'account gate rejected the request')!;
    expect(line).toMatchObject({ level: 4, _username: 'utente.prova', _password: '[redacted]' });
    expect(line).not.toHaveProperty('_memberOf');
    expect(messages.some((m) => m.short_message === 'below the threshold')).toBe(false);
  });

  it('TCP: the same lines arrive as NUL-terminated frames, and closeLogger flushes', async () => {
    const { port, messages } = await tcpListener();
    const logger = createLogger('silent', gelfConfig(port, { protocol: 'tcp' }));
    logger.info({ clientId: 'webmail-prova' }, 'login accepted');
    await until(() => messages.some((m) => m.short_message === 'login accepted'));
    await closeLogger(logger);
    expect(messages.find((m) => m.short_message === 'login accepted')).toMatchObject({ _clientId: 'webmail-prova' });
  });

  it('with GELF off nothing is created: the plain stdout logger, as before', async () => {
    const logger = createLogger('silent', gelfConfig(1, { enabled: false }));
    await expect(closeLogger(logger)).resolves.toBeUndefined();
  });
});

describe('Graylog unreachable', () => {
  it('TCP refused: the caller never sees an error, lines are counted lost, stderr says so once', async () => {
    // A port that was free a moment ago: nothing listens there.
    const { port, server } = await tcpListener();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    cleanups.length = 0;

    const stderr: string[] = [];
    const stream = createGelfStream(gelfConfig(port, { protocol: 'tcp' }), { stderr: (line) => stderr.push(line) });
    for (let index = 0; index < 5; index += 1) {
      expect(() => stream.write(JSON.stringify({ level: 'info', msg: `line ${index}` }))).not.toThrow();
    }
    await until(() => stderr.length > 0);
    await stream.close();
    expect(stderr).toHaveLength(1);
    expect(JSON.parse(stderr[0]!)).toMatchObject({ level: 'warn', component: 'gelf' });
    expect(stream.stats.lost).toBe(5);
  });

  it('a line that is not JSON is lost and reported, never thrown', async () => {
    const { port } = await udpListener();
    const stderr: string[] = [];
    const stream = createGelfStream(gelfConfig(port), { stderr: (line) => stderr.push(line) });
    expect(() => stream.write('not json')).not.toThrow();
    await stream.close();
    expect(stream.stats.lost).toBe(1);
    expect(stderr).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
describe('GELF configuration', () => {
  const base = {
    ISSUER_URL: 'https://auth.esempio.test',
    DATA_DIR: '',
    DEV_STUB_USERS: JSON.stringify([{ username: 'utente.prova', password: 'Prova.Pass1', active: true }]),
    CLIENTS_JSON: JSON.stringify([{ client_id: 'portale-prova', redirect_uris: ['http://127.0.0.1/cb'] }]),
  };
  const problemsOf = (env: Record<string, string>): string[] => {
    try {
      loadConfig({ ...base, ...env });
    } catch (error) {
      if (error instanceof ConfigError) return error.problems;
      throw error;
    }
    return [];
  };

  it('off by default, with the documented defaults', () => {
    expect(loadConfig(base).gelf).toEqual({
      enabled: false,
      port: 12201,
      protocol: 'udp',
      level: 'info',
      facility: 'auth-server',
      excludeFields: ['memberOf'],
    });
  });

  it('on: reads every parameter; LOG_GELF_LEVEL defaults to LOG_LEVEL; an empty exclude list sends everything', () => {
    const config = loadConfig({
      ...base,
      LOG_LEVEL: 'debug',
      LOG_GELF_ENABLED: 'true',
      GRAYLOG_HOST: 'graylog.esempio.test',
      GRAYLOG_PORT: '12202',
      GRAYLOG_PROTOCOL: 'TCP',
      GRAYLOG_FACILITY: 'auth-prova',
      GRAYLOG_SOURCE: 'auth-esempio',
      LOG_GELF_EXCLUDE_FIELDS: '',
    });
    expect(config.gelf).toEqual({
      enabled: true,
      host: 'graylog.esempio.test',
      port: 12202,
      protocol: 'tcp',
      level: 'debug',
      facility: 'auth-prova',
      source: 'auth-esempio',
      excludeFields: [],
    });
  });

  it.each([
    [{ LOG_GELF_ENABLED: 'true' }, 'GRAYLOG_HOST is required when LOG_GELF_ENABLED=true'],
    [{ GRAYLOG_PROTOCOL: 'http' }, 'GRAYLOG_PROTOCOL must be one of udp|tcp'],
    [{ GRAYLOG_PORT: '70000' }, 'GRAYLOG_PORT must be between 1 and 65535'],
    [{ GRAYLOG_PORT: '0' }, 'GRAYLOG_PORT must be a positive integer'],
    [{ LOG_GELF_ENABLED: 'true', GRAYLOG_HOST: 'g', LOG_GELF_LEVEL: 'verbose' }, 'LOG_GELF_LEVEL must be one of'],
    [{ LOG_GELF_ENABLED: 'true', GRAYLOG_HOST: 'g', LOG_LEVEL: 'silent' }, 'LOG_LEVEL (the default of LOG_GELF_LEVEL) must be one of'],
  ])('refuses %j', (env, expected) => {
    expect(problemsOf(env).join('\n')).toContain(expected);
  });
});
