// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';

export interface SyslogCollector {
  readonly port: number;
  readonly messages: string[];
  waitForCount(n: number, timeoutMs?: number): Promise<string[]>;
  close(): Promise<void>;
}

export interface OtlpHttpCollector {
  readonly url: string;
  readonly batches: Record<string, unknown>[];
  readonly headersSeen: Record<string, string | string[] | undefined>[];
  close(): Promise<void>;
}

export interface SlowTlsServer {
  readonly host: string;
  readonly port: number;
  readonly caCertPem: string;
  readonly fingerprintSha256: string;
  close(): Promise<void>;
}

function createWaiter(messages: string[], listeners: Set<() => void>) {
  return (n: number, timeoutMs = 3000): Promise<string[]> => {
    if (messages.length >= n) {
      return Promise.resolve([...messages]);
    }
    return new Promise<string[]>((resolve, reject) => {
      const timer = setTimeout(() => {
        listeners.delete(onMessage);
        reject(new Error(`Timed out waiting for ${n} syslog messages (got ${messages.length})`));
      }, timeoutMs);
      const onMessage = (): void => {
        if (messages.length >= n) {
          clearTimeout(timer);
          listeners.delete(onMessage);
          resolve([...messages]);
        }
      };
      listeners.add(onMessage);
    });
  };
}

export async function startUdpSyslogCollector(): Promise<SyslogCollector> {
  const socket = dgram.createSocket('udp4');
  const messages: string[] = [];
  const listeners = new Set<() => void>();

  socket.on('message', (msg: Buffer) => {
    messages.push(msg.toString('utf8').replace(/\r?\n$/, ''));
    for (const notify of listeners) {
      notify();
    }
  });

  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, '127.0.0.1', () => resolve());
  });

  const addr = socket.address();
  return {
    port: addr.port,
    messages,
    waitForCount: createWaiter(messages, listeners),
    close: () =>
      new Promise<void>((resolve) => {
        socket.close(() => resolve());
      }),
  };
}

export async function startTcpSyslogCollector(): Promise<SyslogCollector> {
  const messages: string[] = [];
  const listeners = new Set<() => void>();
  const openSockets = new Set<net.Socket>();

  const pushLines = (chunk: string, state: { buf: string }): void => {
    state.buf += chunk;
    let newlineIdx = state.buf.indexOf('\n');
    while (newlineIdx !== -1) {
      const line = state.buf.slice(0, newlineIdx).replace(/\r$/, '');
      state.buf = state.buf.slice(newlineIdx + 1);
      if (line.length > 0) {
        messages.push(line);
        for (const notify of listeners) {
          notify();
        }
      }
      newlineIdx = state.buf.indexOf('\n');
    }
  };

  const server = net.createServer((sock) => {
    openSockets.add(sock);
    const state = { buf: '' };
    sock.on('data', (data: Buffer) => pushLines(data.toString('utf8'), state));
    sock.on('end', () => {
      const remainder = state.buf.trim();
      if (remainder.length > 0) {
        messages.push(remainder);
        for (const notify of listeners) {
          notify();
        }
      }
    });
    sock.on('close', () => openSockets.delete(sock));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    messages,
    waitForCount: createWaiter(messages, listeners),
    close: () =>
      new Promise<void>((resolve) => {
        for (const sock of openSockets) {
          sock.destroy();
        }
        server.close(() => resolve());
      }),
  };
}

export async function startOtlpHttpCollector(
  opts: { readonly delayMs?: number; readonly statusCode?: number } = {}
): Promise<OtlpHttpCollector> {
  const delayMs = opts.delayMs ?? 0;
  const statusCode = opts.statusCode ?? 200;
  const batches: Record<string, unknown>[] = [];
  const headersSeen: Record<string, string | string[] | undefined>[] = [];
  const activeTimers = new Set<NodeJS.Timeout>();
  const activeSockets = new Set<{ destroy(): void }>();

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      headersSeen.push({ ...req.headers });
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        batches.push(parsed);
      } catch {
        batches.push({ raw });
      }
      const finish = (): void => {
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(statusCode, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ partialSuccess: {} }));
        }
      };
      if (delayMs > 0) {
        const timer = setTimeout(() => {
          activeTimers.delete(timer);
          finish();
        }, delayMs);
        activeTimers.add(timer);
      } else {
        finish();
      }
    });
  });

  server.on('connection', (sock) => {
    activeSockets.add(sock);
    sock.on('close', () => activeSockets.delete(sock));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as net.AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}/v1/traces`,
    batches,
    headersSeen,
    close: () =>
      new Promise<void>((resolve) => {
        for (const t of activeTimers) {
          clearTimeout(t);
        }
        for (const s of activeSockets) {
          s.destroy();
        }
        server.close(() => resolve());
      }),
  };
}

function generateLoopbackTlsCert(): {
  readonly dir: string;
  readonly certPem: string;
  readonly keyPem: string;
  readonly fingerprintSha256: string;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-slow-tls-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1,DNS:localhost',
    ],
    { stdio: 'ignore' }
  );
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  const fingerprintSha256 = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return { dir, certPem, keyPem, fingerprintSha256 };
}

export async function startSlowTlsServer(opts: {
  readonly hangPhase: 'headers' | 'body_midstream';
  readonly delayMs: number;
}): Promise<SlowTlsServer> {
  const cert = generateLoopbackTlsCert();
  const activeTimers = new Set<NodeJS.Timeout>();
  const activeSockets = new Set<{ destroy(): void }>();

  const server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (_req, res) => {
    const body = JSON.stringify({ name: 'slow-tls-router' });
    if (opts.hangPhase === 'headers') {
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(body);
        }
      }, opts.delayMs);
      activeTimers.add(timer);
      return;
    }
    const splitAt = Math.max(1, Math.floor(body.length / 2));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write(body.slice(0, splitAt));
    const timer = setTimeout(() => {
      activeTimers.delete(timer);
      if (!res.writableEnded && !res.destroyed) {
        res.end(body.slice(splitAt));
      }
    }, opts.delayMs);
    activeTimers.add(timer);
  });

  server.on('connection', (sock) => {
    activeSockets.add(sock);
    sock.on('close', () => activeSockets.delete(sock));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as net.AddressInfo;
  return {
    host: '127.0.0.1',
    port: addr.port,
    caCertPem: cert.certPem,
    fingerprintSha256: cert.fingerprintSha256,
    close: () =>
      new Promise<void>((resolve) => {
        for (const t of activeTimers) {
          clearTimeout(t);
        }
        for (const s of activeSockets) {
          s.destroy();
        }
        server.close(() => {
          if (fs.existsSync(cert.dir)) {
            fs.rmSync(cert.dir, { recursive: true, force: true });
          }
          resolve();
        });
      }),
  };
}
