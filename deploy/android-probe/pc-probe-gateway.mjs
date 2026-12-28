#!/usr/bin/env node
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

function parseArguments(argv) {
  const options = {
    host: '127.0.0.1',
    port: 18081,
    upstream: 'http://127.0.0.1:18080/healthz/ready',
    timeoutMs: 3000,
    allowRemote: [],
    statusFile: '',
  };
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index];
    const value = argv[index + 1];
    if (value === undefined) {
      throw new Error(`missing value for ${key}`);
    }
    if (key === '--host') options.host = value;
    else if (key === '--port') options.port = Number(value);
    else if (key === '--upstream') options.upstream = value;
    else if (key === '--timeout-ms') options.timeoutMs = Number(value);
    else if (key === '--allow-remote') options.allowRemote = value.split(',').filter(Boolean);
    else if (key === '--status-file') options.statusFile = value;
    else throw new Error(`unknown argument: ${key}`);
  }
  if (!Number.isInteger(options.port) || options.port < 1 || options.port > 65535) {
    throw new Error('port must be an integer between 1 and 65535');
  }
  if (!Number.isInteger(options.timeoutMs) || options.timeoutMs < 100 || options.timeoutMs > 30000) {
    throw new Error('timeout-ms must be between 100 and 30000');
  }
  const upstream = new URL(options.upstream);
  if (
    upstream.protocol !== 'http:' ||
    !['127.0.0.1', 'localhost'].includes(upstream.hostname) ||
    upstream.pathname !== '/healthz/ready' ||
    upstream.username ||
    upstream.password ||
    upstream.search ||
    upstream.hash
  ) {
    throw new Error('upstream must be the loopback /healthz/ready endpoint');
  }
  return { ...options, upstream };
}

function sendMinimal(response, statusCode, ready) {
  const body = JSON.stringify({ status: ready ? 'ready' : 'not_ready' }) + '\n';
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  response.end(body);
}

const options = parseArguments(process.argv.slice(2));

function normalizeRemote(address) {
  return String(address ?? '').replace(/^::ffff:/, '');
}

function writeStatus(request, statusCode) {
  if (!options.statusFile) return;
  const temporary = `${options.statusFile}.tmp.${process.pid}`;
  const payload = {
    last_request_at: new Date().toISOString(),
    remote_address: normalizeRemote(request.socket.remoteAddress),
    http_status: statusCode,
  };
  fs.mkdirSync(path.dirname(options.statusFile), { recursive: true });
  fs.writeFileSync(temporary, JSON.stringify(payload) + '\n', { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, options.statusFile);
}

const server = http.createServer((request, response) => {
  const remoteAddress = normalizeRemote(request.socket.remoteAddress);
  if (options.allowRemote.length > 0 && !options.allowRemote.includes(remoteAddress)) {
    response.writeHead(403, { 'content-type': 'application/json; charset=utf-8' });
    response.end('{"error":"forbidden"}\n');
    return;
  }
  const requestUrl = new URL(request.url ?? '/', 'http://phone-probe.invalid');
  if (request.method !== 'GET') {
    response.writeHead(405, { allow: 'GET', 'content-type': 'application/json; charset=utf-8' });
    response.end('{"error":"method_not_allowed"}\n');
    return;
  }
  if (requestUrl.pathname !== '/healthz/ready' || requestUrl.search) {
    response.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
    response.end('{"error":"not_found"}\n');
    return;
  }

  const upstreamRequest = http.request(
    {
      hostname: options.upstream.hostname,
      port: Number(options.upstream.port || 80),
      path: options.upstream.pathname,
      method: 'GET',
      headers: { accept: 'application/json' },
    },
    (upstreamResponse) => {
      upstreamResponse.resume();
      const ready = upstreamResponse.statusCode === 200;
      writeStatus(request, upstreamResponse.statusCode ?? 503);
      sendMinimal(response, ready ? 200 : 503, ready);
    },
  );
  upstreamRequest.setTimeout(options.timeoutMs, () => {
    upstreamRequest.destroy(new Error('upstream timeout'));
  });
  upstreamRequest.on('error', () => {
    writeStatus(request, 503);
    if (!response.headersSent) {
      sendMinimal(response, 503, false);
    } else {
      response.destroy();
    }
  });
  upstreamRequest.end();
});

server.keepAliveTimeout = 5000;
server.headersTimeout = 5000;
server.requestTimeout = 5000;
server.listen(options.port, options.host, () => {
  process.stdout.write(
    `highwall phone probe listening on http://${options.host}:${options.port}/healthz/ready\n`,
  );
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 3000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
