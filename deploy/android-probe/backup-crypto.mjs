#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const MAGIC = Buffer.from('HWBKUP01', 'ascii');
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.length + SALT_BYTES + IV_BYTES;
const MAX_FILE_BYTES = 512 * 1024 * 1024;

async function readPassphrase() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const passphrase = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  if (passphrase.length < 12) {
    throw new Error('passphrase must contain at least 12 characters');
  }
  return passphrase;
}

function deriveKey(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, 32, {
    N: 32768,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  });
}

function validatePaths(input, output) {
  const inputPath = fs.realpathSync(input);
  const outputPath = path.resolve(output);
  if (fs.existsSync(outputPath)) throw new Error('output file already exists');
  const outputParent = fs.realpathSync(path.dirname(outputPath));
  if (!fs.statSync(outputParent).isDirectory()) throw new Error('output parent is not a directory');
  if (inputPath === outputPath) throw new Error('input and output must differ');
  const stats = fs.statSync(inputPath);
  if (!stats.isFile() || stats.size < 1 || stats.size > MAX_FILE_BYTES) {
    throw new Error('input must be a non-empty file within the size limit');
  }
  return { inputPath, outputPath, size: stats.size };
}

function removePartialOutput(fd, outputPath) {
  try {
    fs.closeSync(fd);
  } catch {
  }
  try {
    fs.unlinkSync(outputPath);
  } catch {
  }
}

async function encryptFile(input, output, passphrase) {
  const { inputPath, outputPath, size } = validatePaths(input, output);
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(passphrase, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
  const fd = fs.openSync(outputPath, 'wx', 0o600);
  try {
    fs.writeSync(fd, Buffer.concat([MAGIC, salt, iv]));
    const sink = fs.createWriteStream(null, { fd, autoClose: false });
    await pipeline(fs.createReadStream(inputPath), cipher, sink);
    fs.writeSync(fd, cipher.getAuthTag());
    fs.fsyncSync(fd);
  } catch (error) {
    removePartialOutput(fd, outputPath);
    throw error;
  }
  fs.closeSync(fd);
  return size + HEADER_BYTES + TAG_BYTES;
}

async function decryptFile(input, output, passphrase) {
  const { inputPath, outputPath, size } = validatePaths(input, output);
  if (size < HEADER_BYTES + TAG_BYTES + 1) throw new Error('encrypted file is truncated');
  const fd = fs.openSync(inputPath, 'r');
  const header = Buffer.alloc(HEADER_BYTES);
  const tag = Buffer.alloc(TAG_BYTES);
  let magic;
  let salt;
  let iv;
  try {
    fs.readSync(fd, header, 0, HEADER_BYTES, 0);
    fs.readSync(fd, tag, 0, TAG_BYTES, size - TAG_BYTES);
    magic = header.subarray(0, MAGIC.length);
    salt = header.subarray(MAGIC.length, MAGIC.length + SALT_BYTES);
    iv = header.subarray(MAGIC.length + SALT_BYTES, HEADER_BYTES);
  } finally {
    fs.closeSync(fd);
  }
  if (!crypto.timingSafeEqual(magic, MAGIC)) throw new Error('unsupported encrypted backup format');

  const key = deriveKey(passphrase, salt);
  function createDecipher() {
    const result = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    result.setAuthTag(tag);
    return result;
  }

  await pipeline(
    fs.createReadStream(inputPath, { start: HEADER_BYTES, end: size - TAG_BYTES - 1 }),
    createDecipher(),
    new Writable({
      write(_chunk, _encoding, callback) {
        callback();
      },
    }),
  );

  const outputFd = fs.openSync(outputPath, 'wx', 0o600);
  try {
    const sink = fs.createWriteStream(null, { fd: outputFd, autoClose: false });
    await pipeline(
      fs.createReadStream(inputPath, { start: HEADER_BYTES, end: size - TAG_BYTES - 1 }),
      createDecipher(),
      sink,
    );
    fs.fsyncSync(outputFd);
  } catch (error) {
    removePartialOutput(outputFd, outputPath);
    throw error;
  }
  fs.closeSync(outputFd);
  return size - HEADER_BYTES - TAG_BYTES;
}

const [mode, input, output] = process.argv.slice(2);
if (!['encrypt', 'decrypt'].includes(mode) || !input || !output) {
  process.stderr.write('usage: backup-crypto.mjs encrypt|decrypt INPUT OUTPUT\n');
  process.exit(2);
}

try {
  const passphrase = await readPassphrase();
  const bytes =
    mode === 'encrypt'
      ? await encryptFile(input, output, passphrase)
      : await decryptFile(input, output, passphrase);
  process.stdout.write(`bytes=${bytes}\n`);
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exit(1);
}
