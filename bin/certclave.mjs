#!/usr/bin/env node
/**
 * Executable CLI entrypoint for @revclamp/certclave-cli (MIT).
 * Thin wrapper delegating all parsing and formatting to lib/cli_engine.mjs.
 */
import { MAX_INPUT_BYTES } from '../lib/x509_der_parser.mjs';
import { runCli } from '../lib/cli_engine.mjs';

async function readBoundedStdin(maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      return { exceeded: true, bytes: null };
    }
    chunks.push(buf);
  }
  const merged = Buffer.concat(chunks, total);
  return { exceeded: false, bytes: new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength) };
}

async function main() {
  const argv = process.argv.slice(2);
  let stdinBytes = null;

  if (argv.includes('-')) {
    const stdinRes = await readBoundedStdin(MAX_INPUT_BYTES);
    if (stdinRes.exceeded) {
      process.stderr.write(
        `Error: Stdin input exceeds maximum safe size (${MAX_INPUT_BYTES} bytes).\n`
      );
      process.exitCode = 2;
      return;
    }
    stdinBytes = stdinRes.bytes;
  }

  const res = await runCli(argv, { stdinBytes });
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exitCode = res.exitCode;
}

main().catch((err) => {
  process.stderr.write(`Error: ${err?.message || String(err)}\n`);
  process.exitCode = 2;
});
