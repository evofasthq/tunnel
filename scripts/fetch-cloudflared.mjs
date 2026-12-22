#!/usr/bin/env node
/**
 * Fetch the pinned cloudflared binary for a target platform and verify its
 * SHA-256 before writing it into resources/.
 *
 * Usage:
 *   node scripts/fetch-cloudflared.mjs [target]
 *
 * Targets: windows-x64 (pinned). Other platforms follow the same shape; pin
 * their checksums here once downloaded from the official release.
 *
 * The version is pinned with the app (architecture.md: "Versi di-pin bersama
 * aplikasi. Tidak auto-update."). Re-pin quarterly or on a relevant CVE.
 */
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";

const VERSION = "2026.12.2";
const BASE = `https://github.com/cloudflare/cloudflared/releases/download/${VERSION}`;

// target -> { asset, out, sha256 }
// sha256 values are computed from the official release asset and pinned here.
const TARGETS = {
  "windows-x64": {
    asset: "cloudflared-windows-amd64.exe",
    out: "cloudflared.exe",
    sha256: "6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264",
  },
  // darwin-x64, darwin-arm64, linux-x64, linux-arm64:
  // download each asset, compute its SHA-256, and add the entry here.
};

const PLATFORM_MAP = {
  "win32-x64": "windows-x64",
  "darwin-x64": "darwin-x64",
  "darwin-arm64": "darwin-arm64",
  "linux-x64": "linux-x64",
  "linux-arm64": "linux-arm64",
};

function resolveTarget() {
  const arg = process.argv[2];
  if (arg) return arg;
  const key = `${process.platform}-${process.arch}`;
  const target = PLATFORM_MAP[key];
  if (!target) {
    throw new Error(`Unsupported platform "${key}". Pass a target explicitly.`);
  }
  return target;
}

async function main() {
  const target = resolveTarget();
  const entry = TARGETS[target];
  if (!entry) {
    throw new Error(
      `Target "${target}" is not pinned yet. Download ${VERSION} for it and add its SHA-256 to TARGETS.`,
    );
  }

  const url = `${BASE}/${entry.asset}`;
  const dest = `resources/${entry.out}`;

  process.stdout.write(`Downloading ${entry.asset} (${VERSION})...\n`);
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Download failed: ${res.status} ${res.statusText}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());

  const hash = createHash("sha256").update(buf).digest("hex");
  if (hash !== entry.sha256) {
    throw new Error(
      `Checksum mismatch for ${target}:\n  expected ${entry.sha256}\n  got      ${hash}`,
    );
  }

  await mkdir("resources", { recursive: true });
  await writeFile(dest, buf);
  process.stdout.write(`Verified SHA-256 ${hash}.\nWrote ${dest} (${buf.length} bytes).\n`);
}

main().catch((err) => {
  process.stderr.write(`fetch-cloudflared: ${err.message}\n`);
  process.exit(1);
});
