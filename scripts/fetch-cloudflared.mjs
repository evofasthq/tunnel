#!/usr/bin/env node
/**
 * Fetch the pinned cloudflared binary for a target platform and verify its
 * SHA-256 before writing it into resources/.
 *
 * Usage:
 *   node scripts/fetch-cloudflared.mjs [target]
 *
 * Targets: windows-x64, darwin-x64, darwin-arm64, linux-x64, linux-arm64.
 * The version is pinned with the app (architecture.md: "Versi di-pin bersama
 * aplikasi. Tidak auto-update."). Re-pin quarterly or on a relevant CVE.
 */
import { createHash } from "node:crypto";
import { chmod, mkdir, writeFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";

const VERSION = "2026.12.2";
const BASE = `https://github.com/cloudflare/cloudflared/releases/download/${VERSION}`;

// target -> { asset, out, sha256, archive? }
// sha256 values are computed from the official release assets and pinned here.
const TARGETS = {
  "windows-x64": {
    asset: "cloudflared-windows-amd64.exe",
    out: "resources/cloudflared.exe",
    sha256: "6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264",
  },
  "darwin-x64": {
    asset: "cloudflared-darwin-amd64.tgz",
    out: "resources/cloudflared",
    sha256: "f64432dc7b116f78f70853900cc2bb2fd8bc2d9b38acd704b23dcdce2cacfa97",
    archive: "tgz",
  },
  "darwin-arm64": {
    asset: "cloudflared-darwin-arm64.tgz",
    out: "resources/cloudflared",
    sha256: "9a01239dc2fbdb1af4b7ea7230db612069ae2e6a2ca4466ee70e18b04b7156e3",
    archive: "tgz",
  },
  "linux-x64": {
    asset: "cloudflared-linux-amd64",
    out: "resources/cloudflared",
    sha256: "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
  },
  "linux-arm64": {
    asset: "cloudflared-linux-arm64",
    out: "resources/cloudflared",
    sha256: "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
  },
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
  process.stdout.write(`Verified SHA-256 ${hash}.\n`);

  await mkdir("resources", { recursive: true });
  if (entry.archive === "tgz") {
    const tmp = "resources/.cloudflared-download.tgz";
    await writeFile(tmp, buf);
    try {
      execFileSync("tar", ["-xzf", tmp, "-C", "resources", "cloudflared"]);
    } finally {
      rmSync(tmp, { force: true });
    }
    const dest = "resources/cloudflared";
    await chmod(dest, 0o755);
    const bytes = readFileSync(dest);
    process.stdout.write(`Wrote ${dest} (${bytes.length} bytes).\n`);
  } else {
    const dest = entry.out;
    await writeFile(dest, buf);
    if (!dest.endsWith(".exe")) {
      await chmod(dest, 0o755);
    }
    process.stdout.write(`Wrote ${dest} (${buf.length} bytes).\n`);
  }
}

main().catch((err) => {
  process.stderr.write(`fetch-cloudflared: ${err.message}\n`);
  process.exit(1);
});
