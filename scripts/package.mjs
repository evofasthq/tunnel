#!/usr/bin/env node
/**
 * Packages Evofast Tunnel for one desktop target and adds the two sidecar
 * binaries NSH does not know about:
 *   - the bundled cloudflared engine (resources/cloudflared[.exe])
 *   - the MCP stdio bridge (evofast-tunnel-mcp[.exe])
 *
 * Usage:
 *   node scripts/package.mjs [windows|linux|macos]
 *
 * Output goes to .nsh/out-pkg/:
 *   Windows: tunnel/ + tunnel.zip + tunnel-setup.exe (when Inno Setup is installed)
 *   Linux:   tunnel/ + tunnel.tar.gz
 *   macOS:   tunnel.app/ + tunnel.zip (ad-hoc signed when codesign is present)
 *
 * The script never signs with a paid certificate (zero-budget policy): Windows
 * stays unsigned, macOS is ad-hoc signed without notarization, Linux is plain.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const OUT = join(ROOT, ".nsh", "out-pkg");

function run(command, args, options = {}) {
  process.stdout.write(`$ ${command} ${args.join(" ")}\n`);
  const result = spawnSync(command, args, {
    stdio: "inherit",
    cwd: ROOT,
    ...options,
  });
  if (result.error) {
    throw new Error(`${command} failed: ${result.error.message}`);
  }
  if (result.status !== 0) {
    throw new Error(`${command} exited with ${result.status}`);
  }
}

function runQuiet(command, args) {
  return spawnSync(command, args, { cwd: ROOT, encoding: "utf8" });
}

function resolveTarget() {
  const arg = process.argv[2];
  if (arg) return arg;
  const key = `${process.platform}-${process.arch}`;
  const map = {
    "win32-x64": "windows",
    "linux-x64": "linux",
    "linux-arm64": "linux",
    "darwin-x64": "macos",
    "darwin-arm64": "macos",
  };
  const target = map[key];
  if (!target) throw new Error(`Unsupported platform "${key}". Pass a target explicitly.`);
  return target;
}

function cloudflaredTarget(target) {
  const arch = process.arch === "arm64" ? "arm64" : "x64";
  if (target === "windows") return "windows-x64";
  if (target === "macos") return `darwin-${arch}`;
  return `linux-${arch}`;
}

function engineName(target) {
  return target === "windows" ? "cloudflared.exe" : "cloudflared";
}

function bridgeName(target) {
  return target === "windows" ? "evofast-tunnel-mcp.exe" : "evofast-tunnel-mcp";
}

function find7z() {
  const candidates = [
    "C:/Program Files/7-Zip/7z.exe",
    "C:/Program Files (x86)/7-Zip/7z.exe",
    "/usr/bin/7z",
    "/usr/local/bin/7z",
  ];
  const fromPath = runQuiet("where", ["7z.exe"]);
  if (fromPath.status === 0) {
    candidates.unshift(fromPath.stdout.split(/\r?\n/)[0].trim());
  }
  const which = runQuiet("which", ["7z"]);
  if (which.status === 0) {
    candidates.unshift(which.stdout.trim());
  }
  return candidates.find((p) => p && existsSync(p)) ?? null;
}

function zipDirectory(target, args) {
  if (target === "windows") {
    const sevenZip = find7z();
    if (sevenZip) {
      run(sevenZip, args, { cwd: OUT });
    } else {
      // PowerShell's Compress-Archive ships with Windows 10+.
      run("powershell", [
        "-NoProfile",
        "-Command",
        "Compress-Archive -Path tunnel -DestinationPath tunnel.zip -Force",
      ], { cwd: OUT });
    }
  } else {
    run("zip", args, { cwd: OUT });
  }
}

function findInnoSetup() {
  const candidates = [
    "C:/Program Files (x86)/Inno Setup 6/ISCC.exe",
    "C:/Program Files/Inno Setup 6/ISCC.exe",
    join(process.env.LOCALAPPDATA ?? "", "Programs", "Inno Setup 6", "ISCC.exe"),
  ];
  const fromPath = runQuiet("where", ["ISCC.exe"]);
  if (fromPath.status === 0) {
    candidates.unshift(fromPath.stdout.split(/\r?\n/)[0].trim());
  }
  return candidates.find((p) => p && existsSync(p)) ?? null;
}

/** Finds the packaged app directory that holds the runner executable. */
function findAppDir(target) {
  const names =
    target === "windows"
      ? ["tunnel.exe"]
      : target === "macos"
        ? ["tunnel"]
        : ["tunnel", "evofast-tunnel"];
  const stack = [OUT];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "nsh") continue;
        stack.push(full);
      } else if (names.includes(entry.name) && statSync(full).isFile()) {
        return dir;
      }
    }
  }
  throw new Error(`Packaged app directory not found under ${OUT}`);
}

function addToPathVar(name, dir) {
  const current = process.env[name] ?? "";
  if (current.split(":").includes(dir)) return current;
  return current ? `${dir}:${current}` : dir;
}

function sha256(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

function writeChecksums() {
  const lines = [];
  for (const entry of readdirSync(OUT)) {
    const full = join(OUT, entry);
    if (!statSync(full).isFile()) continue;
    if (entry.endsWith(".iss") || entry === "SHA256SUMS.txt") continue;
    lines.push(`${sha256(full)}  ${entry}`);
  }
  lines.sort();
  writeFileSync(join(OUT, "SHA256SUMS.txt"), `${lines.join("\n")}\n`);
  process.stdout.write(`Wrote ${join(OUT, "SHA256SUMS.txt")}\n`);
}

function main() {
  const target = resolveTarget();
  const cfTarget = cloudflaredTarget(target);
  const engine = engineName(target);
  const bridge = bridgeName(target);

  mkdirSync(OUT, { recursive: true });

  // 1. Pinned cloudflared for this target.
  const enginePath = join(ROOT, "resources", engine);
  if (!existsSync(enginePath)) {
    run("node", ["scripts/fetch-cloudflared.mjs", cfTarget]);
  } else {
    process.stdout.write(`Using existing ${enginePath}\n`);
  }

  // 2. The MCP bridge release binary.
  run("cargo", ["build", "--release", "--manifest-path", "crates/mcp-bridge/Cargo.toml"]);
  const bridgePath = join(ROOT, "crates", "mcp-bridge", "target", "release", bridge);
  if (!existsSync(bridgePath)) {
    throw new Error(`bridge binary not found at ${bridgePath}`);
  }

  // 3. NSH package for the app itself.
  run("nsh", ["package", "--target", target, "-o", OUT]);

  // 4. Put both sidecars next to the runner executable. The Rust core and the
  //    UI look for them in the executable's directory, and on macOS the
  //    ad-hoc signature is refreshed afterwards so Gatekeeper still sees a
  //    valid (if untrusted) signature.
  const appDir = findAppDir(target);
  // The pristine engine ships in resources/ and the release core seeds a
  // working copy in the user data directory from it. That keeps the shipped
  // asset untouched and makes `Restore bundled engine` meaningful.
  const resourcesDir = join(appDir, "resources");
  mkdirSync(resourcesDir, { recursive: true });
  cpSync(enginePath, join(resourcesDir, engine));
  if (target !== "windows") chmodSync(join(resourcesDir, engine), 0o755);
  cpSync(bridgePath, join(appDir, bridge));
  if (target !== "windows") chmodSync(join(appDir, bridge), 0o755);
  process.stdout.write(`Added ${engine} to ${resourcesDir} and ${bridge} to ${appDir}\n`);

  // 5. Rebuild the archives from the directory so they contain the sidecars.
  if (target === "windows") {
    rmSync(join(OUT, "tunnel.zip"), { force: true });
    zipDirectory(target, ["a", "-tzip", "-mx=7", join(OUT, "tunnel.zip"), "tunnel"]);
    // `nsh package` compiled the installer before the sidecars existed, so
    // compile it again now that the app directory is complete.
    const iscc = findInnoSetup();
    const iss = join(OUT, "tunnel.iss");
    if (iscc && existsSync(iss)) {
      // /O writes the installer directly into OUT instead of OUT/Output.
      run(iscc, [`/O${OUT}`, iss], { cwd: OUT });
    } else {
      process.stdout.write(
        "warn Inno Setup 6 (ISCC.exe) not found; wrote tunnel.iss but not tunnel-setup.exe\n",
      );
    }
  } else if (target === "linux") {
    rmSync(join(OUT, "tunnel.tar.gz"), { force: true });
    run("tar", ["-czf", "tunnel.tar.gz", "tunnel"], { cwd: OUT });
  } else if (target === "macos") {
    // Ad-hoc sign the bundle (free, no Developer ID): the policy asks for
    // ad-hoc signed, unnotarized macOS builds as beta.
    const appBundle = join(OUT, "tunnel.app");
    if (existsSync(appBundle)) {
      run("codesign", ["--force", "--deep", "--sign", "-", appBundle]);
    }
    rmSync(join(OUT, "tunnel.zip"), { force: true });
    run("zip", ["-r", "-y", "tunnel.zip", "tunnel.app"], { cwd: OUT });
  }

  // 6. Checksums for the release page.
  writeChecksums();
  process.stdout.write("Packaging complete.\n");
}

try {
  main();
} catch (error) {
  process.stderr.write(`package: ${error.message}\n`);
  process.exit(1);
}
