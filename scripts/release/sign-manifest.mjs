#!/usr/bin/env node
/**
 * BeeX DeskNest Release Manifest Ed25519 Signer (Zero Dependencies, Node.js >= 20)
 *
 * Commands:
 *   node scripts/release/sign-manifest.mjs keygen [--out-dir <dir>]
 *   node scripts/release/sign-manifest.mjs sign <manifest.json> [--out <manifest.json.sig>] [--key-file <path>]
 *   node scripts/release/sign-manifest.mjs verify <manifest.json> <manifest.json.sig> --pubkey <base64>
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Fixed ASN.1 DER headers for raw 32-byte Ed25519 keys (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/**
 * Generates a fresh Ed25519 keypair.
 * @returns {{ publicKeyBase64: string, privateKeyPem: string, privateKeyPkcs8Base64: string }}
 */
export function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const pkcs8Der = privateKey.export({ type: "pkcs8", format: "der" });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  return {
    publicKeyBase64: rawPub.toString("base64"),
    privateKeyPem,
    privateKeyPkcs8Base64: pkcs8Der.toString("base64"),
  };
}

/**
 * Parses an Ed25519 private key from PEM, Base64 PKCS#8 DER, or raw 32-byte seed (Base64/Hex).
 * @param {string} rawInput
 * @returns {crypto.KeyObject}
 */
export function loadPrivateKey(rawInput) {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Empty Ed25519 private key.");
  }

  // 1. Standard PEM (with real newlines or escaped \n)
  if (trimmed.includes("BEGIN PRIVATE KEY")) {
    const normalized = trimmed.replace(/\\n/g, "\n");
    return crypto.createPrivateKey({ key: normalized, format: "pem" });
  }

  // 2. Hex 32-byte raw seed
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const seed = Buffer.from(trimmed, "hex");
    return crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
      format: "der",
      type: "pkcs8",
    });
  }

  // 3. Base64 PKCS#8 DER or Base64 32-byte raw seed
  const derOrSeed = Buffer.from(trimmed.replace(/\s+/g, ""), "base64");
  if (derOrSeed.length === 32) {
    return crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, derOrSeed]),
      format: "der",
      type: "pkcs8",
    });
  }
  return crypto.createPrivateKey({
    key: derOrSeed,
    format: "der",
    type: "pkcs8",
  });
}

/**
 * Loads a raw 32-byte Base64 Ed25519 public key (or SPKI PEM).
 * @param {string} rawInput
 * @returns {crypto.KeyObject}
 */
export function loadPublicKey(rawInput) {
  const trimmed = rawInput.trim();
  if (trimmed.includes("BEGIN PUBLIC KEY")) {
    return crypto.createPublicKey({ key: trimmed.replace(/\\n/g, "\n"), format: "pem" });
  }
  const bytes = Buffer.from(trimmed.replace(/\s+/g, ""), "base64");
  if (bytes.length === 32) {
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, bytes]),
      format: "der",
      type: "spki",
    });
  }
  if (bytes.length === 44 && bytes.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    return crypto.createPublicKey({ key: bytes, format: "der", type: "spki" });
  }
  throw new Error(`Invalid Ed25519 public key length: expected 32 raw bytes, got ${bytes.length}`);
}

/**
 * Signs exact raw bytes and returns Base64-encoded 64-byte Ed25519 signature.
 * @param {Buffer} data
 * @param {string} privateKeyInput
 * @returns {string}
 */
export function signBytes(data, privateKeyInput) {
  const keyObj = loadPrivateKey(privateKeyInput);
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected ed25519 private key, got ${keyObj.asymmetricKeyType}`);
  }
  const sig = crypto.sign(null, data, keyObj);
  return sig.toString("base64");
}

/**
 * Verifies a Base64 Ed25519 signature over exact raw bytes.
 * @param {Buffer} data
 * @param {string} signatureBase64
 * @param {string} publicKeyBase64
 * @returns {boolean}
 */
export function verifyBytes(data, signatureBase64, publicKeyBase64) {
  const keyObj = loadPublicKey(publicKeyBase64);
  const sig = Buffer.from(signatureBase64.trim(), "base64");
  if (sig.length !== 64) {
    return false;
  }
  return crypto.verify(null, data, keyObj, sig);
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function runCli() {
  const { positional, flags } = parseFlags(process.argv.slice(2));
  const cmd = positional[0];

  if (cmd === "keygen") {
    const pair = generateKeyPair();
    if (typeof flags["out-dir"] === "string") {
      const outDir = path.resolve(flags["out-dir"]);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, "beex-manifest-ed25519.key"), pair.privateKeyPem, {
        mode: 0o600,
      });
      fs.writeFileSync(
        path.join(outDir, "beex-manifest-ed25519.pub.b64"),
        `${pair.publicKeyBase64}\n`,
        "utf8"
      );
      console.log(`Saved keypair into: ${outDir}`);
      console.log("IMPORTANT: NEVER commit beex-manifest-ed25519.key to Git!");
    }
    console.log("\n=== 1) Public Key -> put into rust/crates/beex-app/src/updater.rs (or env BEEX_OSS_PUBLIC_KEY) ===");
    console.log(pair.publicKeyBase64);
    console.log("\n=== 2) Private Key (single-line Base64 PKCS#8) -> GitHub Secret BEEX_MANIFEST_SIGNING_PRIVATE_KEY ===");
    console.log(pair.privateKeyPkcs8Base64);
    console.log("\n=== 3) Private Key (PEM format, also accepted) ===");
    console.log(pair.privateKeyPem.trim());
    return;
  }

  if (cmd === "sign") {
    const manifestPath = positional[1];
    if (!manifestPath) {
      throw new Error("Usage: sign-manifest.mjs sign <manifest.json> [--out <sig>] [--key-file <path>]");
    }
    const rawKey =
      typeof flags["key-file"] === "string"
        ? fs.readFileSync(flags["key-file"], "utf8")
        : process.env.BEEX_MANIFEST_SIGNING_PRIVATE_KEY || "";
    if (!rawKey.trim()) {
      throw new Error(
        "Missing signing key: pass --key-file <path> or set env BEEX_MANIFEST_SIGNING_PRIVATE_KEY"
      );
    }
    const data = fs.readFileSync(manifestPath);
    const sigB64 = signBytes(data, rawKey);
    const outPath = typeof flags.out === "string" ? flags.out : `${manifestPath}.sig`;
    fs.writeFileSync(outPath, `${sigB64}\n`, "utf8");
    console.log(`Signed ${manifestPath} -> ${outPath}`);
    return;
  }

  if (cmd === "verify") {
    const manifestPath = positional[1];
    const sigPath = positional[2];
    const pubKey = typeof flags.pubkey === "string" ? flags.pubkey : process.env.BEEX_OSS_PUBLIC_KEY || "";
    if (!manifestPath || !sigPath || !pubKey) {
      throw new Error(
        "Usage: sign-manifest.mjs verify <manifest.json> <manifest.json.sig> --pubkey <base64>"
      );
    }
    const data = fs.readFileSync(manifestPath);
    const sigB64 = fs.readFileSync(sigPath, "utf8").trim();
    const ok = verifyBytes(data, sigB64, pubKey);
    if (!ok) {
      console.error("INVALID Ed25519 signature!");
      process.exit(1);
    }
    console.log("OK: Ed25519 signature verified.");
    return;
  }

  console.error(
    "Usage:\n" +
      "  node scripts/release/sign-manifest.mjs keygen [--out-dir <dir>]\n" +
      "  node scripts/release/sign-manifest.mjs sign <manifest.json> [--out <sig>] [--key-file <path>]\n" +
      "  node scripts/release/sign-manifest.mjs verify <manifest.json> <manifest.json.sig> --pubkey <base64>"
  );
  process.exit(2);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    runCli();
  } catch (err) {
    console.error(`[sign-manifest] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
