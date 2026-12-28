#!/usr/bin/env node
/**
 * BeeX DeskNest -> Aliyun OSS Release Syncer (Zero Dependencies, Node.js >= 20)
 *
 * Syncs a GitHub Release (or local dist/installer directory) to Aliyun OSS with:
 *   - Strict SHA-256 verification before uploading binaries
 *   - Ed25519 signature generation for release-manifest.json + latest(-preview).json
 *   - Aliyun OSS REST API PUT with HMAC-SHA1 Authorization + Content-MD5 + retries
 *   - Atomic-order upload: binaries first -> versioned manifest+sig -> latest(-preview).json+sig
 *
 * Usage (GitHub Actions mode):
 *   node scripts/release/sync-oss.mjs \
 *     --github-repo beex-labs/BeeX-DeskNest \
 *     --tag v5.0.0-preview.4 \
 *     --require-sign
 *
 * Usage (Local dist/installer mode):
 *   node scripts/release/sync-oss.mjs \
 *     --dir rust/dist/installer \
 *     [--tag v5.0.0-preview.4] \
 *     [--dry-run]
 *
 * Required Env Vars (unless --dry-run):
 *   ALIYUN_OSS_ACCESS_KEY_ID
 *   ALIYUN_OSS_ACCESS_KEY_SECRET
 *   ALIYUN_OSS_BUCKET        (e.g. "desknest")
 *   ALIYUN_OSS_ENDPOINT      (e.g. "oss-cn-hangzhou.aliyuncs.com")
 * Optional Env Vars:
 *   ALIYUN_OSS_PREFIX        (optional key prefix inside bucket, e.g. "" or "releases/")
 *   ALIYUN_OSS_SECURITY_TOKEN (optional STS token if using temporary RAM credentials)
 *   BEEX_MANIFEST_SIGNING_PRIVATE_KEY (Ed25519 private key PEM or Base64 PKCS#8)
 *   GITHUB_TOKEN             (for higher GitHub API rate limits / private repo access)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { signBytes } from "./sign-manifest.mjs";

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i++;
    }
  }
  return flags;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex").toLowerCase();
}

function md5Base64(buf) {
  return crypto.createHash("md5").update(buf).digest("base64");
}

function normalizeSha256(raw) {
  if (!raw || typeof raw !== "string") return "";
  const cleaned = raw.trim().replace(/^sha256:/i, "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(cleaned) ? cleaned : "";
}

function contentTypeFor(filename) {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".sig") || lower.endsWith(".txt")) return "text/plain; charset=utf-8";
  if (lower.endsWith(".zip")) return "application/zip";
  if (lower.endsWith(".exe")) return "application/vnd.microsoft.portable-executable";
  return "application/octet-stream";
}

function normalizeEndpoint(rawEndpoint) {
  return rawEndpoint.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
}

function normalizePrefix(rawPrefix) {
  const trimmed = (rawPrefix || "").trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return trimmed ? `${trimmed}/` : "";
}

/**
 * Checks via lightweight `HEAD` whether an immutable versioned object already exists on OSS
 * with the exact expected byte length (skips redundant re-uploads during single-plugin hot updates!).
 */
async function ossObjectMatchesSize({
  accessKeyId,
  accessKeySecret,
  securityToken,
  bucket,
  endpoint,
  objectKey,
  expectedBytes,
}) {
  const cleanKey = objectKey.replace(/^\/+/, "");
  const encodedKey = cleanKey
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
  const url = `https://${bucket}.${endpoint}/${encodedKey}`;
  const date = new Date().toUTCString();
  const ossHeaders = {};
  if (securityToken) {
    ossHeaders["x-oss-security-token"] = securityToken;
  }
  const canonicalOssHeaders = Object.keys(ossHeaders)
    .sort()
    .map((k) => `${k}:${ossHeaders[k].trim()}\n`)
    .join("");
  const canonicalResource = `/${bucket}/${cleanKey}`;
  const stringToSign = ["HEAD", "", "", date, `${canonicalOssHeaders}${canonicalResource}`].join("\n");
  const signature = crypto
    .createHmac("sha1", accessKeySecret)
    .update(stringToSign, "utf8")
    .digest("base64");

  try {
    const resp = await fetch(url, {
      method: "HEAD",
      headers: {
        Date: date,
        Authorization: `OSS ${accessKeyId}:${signature}`,
        ...ossHeaders,
      },
    });
    if (!resp.ok) return false;
    const cl = Number(resp.headers.get("content-length") || "-1");
    return cl === expectedBytes;
  } catch {
    return false;
  }
}

/**
 * Signs an Aliyun OSS REST API request (V1 HMAC-SHA1) and executes PUT Object.
 */
async function ossPutObject({
  accessKeyId,
  accessKeySecret,
  securityToken,
  bucket,
  endpoint,
  objectKey,
  bodyBuffer,
  contentType,
  cacheControl,
  dryRun,
}) {
  const cleanKey = objectKey.replace(/^\/+/, "");
  const encodedKey = cleanKey
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
  const host = `${bucket}.${endpoint}`;
  const url = `https://${host}/${encodedKey}`;

  if (dryRun) {
    console.log(
      `[DRY-RUN] PUT ${url} (${(bodyBuffer.length / (1024 * 1024)).toFixed(2)} MB, ${contentType}, Cache-Control: ${cacheControl})`
    );
    return;
  }

  const maxAttempts = 3;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const date = new Date().toUTCString();
    const contentMd5 = md5Base64(bodyBuffer);

    const ossHeaders = {};
    if (securityToken) {
      ossHeaders["x-oss-security-token"] = securityToken;
    }

    const canonicalOssHeaders = Object.keys(ossHeaders)
      .sort()
      .map((k) => `${k}:${ossHeaders[k].trim()}\n`)
      .join("");

    // Aliyun OSS V1 CanonicalizedResource MUST use the raw (non-URL-encoded) object key
    const canonicalResource = `/${bucket}/${cleanKey}`;
    const stringToSign = [
      "PUT",
      contentMd5,
      contentType,
      date,
      `${canonicalOssHeaders}${canonicalResource}`,
    ].join("\n");

    const signature = crypto
      .createHmac("sha1", accessKeySecret)
      .update(stringToSign, "utf8")
      .digest("base64");

    const headers = {
      Date: date,
      "Content-Type": contentType,
      "Content-MD5": contentMd5,
      "Cache-Control": cacheControl,
      Authorization: `OSS ${accessKeyId}:${signature}`,
      ...ossHeaders,
    };

    try {
      const resp = await fetch(url, {
        method: "PUT",
        headers,
        body: bodyBuffer,
      });
      if (resp.ok) {
        console.log(
          `[OSS] Uploaded ${cleanKey} (${(bodyBuffer.length / (1024 * 1024)).toFixed(2)} MB)`
        );
        return;
      }
      const errBody = await resp.text();
      throw new Error(`HTTP ${resp.status} ${resp.statusText}: ${errBody.slice(0, 400)}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (attempt === maxAttempts) {
        throw new Error(`Failed uploading ${cleanKey} after ${maxAttempts} attempts: ${msg}`);
      }
      const delayMs = attempt * 2000;
      console.warn(`[OSS] Retry ${attempt}/${maxAttempts} for ${cleanKey} in ${delayMs}ms (${msg})`);
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
}

async function fetchJson(url, token) {
  const headers = {
    "User-Agent": "BeeX-DeskNest-OSS-Sync/1.0",
    Accept: "application/vnd.github+json",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const resp = await fetch(url, { headers });
  if (!resp.ok) {
    throw new Error(`GitHub API ${resp.status} for ${url}: ${(await resp.text()).slice(0, 300)}`);
  }
  return resp.json();
}

/**
 * Downloads a GitHub Release asset reliably for BOTH public and private repositories.
 * For private repos, `browser_download_url` returns 404 even with a Bearer token — we MUST request
 * the asset API URL (`asset.url`) with `Accept: application/octet-stream`, then follow the 302
 * signed storage redirect WITHOUT forwarding the GitHub Authorization header.
 */
async function downloadReleaseAsset(asset, destPath, token) {
  if (token && asset.url) {
    const apiResp = await fetch(asset.url, {
      headers: {
        "User-Agent": "BeeX-DeskNest-OSS-Sync/1.0",
        Accept: "application/octet-stream",
        Authorization: `Bearer ${token}`,
      },
      redirect: "manual",
    });

    if (apiResp.status >= 300 && apiResp.status < 400) {
      const location = apiResp.headers.get("location");
      if (!location) {
        throw new Error(`Missing redirect location for ${asset.name}`);
      }
      const cdnResp = await fetch(location, {
        headers: { "User-Agent": "BeeX-DeskNest-OSS-Sync/1.0" },
        redirect: "follow",
      });
      if (!cdnResp.ok) {
        throw new Error(`Failed downloading redirected asset ${asset.name}: HTTP ${cdnResp.status}`);
      }
      fs.writeFileSync(destPath, Buffer.from(await cdnResp.arrayBuffer()));
      return;
    }

    if (!apiResp.ok) {
      throw new Error(`Failed downloading asset ${asset.name} via API: HTTP ${apiResp.status}`);
    }
    fs.writeFileSync(destPath, Buffer.from(await apiResp.arrayBuffer()));
    return;
  }

  const resp = await fetch(asset.browser_download_url, {
    headers: { "User-Agent": "BeeX-DeskNest-OSS-Sync/1.0" },
    redirect: "follow",
  });
  if (!resp.ok) {
    throw new Error(`Failed downloading ${asset.browser_download_url}: HTTP ${resp.status}`);
  }
  fs.writeFileSync(destPath, Buffer.from(await resp.arrayBuffer()));
}

async function stageFromGitHubRelease(repo, tag, stageDir, githubToken) {
  const apiUrl = `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`;
  console.log(`[GitHub] Fetching release ${repo}@${tag}...`);
  const rel = await fetchJson(apiUrl, githubToken);

  if (rel.draft) {
    throw new Error(`Refusing to sync draft release: ${tag}`);
  }

  const assets = Array.isArray(rel.assets) ? rel.assets : [];
  const manifestAsset = assets.find((a) => a.name.toLowerCase() === "release-manifest.json");
  if (!manifestAsset) {
    throw new Error(`Release ${tag} does not contain release-manifest.json`);
  }

  const manifestPath = path.join(stageDir, "release-manifest.json");
  await downloadReleaseAsset(manifestAsset, manifestPath, githubToken);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  // Enrich manifest with authoritative GitHub Release metadata for OSS-only fallback clients
  manifest.tag = manifest.tag || rel.tag_name;
  manifest.version = manifest.version || rel.tag_name.replace(/^[vV]/, "");
  manifest.repository = manifest.repository || repo;
  manifest.title = manifest.title || rel.name || `BeeX DeskNest ${rel.tag_name}`;
  manifest.notes = typeof manifest.notes === "string" && manifest.notes.trim() ? manifest.notes : rel.body || "";
  manifest.isPrerelease = Boolean(rel.prerelease);
  manifest.publishedAt = rel.published_at || manifest.releasedAt || new Date().toISOString();
  manifest.htmlUrl = rel.html_url || `https://github.com/${repo}/releases/tag/${rel.tag_name}`;

  const filesToUpload = [];
  for (const asset of assets) {
    const lower = asset.name.toLowerCase();
    if (lower === "release-manifest.json" || lower === "release-manifest.json.sig") {
      continue;
    }
    if (!lower.endsWith(".exe") && !lower.endsWith(".zip")) {
      continue;
    }
    const localPath = path.join(stageDir, asset.name);
    console.log(`[GitHub] Downloading asset ${asset.name}...`);
    await downloadReleaseAsset(asset, localPath, githubToken);

    // Verify integrity against release-manifest.json before pushing to OSS
    const actualSha = sha256File(localPath);
    if (manifest.installerFile && asset.name.toLowerCase() === manifest.installerFile.toLowerCase()) {
      const expected = normalizeSha256(manifest.installerSha256);
      if (expected && actualSha !== expected) {
        throw new Error(`SHA-256 mismatch for ${asset.name}: expected ${expected}, got ${actualSha}`);
      }
      manifest.installerSha256 = actualSha;
      manifest.installerSizeBytes = fs.statSync(localPath).size;
    } else if (Array.isArray(manifest.plugins)) {
      const entry = manifest.plugins.find(
        (p) => p.zipFile && p.zipFile.toLowerCase() === asset.name.toLowerCase()
      );
      if (entry) {
        const expected = normalizeSha256(entry.zipSha256);
        if (expected && actualSha !== expected) {
          throw new Error(`SHA-256 mismatch for ${asset.name}: expected ${expected}, got ${actualSha}`);
        }
        entry.zipSha256 = actualSha;
        entry.zipSizeBytes = fs.statSync(localPath).size;
      }
    }
    filesToUpload.push({ name: asset.name, localPath });
  }

  return {
    tag: manifest.tag,
    isPrerelease: Boolean(manifest.isPrerelease),
    manifest,
    filesToUpload,
  };
}

function stageFromLocalDir(localDir, explicitTag, explicitPrerelease) {
  const absDir = path.resolve(localDir);
  const manifestPath = path.join(absDir, "release-manifest.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing release-manifest.json in ${absDir}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const tag = explicitTag || manifest.tag || `v${manifest.version}`;
  const isPrerelease =
    explicitPrerelease !== undefined
      ? explicitPrerelease
      : typeof manifest.isPrerelease === "boolean"
        ? manifest.isPrerelease
        : String(manifest.version || tag).includes("-");

  manifest.tag = tag;
  manifest.isPrerelease = isPrerelease;
  manifest.publishedAt = manifest.publishedAt || manifest.releasedAt || new Date().toISOString();

  const filesToUpload = [];
  if (manifest.installerFile) {
    const setupPath = path.join(absDir, manifest.installerFile);
    if (!fs.existsSync(setupPath)) {
      throw new Error(`Missing installer file: ${setupPath}`);
    }
    const actualSha = sha256File(setupPath);
    const expected = normalizeSha256(manifest.installerSha256);
    if (expected && actualSha !== expected) {
      throw new Error(`Local SHA-256 mismatch for ${manifest.installerFile}`);
    }
    filesToUpload.push({ name: manifest.installerFile, localPath: setupPath });
  }

  const pluginsDir = path.join(absDir, "plugins");
  if (Array.isArray(manifest.plugins)) {
    for (const p of manifest.plugins) {
      if (!p.zipFile) continue;
      const directPath = path.join(absDir, p.zipFile);
      const nestedPath = path.join(pluginsDir, p.zipFile);
      const found = fs.existsSync(nestedPath) ? nestedPath : directPath;
      if (!fs.existsSync(found)) {
        throw new Error(`Missing plugin zip: ${p.zipFile} (checked ${nestedPath} and ${directPath})`);
      }
      const actualSha = sha256File(found);
      const expected = normalizeSha256(p.zipSha256);
      if (expected && actualSha !== expected) {
        throw new Error(`Local SHA-256 mismatch for ${p.zipFile}`);
      }
      filesToUpload.push({ name: p.zipFile, localPath: found });
    }
  }

  return { tag, isPrerelease, manifest, filesToUpload };
}

async function main() {
  const flags = parseFlags(process.argv.slice(2));
  const dryRun = Boolean(flags["dry-run"]);
  const requireSign = Boolean(flags["require-sign"]);
  const updateLatest = !Boolean(flags["no-latest"]);
  const outManifestDir = typeof flags["out-manifest-dir"] === "string" ? flags["out-manifest-dir"] : "";

  const accessKeyId = process.env.ALIYUN_OSS_ACCESS_KEY_ID || "";
  const accessKeySecret = process.env.ALIYUN_OSS_ACCESS_KEY_SECRET || "";
  const securityToken = process.env.ALIYUN_OSS_SECURITY_TOKEN || "";
  const bucket = process.env.ALIYUN_OSS_BUCKET || "desknest";
  const endpoint = normalizeEndpoint(process.env.ALIYUN_OSS_ENDPOINT || "oss-cn-hangzhou.aliyuncs.com");
  const prefix = normalizePrefix(process.env.ALIYUN_OSS_PREFIX || "");

  if (!dryRun && (!accessKeyId || !accessKeySecret || !bucket || !endpoint)) {
    throw new Error(
      "Missing Aliyun OSS credentials: set ALIYUN_OSS_ACCESS_KEY_ID, ALIYUN_OSS_ACCESS_KEY_SECRET, ALIYUN_OSS_BUCKET, ALIYUN_OSS_ENDPOINT"
    );
  }

  const signingKey =
    typeof flags["key-file"] === "string"
      ? fs.readFileSync(flags["key-file"], "utf8")
      : process.env.BEEX_MANIFEST_SIGNING_PRIVATE_KEY || "";

  if (requireSign && !signingKey.trim()) {
    throw new Error(
      "--require-sign is set, but BEEX_MANIFEST_SIGNING_PRIVATE_KEY (or --key-file) is missing!"
    );
  }

  const tmpStage = fs.mkdtempSync(path.join(os.tmpdir(), "beex-oss-sync-"));
  try {
    let staged;
    if (typeof flags["github-repo"] === "string") {
      if (typeof flags.tag !== "string" || !flags.tag.trim()) {
        throw new Error("--github-repo requires --tag <release-tag>");
      }
      staged = await stageFromGitHubRelease(
        flags["github-repo"],
        flags.tag.trim(),
        tmpStage,
        process.env.GITHUB_TOKEN || ""
      );
    } else if (typeof flags.dir === "string") {
      const explicitPre = flags.prerelease === true ? true : flags.stable === true ? false : undefined;
      staged = stageFromLocalDir(flags.dir, typeof flags.tag === "string" ? flags.tag : undefined, explicitPre);
    } else {
      throw new Error(
        "Specify either --github-repo <owner/repo> --tag <tag> OR --dir <rust/dist/installer>"
      );
    }

    const { tag, isPrerelease, manifest, filesToUpload } = staged;
    const manifestJsonText = `${JSON.stringify(manifest, null, 2)}\n`;
    const manifestBuffer = Buffer.from(manifestJsonText, "utf8");
    const sigText = signingKey.trim() ? `${signBytes(manifestBuffer, signingKey)}\n` : "";
    const sigBuffer = sigText ? Buffer.from(sigText, "utf8") : null;

    if (outManifestDir) {
      fs.mkdirSync(outManifestDir, { recursive: true });
      fs.writeFileSync(path.join(outManifestDir, "release-manifest.json"), manifestBuffer);
      if (sigBuffer) {
        fs.writeFileSync(path.join(outManifestDir, "release-manifest.json.sig"), sigBuffer);
      }
    }

    console.log(
      `[Plan] Syncing ${tag} (${isPrerelease ? "prerelease" : "stable"}) -> oss://${bucket}/${prefix}${tag}/ (${filesToUpload.length} binaries, signed=${Boolean(sigBuffer)})`
    );

    const ossBase = { accessKeyId, accessKeySecret, securityToken, bucket, endpoint, dryRun };

    // Step 1: Upload immutable release binaries FIRST so manifest never points to missing files
    // (skipping binaries already present on OSS with matching byte size for fast single-plugin sync!)
    for (const file of filesToUpload) {
      const objectKey = `${prefix}${tag}/${file.name}`;
      const sizeBytes = fs.statSync(file.localPath).size;
      if (
        !dryRun &&
        (await ossObjectMatchesSize({ ...ossBase, objectKey, expectedBytes: sizeBytes }))
      ) {
        console.log(`[OSS] Skipped unchanged ${objectKey} (${(sizeBytes / (1024 * 1024)).toFixed(2)} MB)`);
        continue;
      }
      const buf = fs.readFileSync(file.localPath);
      await ossPutObject({
        ...ossBase,
        objectKey,
        bodyBuffer: buf,
        contentType: contentTypeFor(file.name),
        cacheControl: "public, max-age=31536000, immutable",
      });
    }

    // Step 2: Upload versioned release-manifest.json (+ .sig)
    await ossPutObject({
      ...ossBase,
      objectKey: `${prefix}${tag}/release-manifest.json`,
      bodyBuffer: manifestBuffer,
      contentType: "application/json; charset=utf-8",
      cacheControl: "no-cache, max-age=60",
    });
    if (sigBuffer) {
      await ossPutObject({
        ...ossBase,
        objectKey: `${prefix}${tag}/release-manifest.json.sig`,
        bodyBuffer: sigBuffer,
        contentType: "text/plain; charset=utf-8",
        cacheControl: "no-cache, max-age=60",
      });
    }

    // Step 3: Update channel pointer(s) LAST (atomic cutover for OSS-fallback update checks)
    if (updateLatest) {
      await ossPutObject({
        ...ossBase,
        objectKey: `${prefix}latest-preview.json`,
        bodyBuffer: manifestBuffer,
        contentType: "application/json; charset=utf-8",
        cacheControl: "no-cache, max-age=60",
      });
      if (sigBuffer) {
        await ossPutObject({
          ...ossBase,
          objectKey: `${prefix}latest-preview.json.sig`,
          bodyBuffer: sigBuffer,
          contentType: "text/plain; charset=utf-8",
          cacheControl: "no-cache, max-age=60",
        });
      }

      if (!isPrerelease) {
        await ossPutObject({
          ...ossBase,
          objectKey: `${prefix}latest.json`,
          bodyBuffer: manifestBuffer,
          contentType: "application/json; charset=utf-8",
          cacheControl: "no-cache, max-age=60",
        });
        if (sigBuffer) {
          await ossPutObject({
            ...ossBase,
            objectKey: `${prefix}latest.json.sig`,
            bodyBuffer: sigBuffer,
            contentType: "text/plain; charset=utf-8",
            cacheControl: "no-cache, max-age=60",
          });
        }
      }
    }

    console.log(`[DONE] Synced ${tag} cleanly to Aliyun OSS bucket "${bucket}".`);
  } finally {
    fs.rmSync(tmpStage, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[sync-oss] ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
