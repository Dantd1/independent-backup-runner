import { readFile, writeFile } from "node:fs/promises";
import { Buffer } from "node:buffer";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as age from "age-encryption";
import { decryptNativeJwtRecovery } from "./native-jwt-recovery.mjs";
import { recordRecoveryAttempt } from "./recovery-evidence.mjs";
const check = (value, code) => {
  if (!value) throw Object.assign(new Error(code), { safeCode: code });
};
export function validateNativeJwtTarget(target, maxDownloadBytes) {
  check(
    Number.isSafeInteger(maxDownloadBytes) && maxDownloadBytes > 0 &&
      maxDownloadBytes <= 16384,
    "native_remote_budget_denied",
  );
  check(
    target?.format === "xfinder-native-jwt-remote-target-v1" &&
      target.environment === "staging" &&
      target.projectRef === "qlwmpfdvctjutstrfloo" &&
      typeof target.object === "string" &&
      target.object.startsWith("staging/credentials/supabase-native-jwt/") &&
      !/[\\\0]/.test(target.object) && !target.object.includes("..") &&
      /^[A-Za-z0-9_-]+$/.test(target.fileId) &&
      /^[a-f0-9-]{36}$/.test(target.issuerId) &&
      Number.isSafeInteger(target.bytes) && target.bytes > 0 &&
      target.bytes <= maxDownloadBytes &&
      Date.parse(target.retainUntilUTC) > Date.now(),
    "native_remote_target_denied",
  );
}
export function validateNativeJwtReader(auth) {
  const storage = auth?.apiInfo?.storageApi;
  check(
    auth?.accountId === "6e1601a41fe5" &&
      auth.applicationKeyExpirationTimestamp > Date.now() &&
      storage?.allowed?.buckets?.length === 1 &&
      storage.allowed.buckets[0].id === "06ceb12620a1fa94a11f0e15" &&
      storage.allowed.namePrefix === "staging/" &&
      Array.isArray(storage.allowed.capabilities) &&
      [...storage.allowed.capabilities].sort().join(",") ===
        [
          "readFiles",
          "listFiles",
          "readFileRetentions",
          "listBuckets",
          "listAllBucketNames",
        ].sort().join(","),
    "native_remote_reader_scope_denied",
  );
  for (const value of [storage.apiUrl, storage.downloadUrl]) {
    const url = new URL(value);
    check(
      url.protocol === "https:" && url.hostname.endsWith(".backblazeb2.com") &&
        !url.username && !url.password && !url.search && !url.hash &&
        url.pathname === "/",
      "native_remote_provider_denied",
    );
  }
  return storage;
}
export async function recoverNativeJwtFromB2(
  {
    password,
    encryptedIdentity,
    encryptedReader,
    target,
    maxDownloadBytes,
    fetchImpl = fetch,
    onDownload = () => {},
    onCiphertext = async () => {},
    targetValidator = validateNativeJwtTarget,
    decryptRecovery = decryptNativeJwtRecovery,
  },
) {
  targetValidator(target, maxDownloadBytes);
  check(
    typeof password === "string" && password.length >= 20 &&
      password.length <= 4096 &&
      encryptedIdentity.length <= 16384 && encryptedReader.length <= 65536,
    "native_remote_input_denied",
  );
  const unlock = new age.Decrypter();
  unlock.addPassphrase(password);
  const identity = (await unlock.decrypt(encryptedIdentity, "text")).trim();
  const decrypt = new age.Decrypter();
  decrypt.addIdentity(identity);
  const readerBytes = await decrypt.decrypt(encryptedReader);
  let reader;
  try {
    reader = JSON.parse(Buffer.from(readerBytes).toString("utf8"));
  } finally {
    readerBytes.fill(0);
  }
  check(
    reader.keyId === "0056e1601a41fe50000000005" &&
      typeof reader.applicationKey === "string",
    "native_remote_reader_identity_denied",
  );
  const response = await fetchImpl(
    "https://api.backblazeb2.com/b2api/v4/b2_authorize_account",
    {
      headers: {
        Authorization: "Basic " +
          Buffer.from(reader.keyId + ":" + reader.applicationKey).toString(
            "base64",
          ),
      },
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    },
  );
  reader.applicationKey = undefined;
  check(response.ok, "native_remote_authorization_failed");
  const auth = await response.json(), storage = validateNativeJwtReader(auth);
  const infoResponse = await fetchImpl(
    storage.apiUrl + "/b2api/v4/b2_get_file_info",
    {
      method: "POST",
      headers: {
        Authorization: auth.authorizationToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ fileId: target.fileId }),
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    },
  );
  check(infoResponse.ok, "native_remote_metadata_failed");
  const info = await infoResponse.json();
  check(
    info.fileId === target.fileId && info.fileName === target.object &&
      info.contentLength === target.bytes &&
      info.fileRetention?.value?.mode === "compliance" &&
      info.fileRetention.value.retainUntilTimestamp >=
        Date.parse(target.retainUntilUTC),
    "native_remote_retention_or_identity_failed",
  );
  const downloaded = await fetchImpl(
    storage.downloadUrl + "/b2api/v4/b2_download_file_by_id?fileId=" +
      encodeURIComponent(target.fileId),
    {
      headers: { Authorization: auth.authorizationToken },
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    },
  );
  check(
    downloaded.ok && downloaded.headers.get("x-bz-file-id") === target.fileId &&
      decodeURIComponent(downloaded.headers.get("x-bz-file-name") || "") ===
        target.object &&
      Number(downloaded.headers.get("content-length")) === target.bytes,
    "native_remote_download_identity_failed",
  );
  const chunks = [];
  let received = 0;
  for await (const chunk of downloaded.body) {
    received += chunk.length;
    onDownload(received);
    check(
      received <= target.bytes && received <= maxDownloadBytes,
      "native_remote_download_limit",
    );
    chunks.push(chunk);
  }
  check(received === target.bytes, "native_remote_download_truncated");
  const ciphertext = Buffer.concat(chunks);
  chunks.forEach((chunk) => chunk.fill(0));
  try {
    await onCiphertext(ciphertext);
    const validation = await decryptRecovery({
      password,
      encryptedIdentity,
      ciphertext,
    });
    check(
      validation.issuerId === target.issuerId,
      "native_remote_issuer_mismatch",
    );
    return {
      validation,
      downloadedBytes: received,
      fileId: target.fileId,
      readerKeyId: reader.keyId,
      retentionVerified: true,
      sourceApiAccess: false,
    };
  } finally {
    ciphertext.fill(0);
  }
}

async function main() {
  const directory = new URL(".", import.meta.url);
  let phase = "cost_gate", downloadedBytes = 0;
  try {
    const costFile = new URL("native-jwt-remote-cost.json", directory),
      cost = JSON.parse(await readFile(costFile, "utf8")),
      ageMs = Date.now() - Date.parse(cost.verifiedAtUTC);
    check(
      cost.freeCapsConfirmed === true && cost.downloadCapUSD === 0 &&
        cost.storageCapUSD === 0 &&
        ageMs >= 0 && ageMs < 4 * 3600000,
      "native_remote_cost_confirmation_required",
    );
    const target = JSON.parse(
      await readFile(
        new URL("native-jwt-remote-target.json", directory),
        "utf8",
      ),
    );
    validateNativeJwtTarget(target, cost.maxDownloadBytes);
    cost.freeCapsConfirmed = false;
    cost.reservedAtUTC = new Date().toISOString();
    await writeFile(costFile, JSON.stringify(cost, null, 2) + "\n");
    phase = "owner_input";
    const parts = [];
    let size = 0;
    for await (const part of process.stdin) {
      size += part.length;
      check(size <= 16384, "native_remote_input_denied");
      parts.push(part);
    }
    const bytes = Buffer.concat(parts),
      input = JSON.parse(bytes.toString("utf8"));
    bytes.fill(0);
    parts.forEach((part) => part.fill(0));
    const started = Date.now();
    phase = "recover_key_from_independent_storage";
    const recovered = await recoverNativeJwtFromB2({
      password: input.password,
      encryptedIdentity: await readFile(new URL("identity.age", directory)),
      encryptedReader: await readFile(new URL("b2-reader.age", directory)),
      target,
      maxDownloadBytes: cost.maxDownloadBytes,
      onDownload: (count) => {
        downloadedBytes = count;
      },
      onCiphertext: (bytes) =>
        writeFile(
          new URL("native-jwt-remote-downloaded.age", directory),
          bytes,
          { mode: 0o600 },
        ),
    });
    input.password = undefined;
    await recordRecoveryAttempt(directory, {
      status: "passed",
      at: new Date().toISOString(),
      scope: "remote_native_supabase_legacy_jwt_recovery",
      environment: "staging",
      ...recovered,
      totalSeconds: Math.ceil((Date.now() - started) / 1000),
      providerApiAccess: "B2_only",
      dpapiUsed: false,
      passwordStored: false,
      credentialValuesReported: false,
      hostPlaintextFiles: false,
      productionChanged: false,
      fullServiceRpoRtoCertified: false,
    }, { latestName: "native-jwt-remote-recovery-evidence.json" });
    console.log(
      JSON.stringify({
        status: "passed",
        downloadedBytes,
        productionChanged: false,
      }),
    );
  } catch (error) {
    await recordRecoveryAttempt(directory, {
      status: "pending",
      at: new Date().toISOString(),
      phase,
      code: error.safeCode || "details_suppressed",
      downloadedBytes,
      credentialValuesReported: false,
      productionChanged: false,
    }, { latestName: "native-jwt-remote-recovery-evidence.json" });
    console.error(
      JSON.stringify({ status: "pending", phase, detailsSuppressed: true }),
    );
    process.exitCode = 1;
  }
}
if (
  process.argv[1] &&
  fileURLToPath(import.meta.url) ===
    fileURLToPath(pathToFileURL(process.argv[1]))
) await main();
