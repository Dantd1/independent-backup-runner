import { createHash } from "node:crypto";
import {
  assertMetadataOnly,
  productionContract,
  validateBindings,
} from "./policy.mjs";
import { boundedHttp, requireSafe } from "./http.mjs";
import { stagingArchiveTarget } from "./staging-target.mjs";
import { storagePartitionCap } from "../account-partitions.mjs";
import { assessProductionBackupHealth } from "./recurring-readiness.mjs";
function providerUrl(value) {
  let u;
  try {
    u = new URL(value);
  } catch {
    requireSafe(false, "b2_endpoint_rejected");
  }
  requireSafe(
    u.protocol === "https:" && !u.username && !u.password && !u.port &&
      (u.hostname === "api.backblazeb2.com" ||
        /^[a-z0-9.-]+\.(backblazeb2|backblaze)\.com$/.test(u.hostname)),
    "b2_endpoint_rejected",
  );
  return u.href.replace(/\/$/, "");
}
export function createB2Destination(config, options) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  return destinationClient(
    contract.production,
    structuredClone(config.observed),
    config.quota,
    {
      ...options,
      storageCapBytes: config.quota.accountPartitions
        ? storagePartitionCap(
          config.quota.accountPartitions,
          contract.production.b2Name,
        )
        : undefined,
    },
  );
}

export function createB2StagingRehearsalDestination(
  target,
  metadata,
  options = {},
) {
  const p = stagingArchiveTarget(target);
  assertMetadataOnly(metadata);
  const clock = options.now || Date.now, now = clock();
  requireSafe(
    typeof metadata?.readerId === "string" &&
      metadata.readerId.length > 0 &&
      (options.readOnly === true ||
        typeof metadata.writerId === "string" && metadata.writerId.length > 0 &&
          metadata.readerId !== metadata.writerId) &&
      metadata.storageCapUSD === 0 && metadata.downloadCapUSD === 0 &&
      Number.isFinite(Date.parse(metadata.observedAtUTC)) &&
      now >= Date.parse(metadata.observedAtUTC) &&
      now - Date.parse(metadata.observedAtUTC) <= 1800000 &&
      Number.isSafeInteger(metadata.storedBytesUpper) &&
      metadata.storedBytesUpper >= 0 &&
      metadata.storedBytesUpper + 48 * 1024 * 1024 < 9000000000 &&
      Number.isSafeInteger(metadata.downloadRemainingBytes) &&
      metadata.downloadRemainingBytes >= 128 * 1024 * 1024 &&
      metadata.remaining?.classB >= 160 && metadata.remaining?.classC >= 16,
    "b2_staging_rehearsal_budget_rejected",
  );
  const maxBytes = options.maxBytes ?? 128 * 1024 * 1024;
  requireSafe(
    Number.isSafeInteger(maxBytes) && maxBytes > 0 &&
      maxBytes <= 128 * 1024 * 1024,
    "b2_staging_rehearsal_download_limit",
  );
  return destinationClient(p, {
    credentials: {
      destinationReader: { issuerId: metadata.readerId },
      destinationWriter: { issuerId: metadata.writerId },
    },
  }, {
    b2: { remaining: metadata.remaining, planned: { classB: 160, classC: 16 } },
  }, {
    ...options,
    maxRequests: 256,
    maxBytes,
    maxUploadBytes: 48 * 1024 * 1024,
    timeoutMs: 30000,
  }, { credentialPrefix: "staging/" });
}

// Separate staging-only protocol pilot. It cannot relax production anchors.
export function createB2PilotDestination(target, options = {}) {
  assertMetadataOnly(target);
  target = Object.freeze(structuredClone(target));
  const clock = options.now || Date.now, now = clock();
  requireSafe(
    target?.environment === "staging" &&
      target.purpose === "synthetic-b2-protocol-pilot" &&
      /^xfinder-backup-staging-\d{8}$/.test(target.b2Name || "") &&
      /^[a-f0-9]{24}$/.test(target.b2BucketId || "") &&
      /^pilot\/candidate-v8-\d{8}\/$/.test(target.prefix || "") &&
      typeof target.readerId === "string" &&
      typeof target.writerId === "string" &&
      target.readerId.length > 0 && target.writerId.length > 0 &&
      target.readerId !== target.writerId &&
      Number.isSafeInteger(target.expiresAt) && target.expiresAt > now &&
      target.expiresAt <= now + 48 * 3600000 &&
      Number.isFinite(Date.parse(target.observedAt)) &&
      now >= Date.parse(target.observedAt) &&
      now - Date.parse(target.observedAt) <= 1800000 &&
      target.storageCapUSD === 0 && target.downloadCapUSD === 0,
    "b2_pilot_target_rejected",
  );
  const remaining = target.remaining;
  requireSafe(
    Number.isSafeInteger(remaining?.classB) && remaining.classB >= 80 &&
      remaining.classB <= 2500 &&
      Number.isSafeInteger(remaining?.classC) && remaining.classC >= 10 &&
      remaining.classC <= 2500 &&
      Number.isSafeInteger(target.downloadRemainingBytes) &&
      target.downloadRemainingBytes >= 32 * 1024 * 1024 &&
      Number.isSafeInteger(target.storedBytesUpper) &&
      target.storedBytesUpper + 16 * 1024 * 1024 <= 9000000000 &&
      target.storedBytesUpper >= 0,
    "b2_pilot_capacity_rejected",
  );
  return destinationClient(
    target,
    {
      credentials: {
        destinationReader: { issuerId: target.readerId },
        destinationWriter: { issuerId: target.writerId },
      },
    },
    { b2: { remaining, planned: { classB: 80, classC: 10 } } },
    {
      ...options,
      maxRequests: 120,
      maxBytes: 32 * 1024 * 1024,
      maxUploadBytes: 16 * 1024 * 1024,
      timeoutMs: 30000,
      fetcher: (url, init) => {
        const remainingMs = Math.min(now + 30 * 60000, target.expiresAt) -
          clock();
        requireSafe(remainingMs > 0, "b2_pilot_deadline_exceeded");
        return (options.fetcher || fetch)(url, {
          ...init,
          signal: AbortSignal.any([
            init.signal,
            AbortSignal.timeout(Math.ceil(remainingMs)),
          ].filter(Boolean)),
        });
      },
    },
    {
      readerCapabilities: ["readFiles", "readFileRetentions"],
      maxKeyExpiry: target.expiresAt,
    },
  );
}

function destinationClient(
  p,
  observed,
  quota,
  {
    keys,
    fetcher,
    maxRequests,
    maxBytes,
    maxUploadBytes,
    timeoutMs,
    readOnly = false,
    storageCapBytes,
    now = () => Date.now(),
  } = {},
  {
    readerCapabilities = [
      "listAllBucketNames",
      "listBuckets",
      "listFiles",
      "readFiles",
      "readFileRetentions",
    ],
    maxKeyExpiry = Infinity,
    credentialPrefix = p.prefix,
    allowHealthJson = false,
  } = {},
) {
  const http = boundedHttp({ fetcher, maxRequests, maxBytes, timeoutMs });
  requireSafe(
    Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0,
    "b2_upload_budget_required",
  );
  const secrets = {}, fileIds = new Map();
  const classes = { classB: 0, classC: 0 };
  const classPlan = { ...quota?.b2?.planned };
  for (const kind of Object.keys(classes)) {
    requireSafe(
      Number.isSafeInteger(quota?.b2?.planned?.[kind]) &&
        quota.b2.planned[kind] >= 0 &&
        Number.isSafeInteger(quota.b2.remaining[kind]) &&
        quota.b2.remaining[kind] <= 2500 &&
        quota.b2.planned[kind] <= quota.b2.remaining[kind],
      "b2_class_plan_required",
    );
  }
  function charge(kind) {
    requireSafe(
      !closed && classes[kind] < classPlan[kind],
      "b2_" + kind + "_budget_exceeded",
    );
    classes[kind]++;
  }
  let auths = {}, uploaded = 0, closed = false, stored, storageProbe;
  for (const role of (readOnly ? ["Reader"] : ["Reader", "Writer"])) {
    requireSafe(
      Buffer.isBuffer(keys?.[role]) && keys[role].length >= 16,
      "b2_key_required",
    );
    secrets[role] = Buffer.from(keys[role]);
  }
  function nameAllowed(name) {
    requireSafe(
      typeof name === "string" && name.startsWith(p.prefix) &&
        name.length > p.prefix.length &&
        !/[\u0000-\u001f\\]/.test(name) &&
        !name.split("/").some((s) => s === "." || s === ".."),
      "b2_object_scope_rejected",
    );
  }
  async function json(url, options, limit = 65536) {
    const r = await http.request(providerUrl(url), options, limit);
    try {
      return JSON.parse(r.bytes.toString());
    } catch {
      throw Object.assign(Error("b2_invalid_json"), {
        safeCode: "b2_invalid_json",
      });
    } finally {
      r.bytes.fill(0);
    }
  }
  async function auth(role) {
    requireSafe(!readOnly || role === "Reader", "b2_reader_only");
    requireSafe(!closed, "b2_destination_closed");
    if (auths[role]) {
      requireSafe(auths[role].expires > now(), "b2_key_expired");
      return auths[role];
    }
    const id = observed.credentials["destination" + role].issuerId;
    charge("classC");
    const result = await json(
      "https://api.backblazeb2.com/b2api/v4/b2_authorize_account",
      {
        headers: {
          Authorization: "Basic " +
            Buffer.from(id + ":" + secrets[role].toString("utf8")).toString(
              "base64",
            ),
        },
      },
    );
    const api = result.apiInfo?.storageApi, allowed = api?.allowed;
    const expected = role === "Writer"
      ? ["writeFiles", "writeFileRetentions"]
      : readerCapabilities;
    requireSafe(
      allowed?.buckets?.length === 1 &&
        allowed.buckets[0].id === p.b2BucketId &&
        allowed.namePrefix === credentialPrefix &&
        Array.isArray(allowed.capabilities) &&
        [...allowed.capabilities].sort().join(",") ===
          [...expected].sort().join(","),
      "b2_key_scope_rejected",
    );
    requireSafe(
      typeof result.authorizationToken === "string" &&
        result.authorizationToken.length > 0 &&
        Number.isFinite(result.applicationKeyExpirationTimestamp) &&
        result.applicationKeyExpirationTimestamp > now() &&
        result.applicationKeyExpirationTimestamp <= maxKeyExpiry,
      "b2_authorization_rejected",
    );
    auths[role] = {
      apiUrl: providerUrl(api.apiUrl),
      downloadUrl: providerUrl(api.downloadUrl),
      token: result.authorizationToken,
      expires: result.applicationKeyExpirationTimestamp,
    };
    return auths[role];
  }
  async function native(role, method, body, limit = 65536) {
    if (method === "b2_get_file_info") charge("classB");
    if (method === "b2_list_file_versions") charge("classC");
    const a = await auth(role);
    return json(a.apiUrl + "/b2api/v4/" + method, {
      method: "POST",
      headers: { Authorization: a.token, "content-type": "application/json" },
      body: JSON.stringify(body),
    }, limit);
  }
  async function inspectStorageUsage() {
    let bytes = 0, cursor = {};
    const seen = new Set();
    for (let page = 0; page < 100; page++) {
      const result = await native("Reader", "b2_list_file_versions", {
        bucketId: p.b2BucketId,
        prefix: p.prefix,
        maxFileCount: 1000,
        ...cursor,
      }, 1024 * 1024);
      requireSafe(Array.isArray(result.files), "b2_storage_inventory_rejected");
      for (const file of result.files) {
        requireSafe(
          file.fileName?.startsWith(p.prefix),
          "b2_storage_inventory_scope_rejected",
        );
        if (file.action === "upload") {
          requireSafe(
            Number.isSafeInteger(file.contentLength) && file.contentLength >= 0,
            "b2_storage_inventory_rejected",
          );
          bytes += file.contentLength;
          requireSafe(
            Number.isSafeInteger(bytes),
            "b2_storage_inventory_rejected",
          );
        }
      }
      if (!result.nextFileName) {
        stored = Math.max(stored ?? 0, bytes);
        return stored;
      }
      const key = result.nextFileName + "|" + result.nextFileId;
      requireSafe(!seen.has(key), "b2_storage_cursor_repeated");
      seen.add(key);
      cursor = {
        startFileName: result.nextFileName,
        startFileId: result.nextFileId,
      };
    }
    requireSafe(false, "b2_storage_inventory_limit");
  }
  return {
    async put(name, bytes, until) {
      requireSafe(!readOnly, "b2_reader_only");
      nameAllowed(name);
      if (storageCapBytes !== undefined) {
        requireSafe(
          Number.isSafeInteger(storageCapBytes) && storageCapBytes > 0 &&
            storageCapBytes <= 9000000000,
          "b2_partition_cap_rejected",
        );
        if (stored === undefined) {
          await (storageProbe ??= inspectStorageUsage());
        }
        requireSafe(
          stored + bytes.length <= storageCapBytes,
          "b2_partition_storage_exhausted",
        );
        stored += bytes.length;
      }
      requireSafe(
        Buffer.isBuffer(bytes) && ((name.endsWith(".age") &&
          bytes.subarray(0, 22).toString("ascii") ===
            "age-encryption.org/v1\n") ||
          (allowHealthJson && name === p.prefix + "success.json" &&
            bytes.length <= 65536)),
        "b2_ciphertext_required",
      );
      requireSafe(
        Buffer.isBuffer(bytes) && bytes.length > 0 &&
          Number.isSafeInteger(until) && until > now(),
        "b2_cipher_or_retention_required",
      );
      requireSafe(
        uploaded + bytes.length <= maxUploadBytes,
        "b2_upload_budget_exceeded",
      );
      const url = await native("Writer", "b2_get_upload_url", {
        bucketId: p.b2BucketId,
      });
      requireSafe(
        url.bucketId === p.b2BucketId &&
          typeof url.authorizationToken === "string",
        "b2_upload_scope_rejected",
      );
      const uploadUrl = providerUrl(url.uploadUrl),
        sha1 = createHash("sha1").update(bytes).digest("hex");
      uploaded += bytes.length;
      const result = await json(uploadUrl, {
        method: "POST",
        headers: {
          Authorization: url.authorizationToken,
          "content-type": "application/octet-stream",
          "content-length": String(bytes.length),
          "x-bz-file-name": encodeURIComponent(name),
          "x-bz-content-sha1": sha1,
          "x-bz-file-retention-mode": "compliance",
          "x-bz-file-retention-retain-until-timestamp": String(until),
        },
        body: bytes,
      });
      requireSafe(
        result.fileName === name && result.contentLength === bytes.length &&
          result.contentSha1 === sha1 &&
          typeof result.fileId === "string" && result.fileId.length > 0,
        "b2_upload_integrity_rejected",
      );
      fileIds.set(name, result.fileId);
      return {
        name,
        fileId: result.fileId,
        size: bytes.length,
        sha1,
        retainUntil: until,
      };
    },
    async get(name, limit) {
      nameAllowed(name);
      charge("classB");
      const a = await auth("Reader");
      const r = await http.request(
        a.downloadUrl + "/file/" + encodeURIComponent(p.b2Name) + "/" +
          name.split("/").map(encodeURIComponent).join("/"),
        { headers: { Authorization: a.token } },
        limit,
      );
      try {
        requireSafe(
          decodeURIComponent(r.headers.get("x-bz-file-name") || "") === name &&
            r.headers.get("x-bz-file-id"),
          "b2_download_identity_rejected",
        );
        fileIds.set(name, r.headers.get("x-bz-file-id"));
        return r.bytes;
      } catch (e) {
        r.bytes.fill(0);
        throw Object.assign(Error(e.safeCode || "b2_download_failed"), {
          safeCode: e.safeCode || "b2_download_failed",
        });
      }
    },
    async verifyRetention(name, until) {
      nameAllowed(name);
      requireSafe(fileIds.has(name), "b2_file_identity_required");
      const result = await native("Reader", "b2_get_file_info", {
        fileId: fileIds.get(name),
      });
      requireSafe(
        result.bucketId === p.b2BucketId &&
          result.fileId === fileIds.get(name) && result.fileName === name &&
          result.fileRetention?.isClientAuthorizedToRead === true &&
          result.fileRetention.value?.mode === "compliance" &&
          Number.isSafeInteger(
            result.fileRetention.value.retainUntilTimestamp,
          ) && result.fileRetention.value.retainUntilTimestamp >= until,
        "b2_retention_rejected",
      );
    },
    async inspect(name) {
      nameAllowed(name);
      charge("classB");
      const a = await auth("Reader");
      const r = await http.request(
        a.downloadUrl + "/file/" + encodeURIComponent(p.b2Name) + "/" +
          name.split("/").map(encodeURIComponent).join("/"),
        { method: "HEAD", headers: { Authorization: a.token } },
        65536,
        { allowNotFound: true },
      );
      if (r.status === 404) return null;
      const ref = {
        name,
        fileId: r.headers.get("x-bz-file-id"),
        size: Number(r.headers.get("content-length")),
        sha1: r.headers.get("x-bz-content-sha1"),
        retainUntil: Number(
          r.headers.get("x-bz-file-retention-retain-until-timestamp"),
        ),
      };
      requireSafe(
        decodeURIComponent(r.headers.get("x-bz-file-name") || "") === name &&
          ref.fileId && Number.isSafeInteger(ref.size) && ref.size > 0 &&
          /^[a-f0-9]{40}$/.test(ref.sha1 || "") &&
          r.headers.get("x-bz-file-retention-mode") === "compliance" &&
          Number.isSafeInteger(ref.retainUntil) && ref.retainUntil > 0,
        "b2_head_rejected",
      );
      return ref;
    },
    async listRecoveryReceipts() {
      const prefix = p.prefix + "receipts/";
      const result = await native("Reader", "b2_list_file_versions", {
        bucketId: p.b2BucketId,
        prefix,
        maxFileCount: 100,
      });
      requireSafe(
        Array.isArray(result.files) && result.files.length <= 100 &&
          !result.nextFileName,
        "b2_receipt_listing_incomplete",
      );
      return result.files.filter((f) => f.action === "upload").map((f) => {
        nameAllowed(f.fileName);
        requireSafe(
          f.fileName.startsWith(prefix) && typeof f.fileId === "string" &&
            f.fileId.length > 0 && Number.isSafeInteger(f.contentLength) &&
            f.contentLength > 0 && f.contentLength <= 65536,
          "b2_receipt_listing_rejected",
        );
        return { name: f.fileName, fileId: f.fileId, size: f.contentLength };
      });
    },
    async getVersion(ref, limit) {
      nameAllowed(ref?.name);
      requireSafe(
        typeof ref.fileId === "string" && ref.fileId.length > 0,
        "b2_version_required",
      );
      charge("classB");
      const a = await auth("Reader");
      const r = await http.request(
        a.downloadUrl + "/b2api/v4/b2_download_file_by_id?fileId=" +
          encodeURIComponent(ref.fileId),
        { headers: { Authorization: a.token } },
        limit,
      );
      try {
        requireSafe(
          r.headers.get("x-bz-file-id") === ref.fileId &&
            decodeURIComponent(r.headers.get("x-bz-file-name") || "") ===
              ref.name &&
            (!ref.sha1 ||
              createHash("sha1").update(r.bytes).digest("hex") === ref.sha1),
          "b2_version_integrity_rejected",
        );
        return r.bytes;
      } catch (e) {
        r.bytes.fill(0);
        throw e;
      }
    },
    async retain(ref, until) {
      requireSafe(!readOnly, "b2_reader_only");
      nameAllowed(ref?.name);
      requireSafe(
        Number.isSafeInteger(until) && until > now() &&
          typeof ref.fileId === "string",
        "b2_retention_input_rejected",
      );
      if (until > ref.retainUntil) {
        await native("Writer", "b2_update_file_retention", {
          fileName: ref.name,
          fileId: ref.fileId,
          fileRetention: { mode: "compliance", retainUntilTimestamp: until },
        });
      }
      return await verifyVersion(ref, Math.max(until, ref.retainUntil));
    },
    verifyRetentionVersion: verifyVersion,
    usage: () => ({ ...http.usage(), uploaded, ...classes }),
    close() {
      closed = true;
      http.close();
      Object.values(secrets).forEach((b) => b.fill(0));
      auths = {};
      fileIds.clear();
    },
  };
  async function verifyVersion(ref, until) {
    nameAllowed(ref?.name);
    requireSafe(typeof ref.fileId === "string", "b2_version_required");
    const r = await native("Reader", "b2_get_file_info", {
      fileId: ref.fileId,
    });
    requireSafe(
      r.bucketId === p.b2BucketId && r.fileName === ref.name &&
        r.fileId === ref.fileId && r.contentLength === ref.size &&
        r.contentSha1 === ref.sha1 &&
        r.fileRetention?.isClientAuthorizedToRead === true &&
        r.fileRetention.value?.mode === "compliance" &&
        r.fileRetention.value.retainUntilTimestamp >= until,
      "b2_version_retention_rejected",
    );
    return { ...ref, retainUntil: r.fileRetention.value.retainUntilTimestamp };
  }
}
export function createB2Reader(config, options) {
  const client = createB2Destination(config, { ...options, readOnly: true });
  return Object.freeze({
    get: client.get,
    verifyRetention: client.verifyRetention,
    usage: client.usage,
    close: client.close,
    inspect: client.inspect,
    listRecoveryReceipts: client.listRecoveryReceipts,
    getVersion: client.getVersion,
    verifyRetentionVersion: client.verifyRetentionVersion,
  });
}

// Health-only reader cannot address a dump, receipt, encrypted input or vault.
export function createB2ProductionHealthReader(config, metadata, options = {}) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  const clock = options.now ?? Date.now, at = clock();
  requireSafe(
    typeof metadata?.readerId === "string" && metadata.readerId.length > 0 &&
      Number.isSafeInteger(metadata.expiresAt) && metadata.expiresAt > at &&
      metadata.expiresAt <= at + 90 * 86400000,
    "health_reader_metadata_required",
  );
  const target = {
    ...contract.production,
    prefix: contract.production.prefix + "health/",
  };
  const client = destinationClient(
    target,
    { credentials: { destinationReader: { issuerId: metadata.readerId } } },
    config.quota,
    {
      ...options,
      readOnly: true,
      maxRequests: 8,
      maxBytes: 131072,
      maxUploadBytes: 1,
    },
    {
      readerCapabilities: ["readFiles"],
      credentialPrefix: target.prefix,
      maxKeyExpiry: metadata.expiresAt,
    },
  );
  return Object.freeze({
    async readHealth() {
      const bytes = await client.get(target.prefix + "success.json", 65536);
      try {
        return JSON.parse(bytes.toString());
      } finally {
        bytes.fill(0);
      }
    },
    usage: client.usage,
    close: client.close,
  });
}

export function createB2HealthPublisherDestination(config, options = {}) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  const p = contract.production,
    target = { ...p, prefix: p.prefix + "health/" };
  const client = destinationClient(target, config.observed, config.quota, {
    ...options,
    storageCapBytes: config.quota.accountPartitions
      ? storagePartitionCap(config.quota.accountPartitions, p.b2Name)
      : undefined,
  }, { credentialPrefix: p.prefix, allowHealthJson: true });
  return Object.freeze({
    async putHealth(health, until) {
      const fields = [
        "format",
        "environment",
        "projectRef",
        "operationId",
        "complete",
        "exportersClosed",
        "completedAt",
        "databaseCapturedAt",
        "filesCapturedAt",
        "tables",
        "files",
        "fullServiceRpoRtoCertified",
      ];
      requireSafe(
        health?.format === "xfinder-production-backup-health-v1" &&
          health.environment === "production" &&
          health.projectRef === p.projectRef && health.complete === true &&
          health.exportersClosed === true &&
          health.fullServiceRpoRtoCertified === false &&
          Object.keys(health).length === fields.length &&
          Object.keys(health).every((k) => fields.includes(k)),
        "health_metadata_only_required",
      );
      assessProductionBackupHealth(
        health,
        (options.now ?? Date.now)(),
        p.projectRef,
      );
      const bytes = Buffer.from(JSON.stringify(health));
      try {
        return await client.put(target.prefix + "success.json", bytes, until);
      } finally {
        bytes.fill(0);
      }
    },
    verifyRetentionVersion: client.verifyRetentionVersion,
    getVersion: client.getVersion,
    usage: client.usage,
    close: client.close,
  });
}
