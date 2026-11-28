import { createHash } from "node:crypto";
import { Buffer } from "node:buffer";
import { safeHttpDiagnostic } from "./http.mjs";
import { productionContract, validateBindings } from "./policy.mjs";
import { stagingArchiveTarget } from "./staging-target.mjs";

const fail = (code) => {
  throw Object.assign(Error(code), { safeCode: code });
};
const check = (ok, code) => {
  if (!ok) fail(code);
};
const count = (n) => Number.isSafeInteger(n) && n >= 0;
const catalogGroups = [
  "storageBuckets",
  "storageObjects",
  "siteObjects",
  "siteKeys",
];
const canonical = (v) =>
  Array.isArray(v)
    ? v.map(canonical)
    : v && typeof v === "object"
    ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]))
    : v;
const metadataJson = (v) => JSON.stringify(canonical(v));
const collectionKey = (group, v) =>
  group === "storageBuckets"
    ? v.id
    : group === "storageObjects"
    ? JSON.stringify([v.bucket, v.name])
    : group === "siteObjects"
    ? v.key
    : v.name;
const collections = (c) => ({
  storageBuckets: c.storage.buckets,
  storageObjects: c.storage.objects,
  siteObjects: c.sites.objects,
  siteKeys: c.sites.keys,
});
function canonicalCatalog(c) {
  const groups = collections(c), sorted = {};
  for (const group of catalogGroups) {
    sorted[group] = [...groups[group]].sort((a, b) => {
      const x = collectionKey(group, a), y = collectionKey(group, b);
      return x < y ? -1 : x > y ? 1 : 0;
    });
  }
  return metadataJson({
    storage: {
      ...c.storage,
      buckets: sorted.storageBuckets,
      objects: sorted.storageObjects,
    },
    sites: { ...c.sites, objects: sorted.siteObjects, keys: sorted.siteKeys },
  });
}
export function safeCatalogDiagnostic(value) {
  if (
    !value || catalogGroups.some((group) =>
      !value[group] ||
      ["before", "after", "added", "removed", "changed"].some((k) =>
        !count(value[group][k]) || value[group][k] > 100000
      )
    )
  ) return undefined;
  return Object.fromEntries(
    catalogGroups.map(
      (group) => [
        group,
        Object.fromEntries(
          ["before", "after", "added", "removed", "changed"].map(
            (k) => [k, value[group][k]],
          ),
        ),
      ],
    ),
  );
}
export function assertCatalogStable(before, after) {
  // Catalogs are sets of named resources; provider property/list order is not a data change.
  if (canonicalCatalog(before) === canonicalCatalog(after)) return;
  const a = collections(before), b = collections(after), diagnostic = {};
  for (const group of catalogGroups) {
    const old = new Map(
        a[group].map((v) => [collectionKey(group, v), metadataJson(v)]),
      ),
      current = new Map(
        b[group].map((v) => [collectionKey(group, v), metadataJson(v)]),
      );
    diagnostic[group] = {
      before: old.size,
      after: current.size,
      added: [...current.keys()].filter((k) => !old.has(k)).length,
      removed: [...old.keys()].filter((k) => !current.has(k)).length,
      changed: [...current].filter(([k, v]) =>
        old.has(k) && old.get(k) !== v
      ).length,
    };
  }
  throw Object.assign(Error("source_catalog_changed"), {
    safeCode: "source_catalog_changed",
    catalogDiagnostic: safeCatalogDiagnostic(diagnostic),
  });
}
const hash = (b) => createHash("sha256").update(b).digest("hex");
export const sourceRecordId = (record) =>
  JSON.stringify([
    record.kind,
    record.kind === "storage" ? record.item.bucket : null,
    record.kind === "r2" ? record.item.key : record.item.name,
  ]);
const validName = (s) =>
  typeof s === "string" && s.length > 0 && s.length <= 4096 &&
  !s.split("/").some((p) => p === "." || p === "..") &&
  !/[\u0000-\u001f\\]/.test(s);

// No fetch, URL, credential installation or active staging imports. The future
// transport must authenticate these read operations and enforce its own deadline.
export function createSourceReaders(
  config,
  options,
) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  return sourceReaders(
    contract.production,
    structuredClone(config.observed),
    options,
  );
}

export function createStagingCompleteSourceReaders(
  target,
  { readerIds, ...options } = {},
) {
  const p = stagingArchiveTarget(target);
  check(
    ["storage", "sites"].every((kind) =>
      typeof readerIds?.[kind] === "string" &&
      /^[a-zA-Z0-9_-]{1,128}$/.test(readerIds[kind])
    ),
    "staging_complete_reader_ids_required",
  );
  return sourceReaders(p, {
    credentials: {
      storage: { issuerId: readerIds.storage },
      sites: { issuerId: readerIds.sites },
    },
  }, options);
}

function sourceReaders(
  p,
  observed,
  {
    request,
    maxRequests,
    maxBytes,
    maxObjectBytes,
    readConcurrency = 1,
    now = () => Date.now(),
  } = {},
) {
  check(typeof request === "function", "explicit_read_transport_required");
  check(
    Number.isInteger(readConcurrency) && readConcurrency >= 1 &&
      readConcurrency <= 2,
    "source_concurrency_rejected",
  );
  check(
    [maxRequests, maxBytes, maxObjectBytes].every(count) && maxRequests > 0 &&
      maxObjectBytes > 0 && maxObjectBytes <= maxBytes,
    "source_limits_required",
  );
  let requests = 0, bytes = 0;
  async function call(source, operation, args = {}, limit = 16384) {
    check(requests < maxRequests, "source_request_budget_exceeded");
    check(bytes < maxBytes, "source_byte_budget_exceeded");
    requests++;
    let response;
    try {
      response = await request({ source, operation, ...args });
    } catch (error) {
      throw Object.assign(Error("source_transport_failed"), {
        safeCode: "source_transport_failed",
        httpDiagnostic: safeHttpDiagnostic(error.httpDiagnostic),
      });
    }
    check(
      response instanceof Response && response.ok && !response.redirected,
      "source_response_rejected",
    );
    const reader = response.body?.getReader();
    check(reader, "source_body_missing");
    const chunks = [];
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        // Count even rejected bytes; retries must never regain spent quota.
        bytes += value.byteLength;
        size += value.byteLength;
        check(
          bytes <= maxBytes && size <= limit,
          "source_byte_budget_exceeded",
        );
        chunks.push(Buffer.from(value));
      }
      return {
        bytes: Buffer.concat(chunks),
        etag: response.headers.get("etag"),
      };
    } catch (error) {
      await reader.cancel().catch(() => {});
      fail(error.safeCode || "source_body_failed");
    } finally {
      for (const chunk of chunks) chunk.fill(0);
      reader.releaseLock();
    }
  }
  async function json(source, operation) {
    const result = await call(
      source,
      operation,
      {},
      operation === "metadata" ? 16384 : 16 * 1024 * 1024,
    );
    try {
      return JSON.parse(result.bytes.toString("utf8"));
    } catch {
      fail("invalid_source_json");
    } finally {
      result.bytes.fill(0);
    }
  }
  async function verify(source) {
    const meta = await json(source, "metadata");
    check(
      meta.environment === p.environment && meta.readOnly === true &&
        meta.keyId === observed.credentials[source].issuerId &&
        Date.parse(meta.expiresAt) > now(),
      "source_identity_rejected",
    );
    // Storage's future exporter must expose the private environment marker.
    check(
      source === "storage"
        ? meta.projectRef === p.projectRef
        : meta.r2Bucket === p.r2Bucket && meta.kvNamespace === p.kvNamespace,
      "source_resource_rejected",
    );
  }
  async function catalog() {
    await verify("storage");
    await verify("sites");
    const storage = (await json("storage", "catalog")).catalog;
    const sites = await json("sites", "sites.catalog");
    check(
      Array.isArray(storage?.buckets) && Array.isArray(storage?.objects) &&
        Array.isArray(sites.objects) && Array.isArray(sites.keys),
      "invalid_catalog",
    );
    const buckets = new Set();
    for (const b of storage.buckets) {
      check(validName(b.id) && !buckets.has(b.id), "invalid_bucket_catalog");
      buckets.add(b.id);
    }
    const records = [
      ...storage.objects.map((item) => ({ kind: "storage", item })),
      ...sites.objects.map((item) => ({ kind: "r2", item })),
      ...sites.keys.map((item) => ({ kind: "kv", item })),
    ];
    const ids = new Set();
    for (const { kind, item } of records) {
      const name = kind === "r2" ? item.key : item.name;
      const id = JSON.stringify([
        kind,
        kind === "storage" ? item.bucket : null,
        name,
      ]);
      check(validName(name) && !ids.has(id), "invalid_or_duplicate_object");
      ids.add(id);
      if (kind === "storage") {
        check(buckets.has(item.bucket), "object_bucket_missing");
      }
      if (kind !== "kv") {
        check(
          count(item.size) && item.size <= maxObjectBytes &&
            typeof item.etag === "string" && item.etag.length > 0,
          "invalid_object_metadata",
        );
      }
    }
    return { storage, sites, records };
  }
  async function readBytes(record) {
    const { kind, item } = record;
    const result = await call(
      kind === "storage" ? "storage" : "sites",
      kind + ".get",
      kind === "storage"
        ? { bucket: item.bucket, name: item.name }
        : { name: kind === "r2" ? item.key : item.name },
      maxObjectBytes,
    );
    try {
      check(
        kind === "kv" || result.bytes.length === item.size &&
            result.etag === item.etag,
        "source_object_changed",
      );
      return result.bytes;
    } catch (error) {
      result.bytes.fill(0);
      throw error;
    }
  }
  async function read(record, consume) {
    const bytes = await readBytes(record);
    try {
      const digest = hash(bytes);
      if (consume) await consume(bytes, structuredClone(record));
      return digest;
    } finally {
      bytes.fill(0);
    }
  }
  return Object.freeze({
    async captureSelected(
      { prepare, consume, maxKvCacheBytes = 8 * 1024 * 1024 } = {},
    ) {
      check(
        typeof prepare === "function" && typeof consume === "function" &&
          Number.isSafeInteger(maxKvCacheBytes) && maxKvCacheBytes > 0,
        "source_selection_required",
      );
      const before = await catalog(), cached = new Map(), descriptors = [];
      let kvBytes = 0;
      try {
        for (const record of before.records) {
          let contentDigest, size = record.item.size;
          if (record.kind === "kv") {
            contentDigest = await read(record, (bytes) => {
              kvBytes += bytes.length;
              check(kvBytes <= maxKvCacheBytes, "source_kv_cache_limit");
              cached.set(sourceRecordId(record), Buffer.from(bytes));
              size = bytes.length;
            });
          }
          descriptors.push({
            id: sourceRecordId(record),
            metadata: structuredClone(record),
            size,
            ...(contentDigest ? { contentDigest } : {}),
          });
        }
        const selected = await prepare(structuredClone(descriptors));
        check(Array.isArray(selected), "source_selection_invalid");
        const index = new Map(descriptors.map((d) => [d.id, d])),
          seen = new Set();
        for (const id of selected) {
          check(index.has(id) && !seen.has(id), "source_selection_invalid");
          seen.add(id);
        }
        // Fetch at most two objects, then consume in manifest order. Settle
        // every read before failure/cleanup so no task can append after abort.
        for (
          let offset = 0;
          offset < selected.length;
          offset += readConcurrency
        ) {
          const group = selected.slice(offset, offset + readConcurrency).map(
            (id) => index.get(id),
          );
          const results = await Promise.allSettled(
            group.map((descriptor) =>
              descriptor.metadata.kind === "kv"
                ? Promise.resolve(null)
                : readBytes(descriptor.metadata)
            ),
          );
          try {
            const failed = results.find((r) => r.status === "rejected");
            if (failed) throw failed.reason;
            for (let i = 0; i < group.length; i++) {
              const descriptor = group[i];
              await consume(
                descriptor.metadata.kind === "kv"
                  ? cached.get(descriptor.id)
                  : results[i].value,
                structuredClone(descriptor),
              );
            }
          } finally {
            for (const result of results) {
              if (result.status === "fulfilled") result.value?.fill(0);
            }
          }
        }
        const after = await catalog();
        assertCatalogStable(before, after);
        for (const record of after.records.filter((r) => r.kind === "kv")) {
          check(
            await read(record) === hash(cached.get(sourceRecordId(record))),
            "source_kv_changed",
          );
        }
        return {
          status: "incremental_source_verified",
          records: descriptors.length,
          selectedRecords: selected.length,
          skippedObjectReads: descriptors.filter((d) =>
            d.metadata.kind !== "kv" && !seen.has(d.id)
          ).length,
          requests,
          bytes,
          atomicSnapshotCertified: false,
        };
      } finally {
        for (const b of cached.values()) b.fill(0);
        cached.clear();
      }
    },
    async validateReadback({ consume } = {}) {
      check(
        consume === undefined || typeof consume === "function",
        "invalid_source_consumer",
      );
      const before = await catalog();
      const kvDigests = new Map();
      for (const record of before.records) {
        const digest = await read(record, consume);
        if (record.kind === "kv") kvDigests.set(record.item.name, digest);
      }
      const after = await catalog();
      assertCatalogStable(before, after);
      // KV catalogs do not prove value stability. Read every value again.
      for (const record of after.records.filter((r) => r.kind === "kv")) {
        check(
          await read(record) === kvDigests.get(record.item.name),
          "source_kv_changed",
        );
      }
      return {
        status: "source_readback_verified",
        recordsVerified: before.records.length,
        requests,
        bytes,
        backupPersisted: false,
        atomicSnapshotCertified: false,
        liveCaptureEnabled: false,
        productionCoverageVerified: false,
      };
    },
    usage: () => ({ requests, bytes }),
  });
}
