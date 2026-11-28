import * as age from "age-encryption";
import { createHash, randomUUID } from "node:crypto";
import {
  assertMetadataOnly,
  productionContract,
  validateBindings,
} from "./policy.mjs";
import { requireSafe as check } from "./http.mjs";
import { stagingArchiveTarget } from "./staging-target.mjs";
const MAGIC = Buffer.from("XFPACK1\n"), FORMAT = "xfinder-packed-v1";
export const BATCH_LAYOUT = "separated-mutable-v1";
const hash = (b) => createHash("sha256").update(b).digest("hex");
const normalized = (v) => JSON.parse(JSON.stringify(v));
function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    return Object.fromEntries(
      Object.keys(v).sort().map((k) => [k, canonical(v[k])]),
    );
  }
  return v;
}
const json = (v) => JSON.stringify(canonical(normalized(v)));
const count = (n) => Number.isSafeInteger(n) && n >= 0;
const scopeOf = (p) => ({
  environment: p.environment,
  projectRef: p.projectRef,
  cfAccount: p.cfAccount,
  r2Bucket: p.r2Bucket,
  kvNamespace: p.kvNamespace,
});
const encryptedBound = (n) => n + 16384 + 16 * (Math.ceil(n / 65536) + 1);
function headerFor(pack, records) {
  return {
    format: FORMAT,
    scope: pack.scope,
    keyVersion: pack.keyVersion,
    catalogDigest: pack.digest,
    records,
  };
}
function indexRecord(d, offset, digest = "0".repeat(64)) {
  return { descriptor: d, offset, size: d.size, sha256: digest };
}
function family(kind) {
  check(
    ["database", "storage", "r2", "kv", "configuration"].includes(kind),
    "batch_descriptor_rejected",
  );
  return ["storage", "r2"].includes(kind) ? "files" : kind;
}
function separated(descriptors) {
  check(
    Array.isArray(descriptors) && descriptors.length > 0 &&
      new Set(descriptors.map((d) => family(d?.metadata?.kind))).size === 1,
    "batch_mutable_family_mixed",
  );
}
export function planBatches(config, descriptors, options) {
  const c = productionContract(config.anchors);
  validateBindings(c, config.observed);
  return planForTarget(c.production, descriptors, options);
}
export function planStagingBatches(target, descriptors, options) {
  return planForTarget(stagingArchiveTarget(target), descriptors, options);
}
function planForTarget(
  target,
  descriptors,
  {
    keyVersion,
    bucketCount = 64,
    targetPlainBytes = 16 * 1024 * 1024,
    maxSinglePlainBytes = 72 * 1024 * 1024,
    maxHeaderBytes = 1024 * 1024,
    maxRecords = 100000,
  } = {},
) {
  check(
    typeof keyVersion === "string" &&
      /^[a-zA-Z0-9_-]{1,64}$/.test(keyVersion) &&
      Number.isSafeInteger(bucketCount) && bucketCount > 0 &&
      bucketCount <= 4096 &&
      [targetPlainBytes, maxSinglePlainBytes, maxHeaderBytes, maxRecords].every(
        (n) => Number.isSafeInteger(n) && n > 0,
      ) && targetPlainBytes <= maxSinglePlainBytes,
    "batch_limits_required",
  );
  check(
    Array.isArray(descriptors) && descriptors.length > 0 &&
      descriptors.length <= maxRecords,
    "batch_records_rejected",
  );
  const scope = scopeOf(target), ids = new Set(), bins = new Map();
  for (const raw of descriptors) {
    assertMetadataOnly(raw.metadata);
    const d = normalized(raw);
    check(
      typeof d.id === "string" && d.id.length > 0 && !ids.has(d.id) &&
        count(d.size) &&
        ["database", "storage", "r2", "kv", "configuration"].includes(
          d.metadata?.kind,
        ),
      "batch_descriptor_rejected",
    );
    ids.add(d.id);
    if (["database", "kv", "configuration"].includes(d.metadata.kind)) {
      check(
        /^[a-f0-9]{64}$/.test(d.contentDigest || ""),
        "batch_content_version_required",
      );
    }
    // Mutable small records must not invalidate large unchanged file packs.
    // Keep the numeric file partitions and wire format for existing readers.
    const packFamily = family(d.metadata.kind);
    const group = packFamily === "files"
      ? String(parseInt(hash(d.id).slice(0, 8), 16) % bucketCount)
      : packFamily;
    if (!bins.has(group)) bins.set(group, []);
    bins.get(group).push(d);
  }
  const packs = [];
  for (
    const [group, list] of [...bins.entries()].sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0
    )
  ) {
    list.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    let current = [], payload = 0, headerBytes = 0;
    const base = Buffer.byteLength(
      json(headerFor({ scope, keyVersion, digest: "0".repeat(64) }, [])),
    );
    function flush() {
      if (!current.length) return;
      const digest = hash(
        json({ format: FORMAT, scope, keyVersion, descriptors: current }),
      );
      const plainBytes = 12 + headerBytes + payload;
      packs.push({
        name: target.prefix + "packs/" + keyVersion + "/" + digest +
          ".age",
        digest,
        keyVersion,
        scope,
        descriptors: current,
        plainBytes,
        headerBytes,
        cipherUpperBytes: encryptedBound(plainBytes),
        group,
      });
      current = [];
      payload = 0;
      headerBytes = 0;
    }
    for (const d of list) {
      let itemBytes = Buffer.byteLength(json(indexRecord(d, payload)));
      let candidateHeader = (current.length ? headerBytes : base) + itemBytes +
        (current.length ? 1 : 0);
      if (
        current.length &&
        (12 + candidateHeader + payload + d.size > targetPlainBytes ||
          candidateHeader > maxHeaderBytes)
      ) {
        flush();
        itemBytes = Buffer.byteLength(json(indexRecord(d, 0)));
        candidateHeader = base + itemBytes;
      }
      check(
        candidateHeader <= maxHeaderBytes &&
          12 + candidateHeader + payload + d.size <= maxSinglePlainBytes,
        "batch_record_too_large",
      );
      current.push(d);
      payload += d.size;
      headerBytes = candidateHeader;
    }
    flush();
  }
  return {
    packs,
    records: descriptors.length,
    keyVersion,
    scope,
    packingLayout: BATCH_LAYOUT,
  };
}
export function batchBudget(
  plan,
  refs,
  {
    downloadRemainingBytes,
    uploadRemainingBytes,
    storedBytes,
    retentionGrowthBytes = 0,
    remainingClassB,
    remainingClassC,
    reserveRestore = false,
    manifestPlainLimit = 8 * 1024 * 1024,
    metadataBytesPerRequest = 4096,
  } = {},
) {
  check(
    Array.isArray(refs) && refs.length === plan.packs.length &&
      [
        downloadRemainingBytes,
        uploadRemainingBytes,
        storedBytes,
        retentionGrowthBytes,
        remainingClassB,
        remainingClassC,
        manifestPlainLimit,
        metadataBytesPerRequest,
      ].every(count),
    "batch_budget_inputs_required",
  );
  const fresh = plan.packs.filter((_, i) => !refs[i]),
    newCipherUpper = fresh.reduce((n, p) => n + p.cipherUpperBytes, 0) +
      encryptedBound(manifestPlainLimit);
  const classB = plan.packs.length + fresh.length * 2 +
    (plan.packs.length - fresh.length) + 2 +
    (reserveRestore ? plan.packs.length + 1 : 0);
  const classC = 2 + (reserveRestore ? 1 : 0),
    maxRequests = plan.packs.length + fresh.length * 4 +
      (plan.packs.length - fresh.length) * 2 + 6 +
      (reserveRestore ? plan.packs.length + 2 : 0);
  const restoreBytes = reserveRestore
    ? plan.packs.reduce(
      (n, p, i) => n + (refs[i]?.size || p.cipherUpperBytes),
      0,
    ) + encryptedBound(manifestPlainLimit)
    : 0;
  const downloadUpper = newCipherUpper + restoreBytes +
    maxRequests * metadataBytesPerRequest;
  const reasons = [];
  if (classB > remainingClassB || classC > remainingClassC) {
    reasons.push("batch_daily_class_budget");
  }
  if (downloadUpper > downloadRemainingBytes) {
    reasons.push("batch_download_window_required");
  }
  if (
    newCipherUpper > uploadRemainingBytes ||
    storedBytes + newCipherUpper + retentionGrowthBytes > 9000000000
  ) reasons.push("batch_storage_budget");
  return {
    allowed: !reasons.length,
    reasons,
    newPacks: fresh.length,
    reusedPacks: plan.packs.length - fresh.length,
    newCipherUpper,
    downloadUpper,
    restoreBytes,
    classB,
    classC,
    maxRequests,
    manifestPlainLimit,
    paidUsageAuthorized: false,
  };
}
export function createBatchWriter(config, options) {
  const c = productionContract(config.anchors);
  validateBindings(c, config.observed);
  return writerForTarget(c.production, options);
}
export function createStagingBatchWriter(target, options) {
  return writerForTarget(stagingArchiveTarget(target), options);
}
function writerForTarget(
  target,
  {
    plan,
    destination,
    recipient,
    retainUntil,
    maxCipherBytes,
    manifestPlainLimit = 8 * 1024 * 1024,
    now = Date.now(),
  } = {},
) {
  check(
    plan?.scope && json(plan.scope) === json(scopeOf(target)) &&
      count(maxCipherBytes) && maxCipherBytes > 0 && retainUntil > now,
    "batch_writer_inputs_required",
  );
  check(
    plan.packingLayout === undefined || plan.packingLayout === BATCH_LAYOUT,
    "batch_layout_rejected",
  );
  if (plan.packingLayout === BATCH_LAYOUT) {
    for (const pack of plan.packs) separated(pack.descriptors);
  }
  const cipher = new age.Encrypter();
  cipher.addRecipient(recipient);
  const refs = new Map(), uploaded = new Set();
  let cipherBytes = 0,
    state = "open",
    busy = false,
    pendingPack,
    pending = [],
    next = 0;
  async function persist(name, clear) {
    const bytes = Buffer.from(await cipher.encrypt(clear));
    let readback;
    try {
      check(
        cipherBytes + bytes.length <= maxCipherBytes,
        "batch_cipher_budget_exceeded",
      );
      cipherBytes += bytes.length;
      const ref = await destination.put(name, bytes, retainUntil);
      readback = await destination.getVersion(ref, bytes.length);
      check(readback.equals(bytes), "batch_cipher_readback_failed");
      return await destination.verifyRetentionVersion(ref, retainUntil);
    } finally {
      bytes.fill(0);
      readback?.fill(0);
    }
  }
  function wipe() {
    for (const b of pending) b.fill(0);
    pending = [];
    pendingPack = undefined;
    next = 0;
  }
  return {
    async reuse(pack, ref) {
      check(
        state === "open" && !busy && !pendingPack && pack.name === ref?.name,
        "batch_state_rejected",
      );
      busy = true;
      try {
        refs.set(pack.name, await destination.retain(ref, retainUntil));
      } catch (e) {
        state = "failed";
        throw e;
      } finally {
        busy = false;
      }
    },
    async append(pack, descriptor, bytes) {
      check(
        state === "open" && !busy && Buffer.isBuffer(bytes) &&
          bytes.length === descriptor.size,
        "batch_state_rejected",
      );
      busy = true;
      try {
        if (!pendingPack) pendingPack = pack;
        check(
          pendingPack.name === pack.name &&
            json(pack.descriptors[next]) === json(descriptor),
          "batch_record_order_rejected",
        );
        check(
          !descriptor.contentDigest || hash(bytes) === descriptor.contentDigest,
          "batch_source_digest_changed",
        );
        pending.push(Buffer.from(bytes));
        next++;
        if (next === pack.descriptors.length) {
          let offset = 0;
          const index = pack.descriptors.map((d, i) => {
            const entry = indexRecord(d, offset, hash(pending[i]));
            offset += d.size;
            return entry;
          });
          const header = Buffer.from(json(headerFor(pack, index)));
          check(header.length === pack.headerBytes, "batch_header_mismatch");
          const prefix = Buffer.alloc(12);
          MAGIC.copy(prefix);
          prefix.writeUInt32BE(header.length, 8);
          const clear = Buffer.concat([prefix, header, ...pending]);
          header.fill(0);
          try {
            check(clear.length === pack.plainBytes, "batch_plain_size_changed");
            refs.set(pack.name, await persist(pack.name, clear));
            uploaded.add(pack.name);
          } finally {
            clear.fill(0);
            wipe();
          }
        }
      } catch (e) {
        state = "failed";
        wipe();
        throw e;
      } finally {
        busy = false;
      }
    },
    async finish() {
      check(
        state === "open" && !busy && !pendingPack &&
          refs.size === plan.packs.length,
        "batch_state_rejected",
      );
      state = "sealing";
      const manifest = Buffer.from(
        json({
          format: "xfinder-batch-snapshot-v1",
          ...(plan.packingLayout ? { packingLayout: plan.packingLayout } : {}),
          scope: plan.scope,
          keyVersion: plan.keyVersion,
          retainUntil,
          records: plan.records,
          packs: plan.packs.map((p) => ({
            ...refs.get(p.name),
            catalogDigest: p.digest,
            records: p.descriptors.length,
          })),
        }),
      );
      try {
        check(manifest.length <= manifestPlainLimit, "batch_manifest_limit");
        const name = target.prefix + "snapshots/" + randomUUID() +
          "/manifest.age";
        const manifestRef = await persist(name, manifest);
        state = "sealed";
        return {
          manifestName: name,
          manifestRef,
          records: plan.records,
          packs: plan.packs.length,
          ...(plan.packingLayout ? { packingLayout: plan.packingLayout } : {}),
          newPacks: uploaded.size,
          reusedPacks: plan.packs.length - uploaded.size,
          cipherBytes,
          recoveryVerified: false,
          productionCoverageVerified: false,
          fullServiceRpoRtoCertified: false,
        };
      } catch (e) {
        state = "failed";
        throw e;
      } finally {
        manifest.fill(0);
      }
    },
    abort() {
      state = "failed";
      wipe();
    },
  };
}
export async function restoreBatchSnapshot(config, options) {
  const c = productionContract(config.anchors);
  validateBindings(c, config.observed);
  return restoreForTarget(c.production, options);
}
export async function restoreStagingBatchSnapshot(target, options) {
  return restoreForTarget(stagingArchiveTarget(target), options);
}
async function restoreForTarget(
  target,
  {
    destination,
    identities,
    manifestRef,
    maxCipherBytes,
    maxPackPlainBytes = 72 * 1024 * 1024,
    maxRecords = 100000,
    consume,
    onVerified,
  } = {},
) {
  check(
    Array.isArray(identities) && identities.length > 0 &&
      count(maxCipherBytes) && maxCipherBytes > 0 &&
      typeof consume === "function" &&
      (onVerified === undefined || typeof onVerified === "function") &&
      typeof manifestRef?.name === "string" &&
      manifestRef.name.startsWith(target.prefix) &&
      /^snapshots\/[a-f0-9-]{36}\/manifest\.age$/.test(
        manifestRef.name.slice(target.prefix.length),
      ),
    "batch_restore_inputs_required",
  );
  const decipher = new age.Decrypter();
  for (const identity of identities) decipher.addIdentity(identity);
  let cipherBytes = 0, records = 0;
  async function decrypt(ref) {
    check(
      count(ref.size) && ref.size > 0 &&
        cipherBytes + ref.size <= maxCipherBytes,
      "batch_restore_bytes_exceeded",
    );
    const bytes = await destination.getVersion(ref, ref.size);
    try {
      cipherBytes += bytes.length;
      check(
        bytes.length === ref.size && cipherBytes <= maxCipherBytes,
        "batch_restore_bytes_exceeded",
      );
      return Buffer.from(await decipher.decrypt(bytes));
    } finally {
      bytes.fill(0);
    }
  }
  const raw = await decrypt(manifestRef);
  let manifest;
  try {
    check(raw.length <= 8 * 1024 * 1024, "batch_manifest_size_rejected");
    try {
      manifest = JSON.parse(raw);
    } catch {
      check(false, "batch_manifest_json_rejected");
    }
  } finally {
    raw.fill(0);
  }
  check(
    manifest.format === "xfinder-batch-snapshot-v1" &&
      json(manifest.scope) === json(scopeOf(target)) &&
      /^[a-zA-Z0-9_-]{1,64}$/.test(manifest.keyVersion) &&
      count(manifest.records) && manifest.records > 0 &&
      manifest.records <= maxRecords && Array.isArray(manifest.packs) &&
      manifest.packs.length <= maxRecords,
    "batch_manifest_rejected",
  );
  check(
    manifest.packingLayout === undefined ||
      manifest.packingLayout === BATCH_LAYOUT,
    "batch_layout_rejected",
  );
  const names = new Set(), recordIds = new Set();
  let declaredRecords = 0;
  for (const ref of manifest.packs) {
    check(
      count(ref.size) && ref.size > 0 &&
        ref.size <= encryptedBound(maxPackPlainBytes) &&
        typeof ref.fileId === "string" && ref.fileId.length > 0 &&
        ref.fileId.length <= 512,
      "batch_pack_cipher_limit",
    );
    check(
      /^[a-f0-9]{64}$/.test(ref.catalogDigest) &&
        ref.name ===
          target.prefix + "packs/" + manifest.keyVersion + "/" +
            ref.catalogDigest + ".age" &&
        !names.has(ref.name) && count(ref.records) && ref.records > 0,
      "batch_pack_reference_rejected",
    );
    names.add(ref.name);
    declaredRecords += ref.records;
  }
  check(declaredRecords === manifest.records, "batch_restore_count_rejected");
  // A cache may commit ciphertext only after its manifest/pack is validated.
  await onVerified?.(manifestRef);
  for (const ref of manifest.packs) {
    const clear = await decrypt(ref);
    try {
      check(
        clear.length <= maxPackPlainBytes && clear.subarray(0, 8).equals(MAGIC),
        "batch_pack_format_rejected",
      );
      const len = clear.readUInt32BE(8);
      check(
        len > 0 && len <= 1024 * 1024 && 12 + len <= clear.length,
        "batch_pack_header_rejected",
      );
      let header;
      try {
        header = JSON.parse(clear.subarray(12, 12 + len));
      } catch {
        check(false, "batch_header_json_rejected");
      }
      check(
        header.format === FORMAT &&
          json(header.scope) === json(manifest.scope) &&
          header.keyVersion === manifest.keyVersion &&
          header.catalogDigest === ref.catalogDigest &&
          Array.isArray(header.records) &&
          header.records.length === ref.records,
        "batch_pack_identity_rejected",
      );
      if (manifest.packingLayout === BATCH_LAYOUT) {
        separated(header.records.map((entry) => entry.descriptor));
      }
      check(
        hash(
          json({
            format: FORMAT,
            scope: header.scope,
            keyVersion: header.keyVersion,
            descriptors: header.records.map((r) => r.descriptor),
          }),
        ) === ref.catalogDigest,
        "batch_catalog_digest_rejected",
      );
      let offset = 0;
      for (const entry of header.records) {
        const d = entry.descriptor;
        assertMetadataOnly(d.metadata);
        check(
          !recordIds.has(d.id) && count(entry.size) && entry.size === d.size &&
            entry.offset === offset && /^[a-f0-9]{64}$/.test(entry.sha256) &&
            12 + len + offset + entry.size <= clear.length,
          "batch_record_bounds_rejected",
        );
        recordIds.add(d.id);
        const bytes = clear.subarray(
          12 + len + offset,
          12 + len + offset + entry.size,
        );
        check(
          hash(bytes) === entry.sha256 &&
            (!d.contentDigest || hash(bytes) === d.contentDigest),
          "batch_restored_content_rejected",
        );
        offset += entry.size;
      }
      check(12 + len + offset === clear.length, "batch_payload_size_rejected");
      await onVerified?.(ref);
      for (const entry of header.records) {
        check(++records <= maxRecords, "batch_restore_record_limit");
        await consume(
          clear.subarray(
            12 + len + entry.offset,
            12 + len + entry.offset + entry.size,
          ),
          normalized(entry.descriptor.metadata),
        );
      }
    } finally {
      clear.fill(0);
    }
  }
  check(records === manifest.records, "batch_restore_count_rejected");
  return {
    status: "batch_snapshot_restored",
    recordsVerified: records,
    packsVerified: names.size,
    cipherBytes,
    productionCoverageVerified: false,
    fullServiceRpoRtoCertified: false,
  };
}
