import { createHash } from "node:crypto";
import { capacityDecision, preflightCandidate } from "./policy.mjs";
import { requireSafe as check } from "./http.mjs";
import { withDatabaseSnapshot } from "./database.mjs";
import { createSourceReaders } from "./sources.mjs";
import { batchBudget, createBatchWriter, planBatches } from "./batches.mjs";

// No private recovery identity, previous plaintext index or previous manifest is
// required by the unattended writer. Names derive from data catalog versions.
export async function captureIncrementalArchive(
  config,
  {
    native,
    request,
    destination,
    recipient,
    keyVersion,
    now = Date.now(),
    retainUntil,
    maxDumpBytes,
    sourceLimits,
    maxUploadBytes,
    manifestPlainLimit,
    batchOptions = {},
    reserveRestore = false,
  } = {},
) {
  const q = config.quota;
  const probeQuota = {
    ...q,
    newCiphertextBytes: 0,
    plannedReadbackBytes: 0,
    plannedRestoreBytes: 0,
  };
  check(
    preflightCandidate({ ...config, quota: probeQuota }, now).status ===
      "preparation_contract_verified",
    "incremental_probe_preflight_rejected",
  );
  check(
    Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0 &&
      Number.isSafeInteger(maxDumpBytes) && maxDumpBytes > 0 &&
      Number.isSafeInteger(sourceLimits?.maxBytes) &&
      maxDumpBytes + sourceLimits.maxBytes +
            (native?.dumpProfile === "restricted-v1" ? 16 * 1024 * 1024 : 0) <=
        q.captureReadBytes &&
      typeof native?.contextReader === "function",
    "incremental_limits_required",
  );
  let database,
    databaseContext,
    dbDescriptor,
    contextDescriptor,
    writer,
    sealed = false,
    forecast,
    plan,
    databaseTables;
  try {
    await withDatabaseSnapshot(config, {
      sql: native.sql,
      dump: native.dump,
      maxDumpBytes,
      contextReader: native.contextReader,
    }, (bytes, metadata) => {
      databaseTables = metadata.counts?.length;
      database = Buffer.from(bytes);
      if (metadata.dumpProfile === "restricted-v1") {
        databaseContext = Buffer.from(JSON.stringify(metadata));
        check(
          databaseContext.length <= 16 * 1024 * 1024 &&
            bytes.length + databaseContext.length + sourceLimits.maxBytes <=
              q.captureReadBytes,
          "restricted_database_context_budget_rejected",
        );
        contextDescriptor = {
          id: "database-context",
          metadata: {
            kind: "configuration",
            purpose: "database-context",
            dumpProfile: "restricted-v1",
          },
          size: databaseContext.length,
          contentDigest: createHash("sha256").update(databaseContext).digest(
            "hex",
          ),
        };
        metadata = {
          kind: "database",
          capturedAt: metadata.capturedAt,
          dumpProfile: "restricted-v1",
        };
      }
      dbDescriptor = {
        id: "database",
        metadata,
        size: bytes.length,
        contentDigest: createHash("sha256").update(bytes).digest("hex"),
      };
    });
    const source = createSourceReaders(config, {
      ...sourceLimits,
      request,
      now: () => now,
    });
    let newById;
    const sourceProof = await source.captureSelected({
      maxKvCacheBytes: sourceLimits.maxKvCacheBytes,
      prepare: async (descriptors) => {
        plan = planBatches(config, [
          dbDescriptor,
          ...(contextDescriptor ? [contextDescriptor] : []),
          ...descriptors,
        ], {
          ...batchOptions,
          keyVersion,
        });
        check(
          plan.packs.length <= q.b2.planned.classB &&
            plan.packs.length <= q.b2.remaining.classB,
          "incremental_probe_class_budget",
        );
        const refs = [];
        for (const pack of plan.packs) {
          const ref = await destination.inspect(pack.name);
          check(
            !ref || ref.name === pack.name && ref.size <= pack.cipherUpperBytes,
            "incremental_existing_pack_rejected",
          );
          refs.push(ref);
        }
        const limit = manifestPlainLimit ??
          Math.min(8 * 1024 * 1024, 4096 + plan.packs.length * 4096);
        forecast = batchBudget(plan, refs, {
          downloadRemainingBytes: q.downloadRemainingBytes,
          uploadRemainingBytes: maxUploadBytes,
          storedBytes: q.storedBytes,
          retentionGrowthBytes: q.retentionGrowthBytes,
          remainingClassB: Math.min(q.b2.remaining.classB, q.b2.planned.classB),
          remainingClassC: Math.min(q.b2.remaining.classC, q.b2.planned.classC),
          reserveRestore,
          manifestPlainLimit: limit,
        });
        check(forecast.allowed, "incremental_execution_budget_rejected");
        const executionQuota = {
          ...q,
          newCiphertextBytes: forecast.newCipherUpper,
          plannedReadbackBytes: forecast.downloadUpper - forecast.restoreBytes,
          plannedRestoreBytes: forecast.restoreBytes,
        };
        check(
          capacityDecision(executionQuota, now).allowed,
          "incremental_execution_preflight_rejected",
        );
        writer = createBatchWriter(config, {
          plan,
          destination,
          recipient,
          retainUntil,
          maxCipherBytes: forecast.newCipherUpper,
          manifestPlainLimit: limit,
          now,
        });
        newById = new Map();
        const order = [];
        for (let i = 0; i < plan.packs.length; i++) {
          const pack = plan.packs[i];
          if (refs[i]) {
            await writer.reuse(pack, refs[i]);
            continue;
          }
          for (const d of pack.descriptors) {
            if (d.id === "database") await writer.append(pack, d, database);
            else if (d.id === "database-context") {
              await writer.append(pack, d, databaseContext);
            } else {
              newById.set(d.id, pack);
              order.push(d.id);
            }
          }
        }
        return order;
      },
      consume: (bytes, d) => writer.append(newById.get(d.id), d, bytes),
    });
    const result = await writer.finish();
    sealed = true;
    return {
      ...result,
      capturedAt: dbDescriptor.metadata.capturedAt,
      sourceUsage: sourceProof,
      essentialData: {
        databaseCapturedAt: dbDescriptor.metadata.capturedAt,
        filesCapturedAt: new Date(now).toISOString(),
        tables: databaseTables ?? null,
        files: sourceProof.records,
      },
      forecast,
      globalSnapshotCertified: false,
      scheduleEnabled: false,
    };
  } finally {
    database?.fill(0);
    databaseContext?.fill(0);
    if (!sealed) writer?.abort();
  }
}
