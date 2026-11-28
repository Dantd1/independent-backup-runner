import { capacityDecision, preflightCandidate } from "./policy.mjs";
import { requireSafe as check } from "./http.mjs";
import { createSourceReaders } from "./sources.mjs";
import { batchBudget, createBatchWriter, planBatches } from "./batches.mjs";

// Upload complete reusable packs, never a snapshot. A later normal capture
// must recatalog sources, take a fresh database snapshot and verify retention.
export async function seedSourceBatches(config, {
  request,
  destination,
  recipient,
  keyVersion,
  now = Date.now(),
  retainUntil,
  sourceLimits,
  maxUploadBytes,
  maxNewPacks,
  batchOptions = {},
} = {}) {
  const q = config.quota;
  check(
    preflightCandidate({
      ...config,
      quota: {
        ...q,
        newCiphertextBytes: 0,
        plannedReadbackBytes: 0,
        plannedRestoreBytes: 0,
      },
    }, now).status === "preparation_contract_verified",
    "seed_preflight_rejected",
  );
  check(
    Number.isSafeInteger(maxNewPacks) && maxNewPacks > 0 &&
      maxNewPacks <= 4096 &&
      Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0 &&
      Number.isSafeInteger(sourceLimits?.maxBytes) &&
      sourceLimits.maxBytes > 0 &&
      sourceLimits.maxBytes <= q.captureReadBytes,
    "seed_limits_required",
  );
  const source = createSourceReaders(config, {
    ...sourceLimits,
    request,
    now: () => now,
  });
  let writer,
    selected = [],
    missing = 0,
    existing = 0,
    forecast,
    totalPacks = 0;
  try {
    const sourceUsage = await source.captureSelected({
      maxKvCacheBytes: sourceLimits.maxKvCacheBytes,
      prepare: async (descriptors) => {
        const plan = planBatches(config, descriptors, {
          ...batchOptions,
          keyVersion,
        });
        totalPacks = plan.packs.length;
        const classB = Math.min(q.b2.remaining.classB, q.b2.planned.classB);
        // Reserve bounded metadata traffic for all probes before any payload.
        const probeBytes = plan.packs.length * 16384;
        check(
          plan.packs.length <= classB && probeBytes <= q.downloadRemainingBytes,
          "seed_probe_budget_rejected",
        );
        const absent = [];
        for (const p of plan.packs) {
          const ref = await destination.inspect(p.name);
          check(
            !ref || ref.name === p.name && Number.isSafeInteger(ref.size) &&
                ref.size > 0 && ref.size <= p.cipherUpperBytes,
            "seed_existing_pack_rejected",
          );
          if (ref) existing++;
          else absent.push(p);
        }
        missing = absent.length;
        const budget = {
          downloadRemainingBytes: q.downloadRemainingBytes - probeBytes,
          uploadRemainingBytes: maxUploadBytes,
          storedBytes: q.storedBytes,
          retentionGrowthBytes: q.retentionGrowthBytes,
          remainingClassB: classB - plan.packs.length,
          remainingClassC: Math.min(q.b2.remaining.classC, q.b2.planned.classC),
          metadataBytesPerRequest: 16384,
        };
        const partial = (packs) => ({
          ...plan,
          packs,
          records: packs.reduce((n, p) => n + p.descriptors.length, 0),
        });
        for (const p of absent) {
          if (selected.length >= maxNewPacks) break;
          const candidate = [...selected, p];
          const next = batchBudget(
            partial(candidate),
            candidate.map(() => null),
            {
              ...budget,
              manifestPlainLimit: 4096 + candidate.length * 4096,
            },
          );
          if (next.allowed) {
            selected = candidate;
            forecast = next;
          }
        }
        if (!selected.length) return [];
        const executionQuota = {
          ...q,
          newCiphertextBytes: forecast.newCipherUpper,
          plannedReadbackBytes: forecast.downloadUpper + probeBytes,
          plannedRestoreBytes: 0,
        };
        check(
          capacityDecision(executionQuota, now).allowed,
          "seed_execution_budget_rejected",
        );
        writer = createBatchWriter(config, {
          plan: partial(selected),
          destination,
          recipient,
          retainUntil,
          maxCipherBytes: forecast.newCipherUpper,
          manifestPlainLimit: 4096 + selected.length * 4096,
          now,
        });
        return selected.flatMap((p) => p.descriptors.map((d) => d.id));
      },
      consume: (() => {
        let packIndex = 0, recordIndex = 0;
        return async (bytes, descriptor) => {
          const pack = selected[packIndex];
          await writer.append(pack, descriptor, bytes);
          if (++recordIndex === pack.descriptors.length) {
            packIndex++;
            recordIndex = 0;
          }
        };
      })(),
    });
    return {
      status: selected.length
        ? "source_batches_preseeded"
        : missing
        ? "seed_window_too_small"
        : "source_batches_already_present",
      totalPacks,
      existingPacks: existing,
      newPacks: selected.length,
      pendingPacks: missing - selected.length,
      sourceUsage,
      forecast: forecast || null,
      snapshotPublished: false,
      databaseCaptured: false,
      recoveryVerified: false,
      productionCoverageVerified: false,
      scheduleEnabled: false,
      fullServiceRpoRtoCertified: false,
    };
  } finally {
    // No manifest is ever published by this phase, even after successful uploads.
    writer?.abort();
  }
}
