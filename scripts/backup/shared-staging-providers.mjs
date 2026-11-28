import { connectProviders } from "./providers.mjs";
import { runSharedB2Operation } from "./production-candidate/shared-b2-operation.mjs";
import { requireSafe } from "./core.mjs";

// Covers files, database/configuration ciphertext and health through the same
// provider. Does not start any capture or install credentials on import.
export function withSharedStagingProviders(config, request, {
  authority,
  work,
  allowRequest,
  fetcher = fetch,
  now = Date.now,
} = {}) {
  requireSafe(
    request?.participant === "staging" && typeof work === "function",
    "shared_staging_binding_required",
  );
  return runSharedB2Operation(request, {
    authority,
    allowRequest,
    fetcher,
    now,
    work: async ({ fetcher: b2Fetcher, assertLive }) => {
      const providers = connectProviders(config, {
        fetcher,
        b2Fetcher,
        requireSharedB2: true,
      });
      try {
        return await work({ providers, assertLive });
      } finally {
        await providers.close();
      }
    },
  });
}
