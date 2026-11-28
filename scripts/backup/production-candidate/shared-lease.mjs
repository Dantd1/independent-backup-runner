import { requireSafe as check } from "./http.mjs";

// Server and client clocks may differ. Start the client's shorter deadline before
// the RPC; remote assertLive still fences every provider request on server time.
export function sharedLeaseDeadline(request, grant, startedAt, at) {
  const duration = grant?.expiresAt - grant?.issuedAt;
  check(
    grant?.participant === request.participant &&
      grant.operationId === request.operationId &&
      grant.accountReference === request.accountReference &&
      grant.maxDownloadBytes === request.maxDownloadBytes &&
      grant.maxRequests === request.maxRequests &&
      grant.maxUploadBytes === (request.maxUploadBytes ?? 0) &&
      Number.isFinite(grant.issuedAt) && Number.isFinite(grant.expiresAt) &&
      Number.isFinite(startedAt) && Number.isFinite(at) && at >= startedAt &&
      Number.isFinite(request.leaseMs) && request.leaseMs > 0 &&
      duration > 0 && duration <= Math.min(request.leaseMs, 25 * 60000) &&
      startedAt + duration > at,
    "shared_b2_live_grant_required",
  );
  return startedAt + duration;
}
