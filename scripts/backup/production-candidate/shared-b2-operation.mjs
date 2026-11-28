import { Buffer } from "node:buffer";
import { boundedHttp, requireSafe as check } from "./http.mjs";
import { sharedLeaseDeadline } from "./shared-lease.mjs";

// One callback, one durable reservation. Providers receive only this fetcher;
// errors, retries and restarts never release or duplicate the reservation.
export async function runSharedB2Operation(input, {
  authority,
  work,
  allowRequest,
  fetcher = fetch,
  now = Date.now,
} = {}) {
  check(
    typeof authority?.reserve === "function" &&
      typeof authority.assertLive === "function" &&
      typeof authority.close === "function" &&
      typeof work === "function" && typeof allowRequest === "function" &&
      Number.isSafeInteger(input?.maxUploadBytes) && input.maxUploadBytes >= 0,
    "shared_b2_dependencies_required",
  );
  const startedAt = now();
  const reservation = await authority.reserve(input);
  if (!reservation.execute) {
    return { executed: false, status: reservation.status };
  }
  const grant = reservation.grant,
    binding = {
      participant: input.participant,
      accountReference: input.accountReference,
      operationId: input.operationId,
    };
  let transport, uploadedBytes = 0, timer, closed = false;
  try {
    const localDeadline = sharedLeaseDeadline(input, grant, startedAt, now());
    const assertLive = async () => {
      check(
        !closed && now() < localDeadline &&
          (await authority.assertLive(binding)).live === true,
        "shared_b2_lease_closed",
      );
    };
    transport = boundedHttp({
      maxRequests: grant.maxRequests,
      maxBytes: grant.maxDownloadBytes,
      timeoutMs: Math.min(15000, localDeadline - now()),
      fetcher: async (url, options) => {
        await assertLive();
        return fetcher(url, options);
      },
    });
    timer = setTimeout(() => {
      closed = true;
      transport.close();
    }, localDeadline - now());
    const meteredFetch = async (url, options = {}) => {
      check(!closed && typeof url === "string", "shared_b2_request_required");
      const target = new URL(url);
      check(
        target.protocol === "https:" && !target.username && !target.password &&
          !target.hash &&
          (/^(api\d*|f\d+|pod-[a-z0-9-]+)\.backblazeb2\.com$/.test(
            target.hostname,
          ) ||
            /^pod-[a-z0-9-]+\.backblaze\.com$/.test(target.hostname) ||
            /^s3\.[a-z0-9-]+\.backblazeb2\.com$/.test(target.hostname)) &&
          allowRequest(url, options) === true,
        "shared_b2_destination_rejected",
      );
      // Reject unbounded streams/FormData/Request bodies before I/O. Callers
      // already hold encrypted byte arrays or small JSON metadata bodies.
      const body = options.body;
      check(
        body === undefined || body === null || typeof body === "string" ||
          body instanceof Uint8Array || body instanceof ArrayBuffer,
        "shared_b2_body_must_be_bounded",
      );
      const size = body == null
        ? 0
        : typeof body === "string"
        ? Buffer.byteLength(body)
        : body.byteLength;
      check(
        uploadedBytes + size <= grant.maxUploadBytes,
        "shared_b2_upload_limit",
      );
      uploadedBytes += size; // Failed/ambiguous attempts count in full.
      const response = await transport.request(url, {
        ...options,
        redirect: "error",
      }, Math.min(grant.maxDownloadBytes, 64 * 1024 * 1024));
      await assertLive();
      // The aggregate download cap includes metadata, failed attempts and readback.
      const headers = new Headers(response.headers);
      const declared = headers.get("content-length");
      // Do not hide a provider identity/length failure from existing recovery code.
      check(
        options.method === "HEAD" || headers.has("content-encoding") ||
          declared === null ||
          /^\d+$/.test(declared) && Number(declared) === response.bytes.length,
        "shared_b2_response_length_mismatch",
      );
      headers.delete("content-encoding");
      if (options.method !== "HEAD") {
        headers.set("content-length", String(response.bytes.length));
      }
      const result = new Response(response.bytes, {
        status: response.status,
        headers,
      });
      response.bytes.fill(0);
      return result;
    };
    const value = await work({ fetcher: meteredFetch, assertLive });
    await assertLive();
    return {
      executed: true,
      status: "shared_b2_completed",
      value,
      usage: { ...transport.usage(), uploadedBytes },
      earlyAlertRequired: reservation.earlyAlertRequired === true,
    };
  } finally {
    closed = true;
    clearTimeout(timer);
    transport?.close();
    check(
      (await authority.close(binding)).closed === true,
      "shared_closure_confirmation_pending",
    );
  }
}
