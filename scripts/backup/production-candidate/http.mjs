import { createHmac } from "node:crypto";
import { Buffer } from "node:buffer";
import {
  productionContract,
  productionSitesOrigin,
  validateBindings,
} from "./policy.mjs";
export const requireSafe = (ok, code) => {
  if (!ok) throw Object.assign(Error(code), { safeCode: code });
};
const failureOperations = new Set([
  "b2_authorize_account",
  "b2_list_file_versions",
  "b2_get_file_info",
  "b2_get_upload_url",
  "b2_update_file_retention",
  "b2_download_file_by_id",
  "b2_upload_file",
  "b2_named_download",
  "other_request",
]);
export function safeHttpDiagnostic(value) {
  if (
    !Number.isInteger(value?.status) || value.status < 100 ||
    value.status > 599 || !failureOperations.has(value.operation)
  ) return undefined;
  return { status: value.status, operation: value.operation };
}
function failureOperation(url) {
  try {
    const u = new URL(url);
    if (
      u.protocol !== "https:" ||
      !(/^(api\d*|f\d+|pod-[a-z0-9-]+)\.backblazeb2\.com$/.test(u.hostname) ||
        /^pod-[a-z0-9-]+\.backblaze\.com$/.test(u.hostname))
    ) return "other_request";
    if (u.pathname.startsWith("/file/")) return "b2_named_download";
    const operation = /^\/b2api\/v\d+\/([^/]+)(?:\/|$)/.exec(u.pathname)?.[1];
    if (failureOperations.has(operation) && operation !== "other_request") {
      return operation;
    }
  } catch { /* Never include untrusted URL details. */ }
  return "other_request";
}
export function boundedHttp(
  { fetcher = fetch, maxRequests, maxBytes, timeoutMs = 15000 } = {},
) {
  requireSafe(
    [maxRequests, maxBytes, timeoutMs].every((n) =>
      Number.isSafeInteger(n) && n > 0
    ),
    "http_limits_required",
  );
  let requests = 0, bytes = 0, closed = false;
  const activeAborts = new Set();
  return {
    async request(
      url,
      options = {},
      limit = maxBytes,
      { allowNotFound = false } = {},
    ) {
      requireSafe(
        !closed && requests < maxRequests && bytes < maxBytes,
        "http_budget_or_closed",
      );
      requireSafe(
        Number.isSafeInteger(limit) && limit > 0 && limit <= maxBytes,
        "http_response_limit_required",
      );
      requests++;
      const abort = new AbortController(),
        timer = setTimeout(() => abort.abort(), timeoutMs);
      activeAborts.add(abort);
      const chunks = [];
      let reader;
      // Race even an injected transport that ignores abort; late responses are cancelled.
      const deadline = new Promise((_, reject) =>
        abort.signal.addEventListener("abort", () =>
          reject(
            Object.assign(Error("http_deadline"), {
              safeCode: "http_deadline",
            }),
          ), { once: true })
      );
      let responseTask, rejectedResponse;
      try {
        responseTask = Promise.resolve().then(() =>
          fetcher(url, { ...options, redirect: "error", signal: abort.signal })
        );
        responseTask.then((r) => {
          if (abort.signal.aborted) {
            r.body?.cancel().catch(() => {});
          }
        }, () => {});
        const response = await Promise.race([responseTask, deadline]);
        if (
          response instanceof Response &&
          (!(response.ok || allowNotFound && response.status === 404) ||
            response.redirected)
        ) {
          rejectedResponse = safeHttpDiagnostic({
            status: response.status,
            operation: failureOperation(url),
          });
          response.body?.cancel().catch(() => {});
        }
        requireSafe(
          response instanceof Response &&
            (response.ok || allowNotFound && response.status === 404) &&
            !response.redirected,
          "http_response_rejected",
        );
        if (options.method === "HEAD" || response.status === 404) {
          response.body?.cancel().catch(() => {});
          return {
            bytes: Buffer.alloc(0),
            headers: response.headers,
            status: response.status,
          };
        }
        reader = response.body?.getReader();
        requireSafe(reader, "http_body_required");
        let size = 0;
        while (true) {
          const { done, value } = await Promise.race([reader.read(), deadline]);
          if (done) {
            break;
          }
          bytes += value.byteLength;
          size += value.byteLength;
          requireSafe(
            bytes <= maxBytes && size <= limit,
            "http_bytes_exceeded",
          );
          chunks.push(Buffer.from(value));
        }
        return {
          bytes: Buffer.concat(chunks),
          headers: response.headers,
          status: response.status,
        };
      } catch (e) {
        abort.abort();
        reader?.cancel().catch(() => {});
        throw Object.assign(Error(e.safeCode || "http_transport_failed"), {
          safeCode: e.safeCode || "http_transport_failed",
          httpDiagnostic: rejectedResponse,
        });
      } finally {
        activeAborts.delete(abort);
        clearTimeout(timer);
        for (const chunk of chunks) chunk.fill(0);
        reader?.releaseLock();
      }
    },
    usage: () => ({ requests, bytes }),
    close: () => {
      closed = true;
      for (const abort of activeAborts) abort.abort();
    },
  };
}
export function createAuthenticatedReadTransport(
  config,
  {
    keys,
    fetcher,
    maxRequests,
    maxBytes,
    timeoutMs,
    operationId,
    now = () => Date.now(),
  } = {},
) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  const observed = structuredClone(config.observed);
  // Keep database-heavy reads near this project's database, without changing
  // the authenticated endpoint or granting the Sites transport a routing header.
  const storageRegion = observed.storageRegion;
  requireSafe(
    storageRegion === undefined || storageRegion === "sa-east-1",
    "storage_region_not_reviewed",
  );
  const http = boundedHttp({ fetcher, maxRequests, maxBytes, timeoutMs });
  const secrets = {};
  for (const source of ["storage", "sites"]) {
    requireSafe(
      Buffer.isBuffer(keys?.[source]) && keys[source].length >= 32,
      "source_signing_key_required",
    );
    secrets[source] = Buffer.from(keys[source]);
  }
  const endpoints = {
    storage:
      `https://${contract.production.projectRef}.supabase.co/functions/v1/production-backup-export`,
    sites: productionSitesOrigin(contract.production) +
      "/internal/production-backup-export",
  };
  let closed = false;
  return {
    async request(input) {
      requireSafe(!closed, "source_transport_closed");
      const { source, operation, ...args } = input || {};
      const allowed = {
        storage: ["metadata", "catalog", "storage.get"],
        sites: ["metadata", "sites.catalog", "r2.get", "kv.get"],
      };
      requireSafe(
        allowed[source]?.includes(operation),
        "source_operation_rejected",
      );
      const fields = operation === "storage.get"
        ? ["bucket", "name"]
        : ["r2.get", "kv.get"].includes(operation)
        ? ["name"]
        : [];
      requireSafe(
        Object.keys(args).length === fields.length &&
          fields.every((k) =>
            typeof args[k] === "string" && args[k].length > 0
          ),
        "source_arguments_rejected",
      );
      const body = JSON.stringify({ operation, ...args }),
        timestamp = String(now());
      const headers = {
        "content-type": "application/json",
        ...(source === "storage" && storageRegion
          ? { "x-region": storageRegion }
          : {}),
        "x-backup-key-id": observed.credentials[source].issuerId,
        "x-backup-time": timestamp,
        ...(operationId ? { "x-backup-operation-id": operationId } : {}),
        "x-backup-signature": createHmac("sha256", secrets[source]).update(
          timestamp + "\n" + body + (operationId ? "\n" + operationId : ""),
        ).digest("hex"),
      };
      const result = await http.request(endpoints[source], {
        method: "POST",
        headers,
        body,
      });
      try {
        requireSafe(
          source !== "storage" || !storageRegion ||
            result.headers.get("x-sb-edge-region") === storageRegion,
          "storage_region_not_honored",
        );
        return new Response(result.bytes, {
          headers: {
            "content-type": result.headers.get("content-type") ||
              "application/octet-stream",
            ...(result.headers.get("etag")
              ? { etag: result.headers.get("etag") }
              : {}),
          },
        });
      } finally {
        result.bytes.fill(0);
      }
    },
    usage: http.usage,
    close() {
      closed = true;
      http.close();
      Object.values(secrets).forEach((b) => b.fill(0));
    },
  };
}
