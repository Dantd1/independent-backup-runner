import { createHmac, randomUUID } from "node:crypto";
import { requireSafe as check } from "./http.mjs";
import { limitedBody } from "./limited-body.mjs";
export function createCoordinatorClient(
  { url, key, fetcher = fetch, now = Date.now, localTest = false },
) {
  const base = new URL(url);
  check(
    base.pathname === "/" && !base.username && !base.password && !base.search &&
      !base.hash &&
      (base.protocol === "https:" ||
        localTest && base.hostname === "127.0.0.1" &&
          base.protocol === "http:"),
    "coordinator_endpoint_rejected",
  );
  check(Buffer.isBuffer(key) && key.length >= 32, "coordinator_key_required");
  const secret = Buffer.from(key);
  let closed = false;
  const call = async (path, input = {}) => {
    check(!closed, "coordinator_client_closed");
    const timestamp = String(now()),
      nonce = randomUUID(),
      body = JSON.stringify(input);
    check(Buffer.byteLength(body) <= 16384, "coordinator_body_limit");
    const signature = createHmac("sha256", secret).update(
      "xfinder-backup-coordinator-v1\n" + timestamp + "\n" + nonce + "\n" +
        path + "\n" + body,
    ).digest("hex");
    const response = await fetcher(new URL(path, base).href, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: {
        "content-type": "application/json",
        "x-coordinator-time": timestamp,
        "x-coordinator-nonce": nonce,
        "x-coordinator-signature": signature,
      },
      body,
    });
    const bytes = Buffer.from(await limitedBody(response, 65536));
    try {
      const result = JSON.parse(bytes.toString());
      if (!response.ok || response.redirected) {
        throw Object.assign(Error("coordinator_remote_denied"), {
          safeCode: "coordinator_remote_denied",
          remoteStatus: response.status,
          remoteCode: /^[a-z_]{1,100}$/.test(result.code || result.status || "")
            ? (result.code || result.status)
            : undefined,
        });
      }
      return result;
    } finally {
      bytes.fill(0);
    }
  };
  return {
    call,
    close() {
      closed = true;
      secret.fill(0);
    },
  };
}
