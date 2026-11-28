import { createCoordinatorClient } from "./coordinator-client.mjs";
import { requireSafe as check } from "./http.mjs";

// Role and account are installation bindings, never selected by operation input.
export function createSharedAuthorityClient(
  { participant, accountReference, ...options },
) {
  check(
    ["staging", "vault", "recovery"].includes(participant) &&
      /^[a-z0-9-]{1,100}$/.test(accountReference || ""),
    "shared_client_binding_required",
  );
  const client = createCoordinatorClient(options);
  const call = (method, input) => {
    check(
      input && input.participant === participant &&
        input.accountReference === accountReference,
      "shared_client_operation_binding_rejected",
    );
    return client.call("/consumer/" + participant + "/" + method, input);
  };
  return {
    reserve: (input) => call("reserve", input),
    assertLive: (input) => call("assert", input),
    close: (input) => call("close", input),
    status: (input) => call("status", input),
    dispose: () => client.close(),
  };
}
