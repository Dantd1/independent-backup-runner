import { withLedgerB2Consumer } from "./production-candidate/ledger-consumer.mjs";
import { recoverNativeJwtFromB2 } from "./native-jwt-remote-recovery.mjs";

// Existing decryption/target checks stay in the real recovery implementation.
// The portable operator supplies only an approved operation ID and protected env.
export function recoverNativeJwtThroughLedger(options, ledger) {
  return withLedgerB2Consumer("recovery", {
    ...ledger,
    operation: "remote-recovery",
    work: ({ fetchImpl }) => recoverNativeJwtFromB2({ ...options, fetchImpl }),
  });
}
