import { productionContract, validateBindings } from "./policy.mjs";
import { assertNativeProfile } from "./native-profile.mjs";
const check = (ok, code) => {
  if (!ok) throw Object.assign(Error(code), { safeCode: code });
};
export const INSPECT_DATABASE_SQL = `select current_user as role,
 current_setting('transaction_read_only') as read_only,
 current_setting('transaction_isolation') as isolation,
 current_setting('server_version_num')::integer as version,
 (select row_to_json(e) from private.xfinder_environment e where id=1) as marker,
 (select jsonb_build_object('super',rolsuper,'bypass',rolbypassrls,
 'createRole',rolcreaterole,'createDb',rolcreatedb,'replication',rolreplication,
 'expires',rolvaliduntil>clock_timestamp()) from pg_roles where rolname=current_user) as privileges,
 (select count(*)::integer from pg_roles r where r.rolname not in (current_user,'pg_read_all_data')
 and pg_has_role(current_user,r.oid,'MEMBER')) as unexpected_memberships,
 (select count(*)::integer from pg_class c join pg_namespace n on n.oid=c.relnamespace
 where n.nspname !~ '^pg_' and n.nspname<>'information_schema' and has_schema_privilege(current_user,n.oid,'USAGE') and
 case when c.relkind='S' then has_sequence_privilege(current_user,c.oid,'USAGE,UPDATE')
 when c.relkind in ('r','p','v','m','f') then has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
 else false end) as write_grants,
 (select count(*)::integer from pg_proc p join pg_namespace n on n.oid=p.pronamespace
 where p.prosecdef and n.nspname not in ('pg_catalog','information_schema')
 and has_schema_privilege(current_user,n.oid,'USAGE') and has_function_privilege(current_user,p.oid,'EXECUTE')) as unsafe_definers,
 (select coalesce(jsonb_agg(n.nspname||'.'||c.relname||':'||c.relkind::text order by n.nspname,c.relname),'[]')
 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname !~ '^pg_' and n.nspname<>'information_schema' and has_schema_privilege(current_user,n.oid,'USAGE') and
 case when c.relkind='S' then has_sequence_privilege(current_user,c.oid,'USAGE,UPDATE')
 when c.relkind in ('r','p','v','m','f') then has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') else false end) as write_objects,
 (select coalesce(jsonb_agg(n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' order by n.nspname,p.proname,p.oid),'[]')
 from pg_proc p join pg_namespace n on n.oid=p.pronamespace where p.prosecdef and n.nspname not in ('pg_catalog','information_schema') and has_schema_privilege(current_user,n.oid,'USAGE') and has_function_privilege(current_user,p.oid,'EXECUTE')) as callable_definers,
 (select coalesce(jsonb_agg(n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' order by n.nspname,p.proname,p.oid),'[]')
 from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('net','cron') and has_schema_privilege(current_user,n.oid,'USAGE') and has_function_privilege(current_user,p.oid,'EXECUTE')) as native_functions,
 (select coalesce(bool_or(has_schema_privilege(current_user,n.oid,'USAGE') and has_table_privilege(current_user,c.oid,'SELECT')),false) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('vault','pgsodium') and c.relkind in ('r','v','m')) as vault_read`;

// SQL connection and pg_dump transport are supplied by a future authorized runtime.
// No connection string, spawn, environment-variable reader or staging imports here.
export async function withDatabaseSnapshot(
  config,
  { sql, dump, maxDumpBytes, contextReader, heartbeatMs = 30000 },
  consume,
) {
  const contract = productionContract(config.anchors);
  validateBindings(contract, config.observed);
  check(
    typeof sql?.begin === "function" && typeof dump === "function" &&
      typeof consume === "function" && Number.isSafeInteger(maxDumpBytes) &&
      maxDumpBytes > 0 && Number.isSafeInteger(heartbeatMs) &&
      heartbeatMs > 0 && heartbeatMs <= 30000,
    "database_adapter_inputs_required",
  );
  const abort = new AbortController();
  let bytes;
  try {
    return await sql.begin(
      "isolation level repeatable read read only",
      async (tx) => {
        await tx.unsafe(
          "set local row_security=off;set local search_path=pg_catalog",
        );
        const [audit] = await tx.unsafe(INSPECT_DATABASE_SQL);
        check(
          audit?.marker?.environment === "production" &&
            audit.marker.project_ref === contract.production.projectRef &&
            audit.role === config.observed.credentials.database.issuerId,
          "database_source_identity_rejected",
        );
        const rights = audit.privileges;
        // Strict by default. A production-specific review must match every known
        // effective capability exactly; staging approval never crosses this gate.
        assertNativeProfile(config, audit);
        check(
          audit.read_only === "on" && audit.isolation === "repeatable read" &&
            audit.version >= 170000 && audit.version < 180000 && rights &&
            rights.super === false && rights.bypass === true &&
            rights.createRole === false &&
            rights.createDb === false && rights.replication === false &&
            rights.expires === true &&
            audit.unexpected_memberships === 0,
          "database_read_only_audit_rejected",
        );
        const [snapshot] = await tx.unsafe(
          "select pg_export_snapshot() as snapshot, clock_timestamp()::text as captured_at",
        );
        check(
          typeof snapshot?.snapshot === "string" &&
            /^[0-9A-F]+-[0-9A-F]+-[0-9]+$/i.test(snapshot.snapshot) &&
            Number.isFinite(Date.parse(snapshot.captured_at)),
          "database_snapshot_rejected",
        );
        let heartbeatError, busy = false;
        const heartbeat = setInterval(() => {
          if (busy || abort.signal.aborted) return;
          busy = true;
          tx.unsafe("select 1").catch((error) => {
            heartbeatError = error;
            abort.abort();
          }).finally(() => {
            busy = false;
          });
        }, heartbeatMs);
        let recoveryContext;
        try {
          recoveryContext = contextReader
            ? await contextReader(tx, { snapshot: snapshot.snapshot })
            : {};
          bytes = await dump(snapshot.snapshot, {
            signal: abort.signal,
            maxBytes: maxDumpBytes,
            transactionReadOnly: true,
            excludeSchemas: ["vault", "net", "cron", "pgsodium"],
          });
          if (heartbeatError) throw heartbeatError;
        } finally {
          clearInterval(heartbeat);
        }
        check(
          Buffer.isBuffer(bytes) && bytes.length > 0 &&
            bytes.length <= maxDumpBytes,
          "database_dump_limit_rejected",
        );
        // The exporting transaction stays open through consumption; no snapshot can
        // outlive it. The runtime dump must enforce TLS, deadline and bounded output.
        return await consume(bytes, {
          ...recoveryContext,
          kind: "database",
          capturedAt: new Date(snapshot.captured_at).toISOString(),
          snapshotConsistentDatabaseOnly: true,
          globalSnapshotCertified: false,
        });
      },
    );
  } catch (error) {
    throw Object.assign(Error(error.safeCode || "database_snapshot_failed"), {
      safeCode: error.safeCode || "database_snapshot_failed",
    });
  } finally {
    abort.abort();
    bytes?.fill?.(0);
  }
}
