import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import postgres from "postgres";
import { DATABASE_CATALOG_SQL } from "../core.mjs";
import {
  assertMetadataOnly,
  productionContract,
  validateBindings,
} from "./policy.mjs";
import { requireSafe } from "./http.mjs";
import {
  readRestrictedContext,
  RESTRICTED_SCHEMAS,
} from "./restricted-dump.mjs";
async function verifyClient(binary, spawnProcess, timeoutMs) {
  return await new Promise((resolve, reject) => {
    let child, output = "", done = false;
    const fail = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      child?.kill("SIGKILL");
      reject(
        Object.assign(Error("native_client_version_rejected"), {
          safeCode: "native_client_version_rejected",
        }),
      );
    };
    const timer = setTimeout(fail, Math.min(timeoutMs, 15000));
    try {
      child = spawnProcess(binary, ["--version"], {
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: Object.fromEntries(
          ["PATH", "SystemRoot", "SYSTEMROOT", "WINDIR"].filter((k) =>
            process.env[k]
          ).map((k) => [k, process.env[k]]),
        ),
      });
    } catch {
      return fail();
    }
    child.stderr?.resume();
    child.once("error", fail);
    child.stdout.on("data", (c) => {
      output += c.toString();
      if (output.length > 1024) fail();
    });
    child.once("close", (code) => {
      if (done) return;
      if (code !== 0 || !/^pg_dump \(PostgreSQL\) 17\./.test(output)) {
        return fail();
      }
      done = true;
      clearTimeout(timer);
      resolve();
    });
  });
}
function connectionOptions(config, connection) {
  const c = productionContract(config.anchors);
  validateBindings(c, config.observed);
  const p = c.production, role = config.observed.credentials.database.issuerId;
  return targetConnection(p.projectRef, role, connection, "production");
}
function targetConnection(projectRef, role, connection, environment) {
  requireSafe(
    /^[a-zA-Z0-9_-]{1,63}$/.test(role) && connection?.database === "postgres" &&
      connection.port === 5432 &&
      Buffer.isBuffer(connection.password) && connection.password.length > 0,
    "native_connection_rejected",
  );
  const direct = connection.host === `db.${projectRef}.supabase.co` &&
    connection.user === role;
  const pooler =
    /^[a-z0-9-]+\.pooler\.supabase\.com$/.test(connection.host || "") &&
    connection.user === role + "." + projectRef;
  requireSafe(direct || pooler, "native_project_or_session_pooler_rejected");
  return {
    host: connection.host,
    port: 5432,
    user: connection.user,
    database: "postgres",
    password: Buffer.from(connection.password),
    environment,
  };
}
export async function createNativeDatabase(config, options = {}) {
  return openNativeDatabase(
    connectionOptions(config, options.connection),
    options,
  );
}
export async function createStagingNativeDatabase(metadata, options = {}) {
  assertMetadataOnly(metadata);
  requireSafe(
    metadata?.environment === "staging" &&
      metadata.projectRef === "qlwmpfdvctjutstrfloo" &&
      /^xfinder_db_bak_stg_\d{8}_[a-f0-9]{8}$/.test(metadata.role || ""),
    "native_staging_target_rejected",
  );
  return openNativeDatabase(
    targetConnection(
      metadata.projectRef,
      metadata.role,
      options.connection,
      "staging",
    ),
    options,
  );
}
async function openNativeDatabase(
  c,
  {
    caFile,
    binary = "/usr/bin/pg_dump",
    timeoutMs = 120000,
    spawnProcess = spawn,
    sqlFactory = postgres,
    includeRecoveryContext = false,
    dumpProfile = "legacy-v1",
  } = {},
) {
  requireSafe(
    ["legacy-v1", "restricted-v1"].includes(dumpProfile) &&
      (dumpProfile !== "restricted-v1" ||
        (c.environment === "production" && includeRecoveryContext)),
    "native_dump_profile_rejected",
  );
  requireSafe(
    path.isAbsolute(caFile || "") && path.isAbsolute(binary) &&
      /^pg_dump(?:\.exe)?$/.test(path.basename(binary)) &&
      Number.isSafeInteger(timeoutMs) && timeoutMs > 0,
    "native_runtime_paths_or_deadline_required",
  );
  let ca;
  try {
    ca = await readFile(caFile, "utf8");
    requireSafe(
      ca.includes("-----BEGIN CERTIFICATE-----"),
      "native_ca_required",
    );
  } catch {
    c.password.fill(0);
    throw Object.assign(Error("native_ca_unavailable"), {
      safeCode: "native_ca_unavailable",
    });
  }
  let sql;
  try {
    await verifyClient(binary, spawnProcess, timeoutMs);
  } catch (error) {
    c.password.fill(0);
    throw error;
  }
  try {
    sql = sqlFactory({
      host: c.host,
      port: c.port,
      username: c.user,
      password: c.password.toString("utf8"),
      database: c.database,
      ssl: { ca, rejectUnauthorized: true },
      max: 1,
      prepare: false,
      connect_timeout: 15,
      idle_timeout: 20,
      connection: {
        default_transaction_read_only: "on",
        statement_timeout: String(timeoutMs),
        application_name: "xfinder-independent-backup-candidate",
      },
    });
  } catch {
    c.password.fill(0);
    throw Object.assign(Error("native_sql_start_failed"), {
      safeCode: "native_sql_start_failed",
    });
  }
  let closed = false;
  let restrictedSnapshot;
  const activeAborts = new Set();
  return {
    dumpProfile,
    sql,
    async contextReader(tx, { snapshot } = {}) {
      if (dumpProfile === "restricted-v1") {
        requireSafe(
          /^[0-9A-F]+-[0-9A-F]+-[0-9]+$/i.test(snapshot || ""),
          "restricted_context_snapshot_required",
        );
      }
      const roles = await tx.unsafe(
        "select rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls,rolvaliduntil from pg_roles where rolname !~ '^pg_' order by rolname limit 1001",
      );
      const memberships = await tx.unsafe(
        "select parent.rolname as parent,member.rolname as member,m.admin_option,m.inherit_option,m.set_option from pg_auth_members m join pg_roles parent on parent.oid=m.roleid join pg_roles member on member.oid=m.member order by 1,2 limit 5001",
      );
      requireSafe(
        roles.length <= 1000 && memberships.length <= 5000,
        "native_role_context_limit",
      );
      const base = {
        contextFormat: c.environment + "-postgres-roles-v1",
        roles,
        memberships,
      };
      if (!includeRecoveryContext) return base;
      const [{ catalog }] = await tx.unsafe(DATABASE_CATALOG_SQL);
      requireSafe(
        Array.isArray(catalog?.tables) && catalog.tables.length <= 2000,
        "native_catalog_limit",
      );
      const counts = [];
      const quote = (value) => '"' + value.replaceAll('"', '""') + '"';
      const managed = dumpProfile === "restricted-v1"
        ? await readRestrictedContext(tx)
        : undefined;
      for (const table of managed?.dataTables ?? catalog.tables) {
        const [{ rows }] = await tx.unsafe(
          `select count(*)::text as rows from ${quote(table[0])}.${
            quote(table[1])
          }`,
        );
        counts.push({ schema: table[0], name: table[1], rows });
      }
      const extensionFunctions = await tx.unsafe(
        "select n.nspname,p.proname,pg_get_function_identity_arguments(p.oid) as arguments,pg_get_userbyid(p.proowner) as owner from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('public','private','auth','storage','supabase_migrations') and exists(select 1 from pg_depend d where d.classid='pg_proc'::regclass and d.objid=p.oid and d.deptype='e')",
      );
      restrictedSnapshot = dumpProfile === "restricted-v1"
        ? snapshot
        : undefined;
      return {
        ...base,
        format: "xfinder-postgres-context-v1",
        environment: c.environment,
        projectRef: c.host.startsWith("db.")
          ? c.host.split(".")[1]
          : c.user.split(".").at(-1),
        catalog,
        counts,
        roles: roles.filter((role) => role.rolname !== "postgres"),
        extensionFunctions,
        excludedTableData: ["vault.*", "net.*", "cron.*", "pgsodium.*"],
        passwordsExportedAsRoles: false,
        ...(managed ? { dumpProfile, managed } : {}),
      };
    },
    dump(
      snapshot,
      { signal, maxBytes, transactionReadOnly, excludeSchemas } = {},
    ) {
      requireSafe(
        !closed && !signal?.aborted && transactionReadOnly === true &&
          /^[0-9A-F]+-[0-9A-F]+-[0-9]+$/i.test(snapshot) &&
          Number.isSafeInteger(maxBytes) && maxBytes > 0 &&
          JSON.stringify(excludeSchemas) ===
            JSON.stringify(["vault", "net", "cron", "pgsodium"]),
        "native_dump_contract_rejected",
      );
      requireSafe(
        dumpProfile !== "restricted-v1" || restrictedSnapshot === snapshot,
        "restricted_context_required_before_dump",
      );
      restrictedSnapshot = undefined;
      const env = {
        ...Object.fromEntries(
          ["PATH", "SystemRoot", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"].filter(
            (k) => process.env[k],
          ).map((k) => [k, process.env[k]]),
        ),
        PGHOST: c.host,
        PGPORT: String(c.port),
        PGUSER: c.user,
        PGPASSWORD: c.password.toString("utf8"),
        PGDATABASE: c.database,
        PGSSLMODE: "verify-full",
        PGSSLROOTCERT: caFile,
        PGGSSENCMODE: "disable",
        PGCONNECT_TIMEOUT: "15",
        PGOPTIONS:
          `-c default_transaction_read_only=on -c statement_timeout=${timeoutMs}`,
      };
      const args = [
        "--format=custom",
        "--compress=6",
        "--no-password",
        "--lock-wait-timeout=30s",
        "--snapshot=" + snapshot,
        ...(dumpProfile === "restricted-v1"
          ? RESTRICTED_SCHEMAS.map((s) => "--exclude-schema=" + s)
          : excludeSchemas.map((s) => "--exclude-table-data=" + s + ".*")),
      ];
      return new Promise((resolve, reject) => {
        let child, size = 0, settled = false;
        const chunks = [];
        const clean = () => {
          activeAborts.delete(abort);
          clearTimeout(timer);
          signal?.removeEventListener("abort", abort);
          for (const b of chunks) b.fill(0);
        };
        const fail = (code) => {
          if (settled) return;
          settled = true;
          child?.kill("SIGKILL");
          clean();
          reject(Object.assign(Error(code), { safeCode: code }));
        };
        const abort = () => fail("native_dump_aborted"),
          timer = setTimeout(() => fail("native_dump_deadline"), timeoutMs);
        signal?.addEventListener("abort", abort, { once: true });
        activeAborts.add(abort);
        try {
          child = spawnProcess(binary, args, {
            env,
            shell: false,
            windowsHide: true,
            stdio: ["ignore", "pipe", "pipe"],
          });
        } catch {
          return fail("native_dump_start_failed");
        }
        // Never log stderr: it can contain connection details or database content.
        child.stderr?.resume();
        child.once("error", () => fail("native_dump_process_failed"));
        child.stdout.on("data", (chunk) => {
          if (settled) return;
          size += chunk.length;
          if (size > maxBytes) return fail("native_dump_size_limit");
          chunks.push(Buffer.from(chunk));
        });
        child.once("close", (code) => {
          if (settled) return;
          if (code !== 0 || size === 0) return fail("native_dump_failed");
          const bytes = Buffer.concat(chunks);
          if (bytes.subarray(0, 5).toString() !== "PGDMP") {
            bytes.fill(0);
            return fail("native_dump_format_rejected");
          }
          settled = true;
          clean();
          resolve(bytes);
        });
      });
    },
    async close() {
      closed = true;
      for (const abort of [...activeAborts]) abort();
      try {
        await sql.end({ timeout: 5 });
      } finally {
        c.password.fill(0);
      }
    },
  };
}
