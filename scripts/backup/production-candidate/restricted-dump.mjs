// Opt-in only. Legacy staging dumps keep their existing format and permissions.
import { requireSafe as check } from "./http.mjs";
export const RESTRICTED_SCHEMAS = Object.freeze([
  "vault",
  "net",
  "cron",
  "pgsodium",
  "extensions",
  "topology",
]);
const sensitive = new Set(["vault", "net", "cron", "pgsodium"]);
const q = (value) => '"' + value.replaceAll('"', '""') + '"';
const lit = (value) => "'" + value.replaceAll("'", "''") + "'";
export const CONFIG_VIEWS = Object.freeze([
  ["extensions", "spatial_ref_sys", "xfinder_backup_spatial_ref_sys"],
  ["topology", "topology", "xfinder_backup_topology"],
  ["topology", "layer", "xfinder_backup_topology_layer"],
  ["topology", "topology_id_seq", "xfinder_backup_topology_sequence"],
]);
const names = RESTRICTED_SCHEMAS.map(lit).join(",");
// Catalogs only: no Vault values, routine execution or source-side file access.
export const RESTRICTED_METADATA_SQL = `select jsonb_build_object(
 'access',jsonb_build_object(
 'schemaUsage',(select coalesce(jsonb_agg(nspname),'[]') from pg_namespace where nspname in (${names}) and has_schema_privilege(current_user,oid,'USAGE')),
 'schemaCreate',(select count(*) from pg_namespace where nspname !~ '^pg_' and nspname<>'information_schema' and has_schema_privilege(current_user,oid,'CREATE')),
 'memberships',(select count(*) from pg_roles where rolname<>current_user and pg_has_role(current_user,oid,'MEMBER')),
 'sensitiveViews',(with recursive links as (select r.ev_class as origin,d.refobjid as target from pg_rewrite r join pg_depend d on d.classid='pg_rewrite'::regclass and d.objid=r.oid and d.refclassid='pg_class'::regclass where d.refobjid<>r.ev_class), reachable as (select * from links union select r.origin,l.target from reachable r join links l on l.origin=r.target) select count(distinct r.origin) from reachable r join pg_class c on c.oid=r.origin join pg_namespace n on n.oid=c.relnamespace join pg_class t on t.oid=r.target join pg_namespace tn on tn.oid=t.relnamespace where n.nspname not in (${names}) and tn.nspname in ('vault','pgsodium','net','cron') and has_schema_privilege(current_user,n.oid,'USAGE') and has_table_privilege(current_user,c.oid,'SELECT'))),
 'schemas',(select coalesce(jsonb_agg(jsonb_build_object('name',nspname,'owner',pg_get_userbyid(nspowner),'extension',(select e.extname from pg_depend d join pg_extension e on e.oid=d.refobjid where d.classid='pg_namespace'::regclass and d.objid=n.oid and d.deptype='e')) order by nspname),'[]') from pg_namespace n where nspname in (${names})),
 'extensions',(select jsonb_agg(jsonb_build_object('name',e.extname,'version',e.extversion,'schema',n.nspname,'owner',pg_get_userbyid(e.extowner),'dependencies',(select coalesce(jsonb_agg(parent.extname order by parent.extname),'[]') from pg_depend d join pg_extension parent on parent.oid=d.refobjid where d.classid='pg_extension'::regclass and d.objid=e.oid and d.refclassid='pg_extension'::regclass)) order by e.extname) from pg_extension e join pg_namespace n on n.oid=e.extnamespace),
 'roles',(select jsonb_agg(rolname order by rolname) from pg_roles),
 'dataTables',(select coalesce(jsonb_agg(jsonb_build_array(n.nspname,c.relname) order by n.nspname,c.relname),'[]') from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname !~ '^pg_' and n.nspname<>'information_schema' and n.nspname not in (${names}) and c.relkind in ('r','p')),
 'config',(select coalesce(jsonb_agg(jsonb_build_object('extension',e.extname,'schema',n.nspname,'name',c.relname,'kind',c.relkind,'columns',(select jsonb_agg(attname order by attnum) from pg_attribute where attrelid=c.oid and attnum>0 and not attisdropped)) order by n.nspname,c.relname),'[]') from pg_extension e cross join lateral unnest(e.extconfig) o(oid) join pg_class c on c.oid=o.oid join pg_namespace n on n.oid=c.relnamespace where n.nspname in (${names})),
 'uncovered',(select coalesce(jsonb_agg(identity order by identity),'[]') from (
 select n.nspname||'.'||c.relname as identity from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in (${names}) and c.relkind in ('r','p','v','m','S','f') and not exists(select 1 from pg_depend d where d.classid='pg_class'::regclass and d.objid=c.oid and d.deptype='e')
 union all select n.nspname||'.'||p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in (${names}) and not exists(select 1 from pg_depend d where d.classid='pg_proc'::regclass and d.objid=p.oid and d.deptype='e')
 union all select n.nspname||'.'||t.typname from pg_type t join pg_namespace n on n.oid=t.typnamespace where n.nspname in (${names}) and t.typtype in ('e','d','r','m') and not exists(select 1 from pg_depend d where d.classid='pg_type'::regclass and d.objid=t.oid and d.deptype='e')
 ) missing),
 'objects',(select coalesce(jsonb_agg(jsonb_build_object('kind',kind,'schema',schema,'name',name,'arguments',arguments,'owner',owner) order by kind,schema,name,arguments),'[]') from (
 select 'schema' as kind,nspname as schema,'' as name,'' as arguments,pg_get_userbyid(nspowner) as owner from pg_namespace where nspname in (${names})
 union all select case when p.prokind='p' then 'procedure' else 'function' end,n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(p.proowner) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in (${names})
 union all select case when c.relkind='S' then 'sequence' else 'table' end,n.nspname,c.relname,'',pg_get_userbyid(c.relowner) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in (${names}) and c.relkind in ('r','p','v','m','S','f')
 ) objects),
 'acl',(select coalesce(jsonb_agg(jsonb_build_object('kind',kind,'schema',schema,'name',name,'arguments',arguments,'owner',owner,'grantee',grantee,'privilege',privilege,'grantable',grantable) order by kind,schema,name,arguments,grantee,privilege),'[]') from (
 select 'schema' as kind,n.nspname as schema,'' as name,'' as arguments,pg_get_userbyid(n.nspowner) as owner,case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end as grantee,a.privilege_type as privilege,a.is_grantable as grantable from pg_namespace n cross join lateral aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a where n.nspname in (${names})
 union all select case when p.prokind='p' then 'procedure' else 'function' end,n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(p.proowner),case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end,a.privilege_type,a.is_grantable from pg_proc p join pg_namespace n on n.oid=p.pronamespace cross join lateral aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a where n.nspname in (${names})
 union all select case when c.relkind='S' then 'sequence' else 'table' end,n.nspname,c.relname,'',pg_get_userbyid(c.relowner),case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end,a.privilege_type,a.is_grantable from pg_class c join pg_namespace n on n.oid=c.relnamespace cross join lateral aclexplode(coalesce(c.relacl,acldefault(case when c.relkind='S' then 'S'::\"char\" else 'r'::\"char\" end,c.relowner))) a where n.nspname in (${names}) and c.relkind in ('r','p','v','m','S','f')
 ) rights)
) as managed`;

export async function readRestrictedContext(tx) {
  const [{ managed }] = await tx.unsafe(RESTRICTED_METADATA_SQL);
  validateManaged(managed);
  check(
    managed.access?.schemaUsage?.length === 0 &&
      managed.access.schemaCreate === 0 &&
      managed.access.memberships === 0 && managed.access.sensitiveViews === 0,
    "restricted_effective_scope_rejected",
  );
  const configs = [];
  for (const table of managed.config) {
    if (sensitive.has(table.schema)) continue; // Existing explicit exclusion policy.
    const view = CONFIG_VIEWS.find((v) =>
      v[0] === table.schema && v[1] === table.name
    );
    check(view, "restricted_configuration_uncovered");
    const viewColumns = await tx.unsafe(
      `select attname,pg_get_viewdef(attrelid,true) as definition from pg_attribute where attrelid=${
        lit("private." + q(view[2]))
      }::regclass and attnum>0 and not attisdropped order by attnum`,
    );
    check(
      JSON.stringify(viewColumns.map((c) => c.attname)) ===
        JSON.stringify(
          table.kind === "S" ? ["last_value", "is_called"] : table.columns,
        ),
      "restricted_configuration_view_columns_drift",
    );
    const normalize = (sql) => sql.replace(/[\s"]/g, "");
    const projection = table.kind === "S"
      ? "last_value::text AS last_value,is_called"
      : table.columns.join(",");
    check(
      typeof viewColumns[0]?.definition === "string" &&
        normalize(viewColumns[0].definition) ===
          normalize(`SELECT ${projection} FROM ${table.schema}.${table.name};`),
      "restricted_configuration_view_definition_drift",
    );
    // Owner views expose only these four non-secret relations; no schema USAGE.
    const rows = await tx.unsafe(
      `select * from private.${q(view[2])} limit 12001`,
    );
    check(
      rows.length <= 12000 && (table.kind !== "S" || rows.length === 1),
      "restricted_configuration_limit",
    );
    configs.push({ ...table, rows: rows.map((row) => ({ ...row })) });
  }
  const result = {
    format: "xfinder-restricted-managed-v1",
    ...managed,
    configs,
  };
  check(
    Buffer.byteLength(JSON.stringify(result)) <= 16 * 1024 * 1024,
    "restricted_context_limit",
  );
  return result;
}

function validateManaged(m) {
  check(
    m && Array.isArray(m.schemas) && m.schemas.length <= 6 &&
      m.schemas.every((s) =>
        RESTRICTED_SCHEMAS.includes(s.name) && typeof s.owner === "string"
      ) &&
      Array.isArray(m.extensions) && m.extensions.length <= 100 &&
      m.extensions.every((e) =>
        typeof e.name === "string" && typeof e.version === "string" &&
        typeof e.schema === "string" && typeof e.owner === "string" &&
        Array.isArray(e.dependencies)
      ) &&
      Array.isArray(m.uncovered) && m.uncovered.length === 0 &&
      Array.isArray(m.config) && m.config.length <= 30 &&
      m.config.every((t) =>
        sensitive.has(t.schema) || (Array.isArray(t.columns) &&
          CONFIG_VIEWS.some((v) => v[0] === t.schema && v[1] === t.name) &&
          t.kind === (t.name === "topology_id_seq" ? "S" : "r"))
      ) &&
      Array.isArray(m.roles) && m.roles.length <= 1000 &&
      m.roles.every((r) => typeof r === "string") &&
      Array.isArray(m.dataTables) && m.dataTables.length <= 2000 &&
      m.dataTables.every((t) =>
        Array.isArray(t) && t.length === 2 && !RESTRICTED_SCHEMAS.includes(t[0])
      ),
    "restricted_managed_inventory_rejected",
  );
  check(
    Array.isArray(m.objects) && m.objects.length <= 20000 &&
      Array.isArray(m.acl) && m.acl.length <= 100000,
    "restricted_managed_inventory_rejected",
  );
}

export function restrictedBootstrapSql(m) {
  validateManaged(m);
  check(
    m.format === "xfinder-restricted-managed-v1",
    "restricted_context_format_rejected",
  );
  const statements = m.schemas.filter((s) => !s.extension).map((s) =>
    `create schema ${q(s.name)} authorization ${q(s.owner)};`
  );
  const pending = m.extensions.filter((e) =>
    RESTRICTED_SCHEMAS.includes(e.schema)
  );
  const installed = new Set(["plpgsql"]);
  // Dependencies outside these schemas are not bootstrapped implicitly.
  while (pending.length) {
    const i = pending.findIndex((e) =>
      e.dependencies.every((d) => installed.has(d))
    );
    check(i >= 0, "restricted_extension_dependency_cycle");
    const [e] = pending.splice(i, 1);
    check(
      e.dependencies.every((d) => m.extensions.some((x) => x.name === d)),
      "restricted_extension_dependency_missing",
    );
    statements.push(
      `set role ${q(e.owner)};`,
      `create extension ${q(e.name)} with schema ${q(e.schema)} version ${
        lit(e.version)
      };`,
      "reset role;",
    );
    installed.add(e.name);
  }
  return statements.join("\n");
}

export function restrictedConfigurationSql(m) {
  validateManaged(m);
  check(
    Array.isArray(m.configs) &&
      m.configs.length ===
        m.config.filter((t) => !sensitive.has(t.schema)).length,
    "restricted_configuration_missing",
  );
  const identities = (values) =>
    values.map((t) => [t.schema, t.name, t.kind]).sort().map((v) =>
      JSON.stringify(v)
    );
  check(
    JSON.stringify(identities(m.configs)) ===
        JSON.stringify(
          identities(m.config.filter((t) => !sensitive.has(t.schema))),
        ) &&
      new Set(identities(m.configs)).size === m.configs.length,
    "restricted_configuration_identity_mismatch",
  );
  const result = [];
  const tables = m.configs.filter((t) => t.kind !== "S").sort((a, b) =>
    CONFIG_VIEWS.findIndex((v) => v[0] === a.schema && v[1] === a.name) -
    CONFIG_VIEWS.findIndex((v) => v[0] === b.schema && v[1] === b.name)
  );
  for (const t of tables) {
    const source = m.config.find((c) =>
      c.schema === t.schema && c.name === t.name
    );
    check(
      CONFIG_VIEWS.some((v) => v[0] === t.schema && v[1] === t.name) &&
        Array.isArray(t.rows) && t.rows.length <= 12000 &&
        t.rows.every((row) =>
          JSON.stringify(Object.keys(row).sort()) ===
            JSON.stringify([...source.columns].sort())
        ),
      "restricted_configuration_rejected",
    );
  }
  // All rows, including modified standard SRIDs, are preserved; no filter or merge.
  if (tables.length) {
    result.push(
      `truncate ${tables.map((t) => `${q(t.schema)}.${q(t.name)}`).join(",")};`,
    );
  }
  for (const t of tables) {
    result.push(
      `insert into ${q(t.schema)}.${
        q(t.name)
      } select * from json_populate_recordset(null::${q(t.schema)}.${
        q(t.name)
      },${lit(JSON.stringify(t.rows))}::json);`,
    );
  }
  for (const t of m.configs.filter((t) => t.kind === "S")) {
    check(
      CONFIG_VIEWS.some((v) => v[0] === t.schema && v[1] === t.name) &&
        t.rows.length === 1 &&
        /^\d+$/.test(String(t.rows[0].last_value)) &&
        typeof t.rows[0].is_called === "boolean",
      "restricted_sequence_rejected",
    );
    result.push(
      `select pg_catalog.setval(${
        lit(`${q(t.schema)}.${q(t.name)}`)
      }::regclass,${lit(String(t.rows[0].last_value))}::bigint,${
        t.rows[0].is_called
      });`,
    );
  }
  return result.join("\n");
}

export function restrictedAclSql(m) {
  validateManaged(m);
  const objects = new Map();
  const keyOf = (a) => {
    check(
      RESTRICTED_SCHEMAS.includes(a.schema) &&
        ["schema", "table", "sequence", "function", "procedure"].includes(
          a.kind,
        ) &&
        typeof a.name === "string" && typeof a.arguments === "string" &&
        typeof a.owner === "string",
      "restricted_acl_object_rejected",
    );
    const identity = a.kind === "schema"
      ? q(a.schema)
      : `${q(a.schema)}.${q(a.name)}` +
        (["function", "procedure"].includes(a.kind) ? `(${a.arguments})` : "");
    return `${a.kind} ${identity}`;
  };
  for (const a of m.objects) {
    objects.set(keyOf(a), { owner: a.owner, rows: [] });
  }
  for (const a of m.acl) {
    check(
      RESTRICTED_SCHEMAS.includes(a.schema) &&
        ["schema", "table", "sequence", "function", "procedure"].includes(
          a.kind,
        ) &&
        [
          "USAGE",
          "CREATE",
          "EXECUTE",
          "SELECT",
          "INSERT",
          "UPDATE",
          "DELETE",
          "TRUNCATE",
          "REFERENCES",
          "TRIGGER",
          "MAINTAIN",
        ].includes(a.privilege) &&
        typeof a.grantee === "string" && typeof a.owner === "string" &&
        typeof a.arguments === "string" &&
        typeof a.grantable === "boolean",
      "restricted_acl_rejected",
    );
    const key = keyOf(a);
    check(objects.has(key), "restricted_acl_object_missing");
    objects.get(key).rows.push(a);
  }
  const sql = [];
  for (const [key, obj] of objects) {
    sql.push(
      `alter ${key} owner to ${q(obj.owner)};`,
      `revoke all on ${key} from public,${m.roles.map(q).join(",")} cascade;`,
    );
    for (const a of obj.rows) {
      sql.push(
        `grant ${a.privilege} on ${key} to ${
          a.grantee === "PUBLIC" ? "public" : q(a.grantee)
        }${a.grantable ? " with grant option" : ""};`,
      );
    }
  }
  return sql.join("\n");
}

export function compareManagedMetadata(expected, actual) {
  validateManaged(expected);
  validateManaged(actual);
  const canonical = (v) =>
    JSON.stringify(v.map((x) => JSON.stringify(x)).sort());
  for (
    const field of [
      "schemas",
      "extensions",
      "objects",
      "acl",
      "config",
      "roles",
      "dataTables",
    ]
  ) {
    const project = (values) =>
      field === "extensions"
        ? values.map((e) =>
          RESTRICTED_SCHEMAS.includes(e.schema) ? e : ({
            name: e.name,
            version: e.version,
            schema: e.schema,
            dependencies: e.dependencies,
          })
        )
        : values;
    check(
      canonical(project(expected[field])) === canonical(project(actual[field])),
      "restricted_restore_metadata_mismatch_" + field,
    );
  }
}

export function configurationChecks(m) {
  restrictedConfigurationSql(m); // Validate completeness and shape before SQL.
  return m.configs.map((t) => ({
    query: t.kind === "S"
      ? `select jsonb_build_array(jsonb_build_object('last_value',last_value::text,'is_called',is_called)) from ${
        q(t.schema)
      }.${q(t.name)}`
      : `select coalesce(jsonb_agg(to_jsonb(x) order by to_jsonb(x)::text),'[]') from ${
        q(t.schema)
      }.${q(t.name)} x`,
    expected: t.rows,
  }));
}
