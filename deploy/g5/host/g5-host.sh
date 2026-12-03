#!/bin/sh
set -eu
umask 077

fail() { printf 'g5-host: %s\n' "$1" >&2; exit 1; }

case "${1:-}" in
  prepare|start-temporal) [ "$#" -eq 1 ] || fail 'usage: g5-host.sh prepare|start-temporal' ;;
  *) fail 'usage: g5-host.sh prepare|start-temporal' ;;
esac

[ "$(id -un)" = gogo-runtime ] || fail 'run as gogo-runtime'
profile=g5rt
context=colima-g5rt
[ "$HOME" = /Users/gogo-runtime ] || fail 'use the gogo-runtime login shell'
runtime_root="$HOME/g5"
socket="$HOME/.colima/$profile/docker.sock"
d() { docker --context "$context" "$@"; }
vm() { colima ssh --profile "$profile" -- "$@"; }

endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$context") || fail 'read Colima Docker context'
[ "$endpoint" = "unix://$socket" ] && [ -S "$socket" ] && [ ! -L "$socket" ] || fail 'Docker socket mismatch'
colima status --profile "$profile" >/dev/null 2>&1 || fail 'Colima g5rt is not running'
[ "$(d info --format '{{.OSType}}')" = linux ] || fail 'Docker daemon unavailable'

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd -P)
case "$repo" in
  "$HOME"/*) ;;
  *) fail 'use the approved release checkout below the runtime home' ;;
esac
: "${PG_NETWORK:?set the G5 private Docker network}"
node -e '
  const [network] = process.argv.slice(1);
  process.exit(/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(network) && !["bridge", "host", "none"].includes(network) ? 0 : 1);
' -- "$PG_NETWORK" || fail 'invalid private network name'

mounts_json() {
  node -e '
    const [first, firstDest, firstWritable, second, secondDest] = process.argv.slice(1);
    console.log(JSON.stringify([["bind", first, firstDest, firstWritable === "true"], ["bind", second, secondDest, false]]));
  ' -- "$@"
}

mount_path() {
  case "$1" in
    /*) ;;
    *) fail 'bind-mount paths must be absolute' ;;
  esac
  case "$1" in
    *,*) fail 'bind-mount paths cannot contain commas' ;;
  esac
}

vm_bind_path() {
  vm_path=$(vm sudo -n realpath -e -- "$1") && [ "$vm_path" = "$1" ] ||
    fail 'bind source does not resolve to the approved path in Colima'
}

runtime_bind_dir() {
  mount_path "$1"
  resolved=$(CDPATH='' cd -- "$1" && pwd -P) || fail 'create the dedicated bind directory'
  mount_path "$resolved"
  case "$resolved" in
    "$runtime_root"/*) ;;
    *) fail 'bind directory must resolve below the approved runtime root' ;;
  esac
  vm_bind_path "$resolved"
  printf '%s\n' "$resolved"
}

network() {
  if ! d network inspect "$PG_NETWORK" >/dev/null 2>&1; then
    [ "$1" = create ] || fail 'PG network missing; run prepare'
    d network create --driver bridge --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 "$PG_NETWORK" >/dev/null
  fi
  d network inspect "$PG_NETWORK" | node -e '
    const assert = require("node:assert/strict");
    const networks = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    assert.equal(networks.length, 1);
    const net = networks[0];
    assert.equal(net.Driver, "bridge");
    assert.equal(net.Scope, "local");
    assert.equal(net.Internal, false);
    assert.deepEqual(net.Options, {"com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"});
    assert.ok(Object.values(net.Containers ?? {}).every(c => ["pg", "g5-temporal"].includes(c.Name)));
  ' 2>/dev/null ||
    fail 'PG network driver, loopback default or membership mismatch'
}

image_id() {
  d image inspect --format '{{.Id}}' "$1" || fail 'preload the pinned release image'
}

exists() { d container inspect "$1" >/dev/null 2>&1; }

check_container() (
  name=$1 image=$2 port=$3 binding=$4 mounts=$5 entrypoint=$6 args=$7 running=$8
  shift 8
  d container inspect "$name" | node -e '
    const assert = require("node:assert/strict");
    const [name, image, network, port, binding, mounts, entry, args, running, user] = process.argv.slice(1);
    const [c] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const ports = { [port]: [{ HostIp: "127.0.0.1", HostPort: binding }] };
    assert.equal(c.Image, image);
    assert.equal(c.HostConfig.NetworkMode, network);
    assert.equal(c.HostConfig.Privileged, false);
    assert.equal(c.HostConfig.PublishAllPorts, false);
    assert.deepEqual(c.HostConfig.PortBindings, ports);
    assert.deepEqual(c.Config.Entrypoint, JSON.parse(entry));
    assert.deepEqual(c.Config.Cmd, JSON.parse(args));
    if (name === "pg") {
      assert.deepEqual(c.Config.Env.filter(e => e.startsWith("PGDATA=")), ["PGDATA=/var/lib/postgresql/data"]);
    } else {
      assert.equal(c.Config.User, user);
    }
    const sorted = rows => rows.map(row => JSON.stringify(row)).sort();
    assert.deepEqual(sorted(c.Mounts.map(m => [m.Type, m.Source, m.Destination, m.RW])), sorted(JSON.parse(mounts)));
    if (running === "true" || c.State.Running) {
      assert.equal(c.State.Running, true);
      assert.deepEqual(Object.keys(c.NetworkSettings.Networks), [network]);
      assert.deepEqual(c.NetworkSettings.Ports, ports);
    }
  ' -- "$name" "$image" "$PG_NETWORK" "$port/tcp" "$binding" "$mounts" "$entrypoint" "$args" "$running" "${1:-}" \
    2>/dev/null || fail "$name image, network, port, mounts, user, entrypoint or state mismatch"
)

start() {
  if [ "$(d container inspect --format '{{.State.Running}}' "$1")" != true ]; then
    d start "$1" >/dev/null || fail "start $1"
  fi
}

pg_admin() {
  # Confirm Mac loopback reaches this cluster before any administrative SQL.
  {
    cat <<'SQL'
SELECT system_identifier::text = :'cluster_id' AS correct_cluster FROM pg_catalog.pg_control_system() \gset
\if :correct_cluster
\else
  \echo PG loopback cluster mismatch
  SELECT 1/0;
\endif
SQL
    cat
  } | psql -X -W -v ON_ERROR_STOP=1 -v cluster_id="$cluster_id" \
    -h 127.0.0.1 -p "$G5_PG_PORT" -U "$G5_BOOTSTRAP_LOGIN" "$@"
}

pg_settings() {
  : "${G5_PGDATA:?set the absolute Mac PGDATA directory}"
  : "${G5_PG_BOOTSTRAP_DIR:?set the dedicated bootstrap password directory}" "${G5_PG_PORT:?set the PG loopback port}"
  node -e 'const p = process.argv[1]; process.exit(/^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535 ? 0 : 1)' -- "$G5_PG_PORT" ||
    fail 'invalid PG loopback port'
  [ "$G5_PG_PORT" != 7233 ] || fail '7233 is reserved for Temporal'
  pgdata=$(runtime_bind_dir "$G5_PGDATA") || exit 1
  bootstrap=$(runtime_bind_dir "$G5_PG_BOOTSTRAP_DIR") || exit 1

  schema_dir="$repo/deploy/g5/temporal"
  [ "$(CDPATH='' cd -- "$schema_dir" && pwd -P)" = "$schema_dir" ] &&
    [ -f "$schema_dir/schema-tools.Dockerfile" ] && [ ! -L "$schema_dir/schema-tools.Dockerfile" ] ||
    fail 'invalid schema image build source'
  pg_image=$(awk '$1 == "FROM" && $2 ~ /^pgvector\/pgvector:.*-pg17@sha256:/ { print $2 }' "$schema_dir/schema-tools.Dockerfile")
  [ -n "$pg_image" ] || fail 'missing PostgreSQL image pin'
  pg_id=$(image_id "$pg_image")

  pg_entry='["sh"]'
  pg_init=$(cat <<'SH'
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  export POSTGRES_PASSWORD_FILE=/run/g5-bootstrap/password
fi
exec docker-entrypoint.sh postgres
SH
  )
  pg_args=$(node -e 'console.log(JSON.stringify(["-ec", process.argv[1]]))' -- "$pg_init")
  pg_mounts=$(mounts_json "$pgdata" /var/lib/postgresql/data true "$bootstrap" /run/g5-bootstrap)
}

check_pg() {
  check_container pg "$pg_id" 5432 "$G5_PG_PORT" "$pg_mounts" "$pg_entry" "$pg_args" "$1"
}

prepare() {
  : "${G5_BOOTSTRAP_LOGIN:?set the PG bootstrap login}" "${G5_RUNTIME_DB:?set the dedicated runtime DB name}"
  : "${TEMPORAL_SECRETS_DIR:?set the schema tool secret directory}"
  node -e '
    const db = process.argv[1];
    const reserved = ["postgres", "template0", "template1", "temporal_persistence", "temporal_visibility"];
    process.exit(/^[a-z][a-z0-9_]{0,62}$/.test(db) && !db.startsWith("pg_") && !reserved.includes(db) ? 0 : 1);
  ' -- "$G5_RUNTIME_DB" ||
    fail 'invalid runtime DB name'
  command -v psql >/dev/null || fail 'install the release PostgreSQL client'
  [ -t 2 ] || fail 'use an interactive terminal for PostgreSQL password prompts'
  pg_settings
  secrets=$(runtime_bind_dir "$TEMPORAL_SECRETS_DIR") || exit 1
  schema_script="$repo/deploy/g5/temporal-schema.sh"
  mount_path "$schema_script"
  [ "$(CDPATH='' cd -- "$repo/deploy/g5" && pwd -P)" = "$repo/deploy/g5" ] &&
    [ -f "$schema_script" ] && [ ! -L "$schema_script" ] || fail 'invalid schema script bind source'
  vm_bind_path "$schema_script"
  admin_image=$(awk '$1 == "FROM" && $2 ~ /^temporalio\/admin-tools:.*@sha256:/ { print $2 }' "$schema_dir/schema-tools.Dockerfile")
  image_id "$admin_image" >/dev/null

  if exists pg; then
    check_pg false
  fi
  if [ ! -s "$pgdata/PG_VERSION" ]; then
    password="$bootstrap/password"
    [ -s "$password" ] && [ -f "$password" ] && [ ! -L "$password" ] &&
      [ "$(stat -f '%u:%Lp' "$password")" = "$(id -u):600" ] || fail 'bootstrap password custody'
    [ -z "$(ls -A "$pgdata")" ] || fail 'PGDATA has contents but no PG_VERSION'
  fi

  # A host-created marker must be visible through the VM at the actual bind source.
  marker=$(mktemp "$pgdata/.g5-host-mapping.XXXXXX") || fail 'write PGDATA mapping marker'
  trap 'rm -f -- "$marker"' EXIT
  trap 'exit 1' HUP INT TERM
  printf '%s\n' "${marker##*/}" >"$marker"
  [ "$(vm sudo -n cat "$marker")" = "${marker##*/}" ] || fail 'PGDATA does not map into Colima g5rt'
  rm -- "$marker"
  trap - EXIT HUP INT TERM

  network create
  if ! exists pg; then
    d create --name pg --pull=never --network "$PG_NETWORK" -p "127.0.0.1:$G5_PG_PORT:5432" \
      --mount "type=bind,src=$pgdata,dst=/var/lib/postgresql/data" \
      --mount "type=bind,src=$bootstrap,dst=/run/g5-bootstrap,readonly" \
      -e "POSTGRES_USER=$G5_BOOTSTRAP_LOGIN" --entrypoint sh "$pg_image" -ec "$pg_init" >/dev/null
  fi
  check_pg false
  d container inspect pg | node -e '
    const [pg] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    process.exit(pg.Config.Env.includes("POSTGRES_USER=" + process.argv[1]) ? 0 : 1);
  ' -- "$G5_BOOTSTRAP_LOGIN" 2>/dev/null || fail 'PG bootstrap login mismatch'
  start pg
  check_pg true
  attempts=0
  until d exec pg pg_isready -q -h 127.0.0.1 -p 5432 -d postgres -U "$G5_BOOTSTRAP_LOGIN"; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 60 ] || fail 'PG readiness timeout'
    sleep 1
  done

  cluster_id=$(d exec --user postgres -e LC_ALL=C pg pg_controldata /var/lib/postgresql/data |
    awk -F ': *' '$1 == "Database system identifier" { print $2 }')
  case "$cluster_id" in ''|*[!0-9]*) fail 'cannot identify the pinned PostgreSQL cluster' ;; esac

  # Validate existing roles and database ACLs before making any database changes.
  pg_admin -d postgres -v runtime_db="$G5_RUNTIME_DB" <<'SQL'
SELECT current_setting('server_version_num')::integer BETWEEN 170000 AND 179999
  AND EXISTS (SELECT FROM pg_available_extensions WHERE name='vector')
  AND NOT EXISTS (SELECT FROM pg_database WHERE datname=:'runtime_db'
    AND (NOT datallowconn OR datdba <> (SELECT oid FROM pg_roles WHERE rolname=current_user)))
  AND NOT EXISTS (SELECT FROM pg_roles
    WHERE rolname IN ('temporal_persistence','temporal_visibility','temporal_persistence_probe','temporal_visibility_probe')
    AND (NOT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
      OR EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid)))
  AND NOT EXISTS (SELECT FROM pg_database d
    WHERE datname IN ('temporal_persistence','temporal_visibility')
      AND (pg_get_userbyid(datdba) <> datname
        OR (NOT datallowconn AND datacl IS NOT NULL)
        OR (datallowconn AND EXISTS (SELECT FROM aclexplode(COALESCE(datacl, acldefault('d', datdba)))
          WHERE grantee <> datdba AND (grantee=0 OR privilege_type <> 'CONNECT' OR is_grantable
            OR grantee <> COALESCE((SELECT oid FROM pg_roles WHERE rolname=d.datname || '_probe'), 0)))))) AS valid \gset
\if :valid
\else
  \echo PG17, vector, database owner, role or PUBLIC ACL mismatch
  SELECT 1/0;
\endif
SELECT format('CREATE DATABASE %I', :'runtime_db')
  WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname=:'runtime_db') \gexec
SQL

  for store in temporal_persistence temporal_visibility; do
    pg_admin -d postgres -v store="$store" <<'SQL'
SET password_encryption = 'scram-sha-256';
SELECT NOT EXISTS (SELECT FROM pg_database WHERE datname=:'store') AS missing \gset
\if :missing
  SELECT format('CREATE ROLE %I LOGIN', :'store') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname=:'store') \gexec
  \password :store
  CREATE DATABASE :"store" OWNER :"store" ALLOW_CONNECTIONS false;
\endif

-- The only recoverable closed state is the one left by CREATE DATABASE.
BEGIN;
SELECT NOT datallowconn AS closed,
  pg_get_userbyid(datdba) = :'store' AND (datallowconn OR datacl IS NULL) AS valid
  FROM pg_database WHERE datname=:'store' \gset
\if :valid
\else
  \echo Temporal database owner or closed ACL mismatch
  SELECT 1/0;
\endif
\if :closed
  REVOKE CONNECT, TEMPORARY ON DATABASE :"store" FROM PUBLIC;
  ALTER DATABASE :"store" ALLOW_CONNECTIONS true;
\endif
COMMIT;
SQL
  done

  DOCKER_BUILDKIT=0 d build --pull=false --network=none \
    -f "$schema_dir/schema-tools.Dockerfile" -t g5-temporal-schema "$schema_dir" >/dev/null
  schema_image=$(image_id g5-temporal-schema)
  versions=$(d run --rm --pull=never --user postgres --network "$PG_NETWORK" -e G5_TEMPORAL_DB_HOST=pg \
    --mount "type=bind,src=$schema_script,dst=/tmp/temporal-schema.sh,readonly" \
    --mount "type=bind,src=$secrets,dst=/run/secrets/temporal,readonly" \
    "$schema_image" sh /tmp/temporal-schema.sh /run/secrets/temporal 2>/dev/null) ||
    fail 'Temporal schema setup failed; check secret custody and both datastores'
  for store in temporal_persistence temporal_visibility; do
    probe="${store}_probe"
    pg_admin -d "$store" -v store="$store" -v probe="$probe" <<'SQL'
SET password_encryption = 'scram-sha-256';
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname=:'probe') AS missing \gset
\if :missing
  BEGIN;
  CREATE ROLE :"probe" LOGIN;
  \password :probe
  GRANT CONNECT ON DATABASE :"store" TO :"probe";
  GRANT USAGE ON SCHEMA public TO :"probe";
  GRANT SELECT ON public.schema_version TO :"probe";
  COMMIT;
\endif
SELECT has_database_privilege(:'probe', current_database(), 'CONNECT')
  AND NOT has_database_privilege(:'probe', current_database(), 'CREATE,TEMPORARY')
  AND has_schema_privilege(:'probe','public','USAGE')
  AND NOT has_schema_privilege(:'probe','public','CREATE')
  AND has_table_privilege(:'probe','public.schema_version','SELECT')
  AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')
      AND (has_table_privilege(:'probe',c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        OR has_any_column_privilege(:'probe',c.oid,'INSERT,UPDATE,REFERENCES')
        OR (c.oid <> 'public.schema_version'::regclass AND has_any_column_privilege(:'probe',c.oid,'SELECT')))) AS valid \gset
\if :valid
\else
  \echo Temporal probe ACL mismatch
  SELECT 1/0;
\endif
SQL
    version=$(psql -XAt -W -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$G5_PG_PORT" -U "$probe" -d "$store" \
      -c 'SELECT curr_version FROM public.schema_version WHERE db_name=current_database()')
    node -e 'process.exit(/^[1-9][0-9]*[.][0-9]+$/.test(process.argv[1]) ? 0 : 1)' -- "$version" ||
      fail "$probe did not read a schema version"
    printf '%s\n' "$versions" | grep -Fx "$store=$version" || fail "$probe schema version mismatch"
  done
  printf 'PostgreSQL published at 127.0.0.1:%s\n' "$G5_PG_PORT"
  printf 'Temporal database ACLs verified\nHOST_PGDATA=%s\n' "$pgdata"
}

wait_temporal() {
  (cd "$repo" && node --input-type=module - <<'JS'
import { setTimeout as sleep } from 'node:timers/promises';
import { Connection } from '@temporalio/client';

const connection = Connection.lazy({ address: '127.0.0.1:7233' });
const end = performance.now() + 60_000;
try {
  while (performance.now() < end) {
    const deadline = Date.now() + Math.min(1_000, end - performance.now());
    const health = await connection.withDeadline(deadline, () =>
      connection.healthService.check({ service: "temporal.api.workflowservice.v1.WorkflowService" })).catch(() => undefined);
    // gRPC health ServingStatus.SERVING.
    if (Number(health?.status) === 1) break;
    await sleep(Math.min(1_000, Math.max(0, end - performance.now())));
  }
  if (performance.now() >= end) process.exitCode = 1;
} finally {
  await connection.close();
}
JS
  ) || fail 'Temporal gRPC health did not reach SERVING at 127.0.0.1:7233 within 60s'
}

start_temporal() {
  : "${COMMISSION_CONFIG:?set the commission JSON path}"
  pg_settings
  commission_path() {
    node -e '
      const [file, section, key] = process.argv.slice(1);
      const value = JSON.parse(require("node:fs").readFileSync(file, "utf8"))[section]?.[key];
      if (typeof value !== "string") process.exit(1);
      process.stdout.write(value);
    ' -- "$COMMISSION_CONFIG" "$@" 2>/dev/null || fail 'invalid commission path'
  }
  config=$(commission_path temporal configFile)
  witness=$(commission_path custody witness)
  [ -f "$witness" ] && [ ! -L "$witness" ] && [ -s "$witness" ] || fail 'commission witness missing'
  mount_path "$config"
  [ "${config##*/}" = production.yaml ] || fail 'commission must render production.yaml'
  config_dir=$(runtime_bind_dir "$(dirname -- "$config")") || exit 1
  config="$config_dir/production.yaml"
  dynamic="$config_dir/production-dynamic.yaml"
  [ -s "$config" ] && [ -f "$config" ] && [ ! -L "$config" ] || fail 'commission must render production.yaml'
  vm_bind_path "$config"
  runtime_uid=$(id -u)
  [ "$runtime_uid" -gt 0 ] && [ "$(stat -f '%u:%Lp' "$config")" = "$runtime_uid:600" ] || fail 'Temporal config custody'
  server_user="$runtime_uid:$(id -g)"
  # Check the rendered endpoint before handing the file to a networked process.
  (cd "$repo" && node --input-type=module - "$config" <<'JS'
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';

try {
  const stores = parse(readFileSync(process.argv[2], 'utf8')).persistence.datastores;
  if (Object.keys(stores).length !== 2 ||
      !['primary', 'visibility'].every(name => stores[name]?.sql?.connectAddr === 'pg:5432')) {
    process.exitCode = 1;
  }
} catch {
  process.exitCode = 1;
}
JS
  ) || fail 'Temporal config must target the private pg:5432 datastore endpoint'
  server_image=$(cd "$repo" && node --import tsx --input-type=module -e \
    'import { TEMPORAL_SERVER_IMAGE } from "./src/temporal/topology.ts"; process.stdout.write(TEMPORAL_SERVER_IMAGE)')
  server_id=$(image_id "$server_image")
  temporal_mounts=$(mounts_json "$config" /etc/temporal/config/production.yaml false "$dynamic" /etc/temporal/config/production-dynamic.yaml)
  entry='["temporal-server"]'
  args='["--root","/etc/temporal","--env","production","start"]'

  network existing
  check_pg true
  if exists g5-temporal; then
    check_container g5-temporal "$server_id" 7233 7233 "$temporal_mounts" "$entry" "$args" false "$server_user"
    [ -f "$dynamic" ] || fail 'existing Temporal dynamic config missing'
  fi
  if [ ! -e "$dynamic" ] && [ ! -L "$dynamic" ]; then
    (set -C; printf '{}\n' >"$dynamic")
  fi
  [ -f "$dynamic" ] && [ ! -L "$dynamic" ] || fail 'invalid Temporal dynamic config'
  vm_bind_path "$dynamic"
  config_mount="type=bind,src=$config,dst=/etc/temporal/config/production.yaml,readonly"
  dynamic_mount="type=bind,src=$dynamic,dst=/etc/temporal/config/production-dynamic.yaml,readonly"
  # The probe checks the mount and numeric identity inside the server image.
  # shellcheck disable=SC2016
  d run --rm --pull=never --network none --user "$server_user" --entrypoint /bin/sh \
    --mount "$config_mount" --mount "$dynamic_mount" "$server_id" -ec '
      config=/etc/temporal/config/production.yaml
      test -r "$config" && test "$(stat -c "%u:%a" "$config")" = "$(id -u):600" &&
        test -r /etc/temporal/config/production-dynamic.yaml
    ' >/dev/null || fail 'Temporal server UID cannot read the configs with production.yaml at mode 0600'
  if ! exists g5-temporal; then
    d create --name g5-temporal --pull=never --network "$PG_NETWORK" -p 127.0.0.1:7233:7233 \
      --user "$server_user" --mount "$config_mount" --mount "$dynamic_mount" \
      --entrypoint temporal-server "$server_id" --root /etc/temporal --env production start >/dev/null
  fi
  check_container g5-temporal "$server_id" 7233 7233 "$temporal_mounts" "$entry" "$args" false "$server_user"
  network existing
  check_pg true
  start g5-temporal
  check_container g5-temporal "$server_id" 7233 7233 "$temporal_mounts" "$entry" "$args" true "$server_user"
  wait_temporal
  check_container g5-temporal "$server_id" 7233 7233 "$temporal_mounts" "$entry" "$args" true "$server_user"
  printf 'Temporal frontend SERVING at 127.0.0.1:7233\n'
}

case "$1" in
  prepare) prepare ;;
  start-temporal) start_temporal ;;
esac
