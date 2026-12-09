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

runtime_dir() (
  case "$1" in
    /*) ;;
    *) fail 'runtime directory must be absolute' ;;
  esac
  resolved=$(CDPATH='' cd -- "$1" && pwd -P) || fail 'create the dedicated runtime directory'
  case "$resolved" in
    "$runtime_root"/*) ;;
    *) fail 'directory must resolve below the approved runtime root' ;;
  esac
  printf '%s\n' "$resolved"
)

private_file() {
  [ -s "$1" ] && [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(stat -f '%u:%Lp' "$1")" = "$(id -u):600" ]
}

# Reject local-driver bind/NFS options as well as non-local volume plugins.
volume_path() {
  d volume inspect "$1" | node -e '
    const assert = require("node:assert/strict");
    const [volume, ...other] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    assert.equal(other.length, 0);
    assert.equal(volume.Name, process.argv[1]);
    assert.equal(volume.Driver, "local");
    assert.equal(volume.Scope, "local");
    assert.deepEqual(volume.Options ?? {}, {});
    assert.match(volume.Mountpoint, /^\/[^,]+$/);
    process.stdout.write(volume.Mountpoint);
  ' -- "$1" 2>/dev/null || fail "invalid or missing VM volume $1"
}

ensure_volume() {
  if ! d volume inspect "$1" >/dev/null 2>&1; then
    d volume create --driver local "$1" >/dev/null || fail "create VM volume $1"
  fi
}

# Stage a file without exposing its contents in Docker arguments or host mounts.
# shellcheck disable=SC2016
stage_file() {
  d run --rm -i --pull=never --network none --user 0 --entrypoint sh \
    --mount "type=volume,src=$1,dst=/stage,volume-nocopy" "$pg_id" -ec '
      umask 077
      tmp=$(mktemp /stage/.input.XXXXXX)
      trap "rm -f -- $tmp" EXIT
      cat >"$tmp"
      test -s "$tmp"
      chown "$2" "$tmp"
      chmod "$3" "$tmp"
      mv -fT -- "$tmp" "/stage/$1"
    ' -- "$2" "$3" "$4" <"$5" >/dev/null || fail "stage $2 in VM volume $1"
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
    const options = net.Options ?? {};
    // The field-created bridge has no default bind option; container ports are checked explicitly.
    if (net.Name !== "g5rt-pg" || Object.keys(options).length > 0) {
      assert.deepEqual(options, {"com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"});
    }
    assert.equal(net.Name, process.argv[1]);
    assert.ok(Object.values(net.Containers ?? {}).every(c => ["pg", "g5-temporal"].includes(c.Name)));
  ' -- "$PG_NETWORK" 2>/dev/null ||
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
    const [name, image, network, port, binding, mounts, entry, args, running, user, login] = process.argv.slice(1);
    const [c] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const ports = { [port]: [{ HostIp: "127.0.0.1", HostPort: binding }] };
    assert.equal(c.Image, image);
    assert.equal(c.HostConfig.NetworkMode, network);
    assert.equal(c.HostConfig.Privileged, false);
    assert.equal(c.HostConfig.PublishAllPorts, false);
    assert.deepEqual(c.HostConfig.PortBindings, ports);
    assert.deepEqual(c.Config.Entrypoint, JSON.parse(entry));
    assert.deepEqual(c.Config.Cmd, JSON.parse(args));
    assert.equal(c.Config.User, user);
    if (name === "pg") {
      assert.deepEqual(c.Config.Env.filter(e => /^(PGDATA|POSTGRES_[^=]+)=/.test(e)).sort(), [
        "PGDATA=/var/lib/postgresql/data/pgdata",
        "POSTGRES_DB=postgres",
        "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust",
        "POSTGRES_PASSWORD_FILE=/run/secrets/pg/pg-superuser.password",
        "POSTGRES_USER=" + login,
      ]);
    }
    if (name === "g5-temporal") {
      const users = (c.Config.Env ?? []).filter(e => /^USER(?:=|$)/.test(e));
      if (users.length !== 1 || users[0] !== "USER=temporal") process.exit(2);
    }
    const sorted = rows => rows.map(row => JSON.stringify(row)).sort();
    assert.deepEqual(sorted(c.Mounts.map(m => [m.Type, m.Name, m.Source, m.Destination, m.RW])), sorted(JSON.parse(mounts)));
    if (running === "true" || c.State.Running) {
      assert.equal(c.State.Running, true);
      assert.deepEqual(Object.keys(c.NetworkSettings.Networks), [network]);
      assert.deepEqual(c.NetworkSettings.Ports, ports);
    }
  ' -- "$name" "$image" "$PG_NETWORK" "$port/tcp" "$binding" "$mounts" "$entrypoint" "$args" "$running" "${1:-}" "${2:-}" \
    2>/dev/null || case $? in
      2) fail 'g5-temporal environment mismatch (expected USER=temporal), remove g5-temporal and re-run' ;;
      *) fail "$name image, network, port, mounts, user, entrypoint or state mismatch" ;;
    esac
)

start() {
  if [ "$(d container inspect --format '{{.State.Running}}' "$1")" != true ]; then
    d start "$1" >/dev/null || fail "start $1"
  fi
}

pg_admin() {
  admin_db=$1
  shift
  # Explicit require_auth makes an older linked libpq reject the connection.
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
  } | PGREQUIREAUTH=scram-sha-256 psql -X -W -v ON_ERROR_STOP=1 -v cluster_id="$cluster_id" \
    -d "require_auth=scram-sha-256 dbname=$admin_db" \
    -h 127.0.0.1 -p "$G5_PG_PORT" -U "$G5_BOOTSTRAP_LOGIN" "$@"
}

pg_settings() {
  : "${G5_PG_PORT:?set the PG loopback port}" "${G5_BOOTSTRAP_LOGIN:?set the PG bootstrap login}"
  node -e 'const p = process.argv[1]; process.exit(/^[1-9][0-9]{0,4}$/.test(p) && Number(p) <= 65535 ? 0 : 1)' -- "$G5_PG_PORT" ||
    fail 'invalid PG loopback port'
  [ "$G5_PG_PORT" != 7233 ] || fail '7233 is reserved for Temporal'
  colima_home="$HOME/.colima"
  lima="$colima_home/_lima"
  instance="$lima/colima-$profile"
  host_pgdata="$lima/_disks/colima-$profile"
  uid=$(id -u)
  for disk_dir in "$colima_home" "$lima" "$lima/_disks" "$instance" "$host_pgdata"; do
    [ -d "$disk_dir" ] && [ ! -L "$disk_dir" ] &&
      [ "$(stat -f '%u:%Lp' "$disk_dir")" = "$uid:700" ] ||
      fail 'Colima disk directories must be owned by gogo-runtime with mode 0700'
  done
  [ "$(CDPATH='' cd -- "$host_pgdata" && pwd -P)" = "$host_pgdata" ] &&
    [ -f "$host_pgdata/datadisk" ] && [ ! -L "$host_pgdata/datadisk" ] &&
    [ -L "$host_pgdata/in_use_by" ] &&
    [ "$(CDPATH='' cd -- "$host_pgdata/in_use_by" && pwd -P)" = "$instance" ] ||
    fail 'cannot verify the data disk attached to the g5rt instance'
  pg_volume=g5rt-pgdata
  pg_secret=g5rt-pgsecret
  pg_dest=/var/lib/postgresql/data
  pgdata="$pg_dest/pgdata"
  pg_secret_dest=/run/secrets/pg

  schema_dir="$repo/deploy/g5/temporal"
  [ "$(CDPATH='' cd -- "$schema_dir" && pwd -P)" = "$schema_dir" ] &&
    [ -f "$schema_dir/schema-tools.Dockerfile" ] && [ ! -L "$schema_dir/schema-tools.Dockerfile" ] ||
    fail 'invalid schema image build source'
  pg_image=$(awk '$1 == "FROM" && $2 ~ /^pgvector\/pgvector:.*-pg17@sha256:/ { print $2 }' "$schema_dir/schema-tools.Dockerfile")
  [ -n "$pg_image" ] || fail 'missing PostgreSQL image pin'
  pg_id=$(image_id "$pg_image")

  pg_user=$(d image inspect --format '{{.Config.User}}' "$pg_id") || fail 'read PostgreSQL image user'
}

pg_volumes() {
  pg_source=$(volume_path "$pg_volume") || exit 1
  pg_secret_source=$(volume_path "$pg_secret") || exit 1
  pg_mounts=$(node -e '
    const [data, dataSource, dataDest, secret, secretSource, secretDest] = process.argv.slice(1);
    console.log(JSON.stringify([
      ["volume", data, dataSource, dataDest, true],
      ["volume", secret, secretSource, secretDest, false],
    ]));
  ' -- "$pg_volume" "$pg_source" "$pg_dest" "$pg_secret" "$pg_secret_source" "$pg_secret_dest")
}

check_pg() {
  check_container pg "$pg_id" 5432 "$G5_PG_PORT" "$pg_mounts" '["docker-entrypoint.sh"]' '["postgres"]' \
    "$1" "$pg_user" "$G5_BOOTSTRAP_LOGIN"
}

# shellcheck disable=SC2016
pg_volume_state() {
  d run --rm --pull=never --network none --user 0 --entrypoint sh \
    --mount "type=volume,src=$pg_volume,dst=$pg_dest,readonly,volume-nocopy" "$pg_id" -ec '
      if [ -s "$1/pgdata/PG_VERSION" ] && [ "$(cat "$1/pgdata/PG_VERSION")" = 17 ]; then
        printf "ready\n"
      else
        contents=$(ls -A "$1")
        test -z "$contents"
        printf "empty\n"
      fi
    ' -- "$pg_dest" || fail 'PGDATA volume is neither empty nor initialized with PG17'
}

# shellcheck disable=SC2016
check_pg_bootstrap_secret() {
  d run --rm --pull=never --network none --user 0 --entrypoint sh \
    --mount "type=volume,src=$pg_secret,dst=$pg_secret_dest,readonly,volume-nocopy" "$pg_id" -ec '
      password="$1/pg-superuser.password"
      test -f "$password" && test ! -L "$password" &&
        test "$(stat -c "%u:%g:%a" "$password")" = "999:999:400"
    ' -- "$pg_secret_dest" >/dev/null || fail 'invalid PG bootstrap password custody in VM volume'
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
  psql_version=$(LC_ALL=C psql --version) || fail 'read the host PostgreSQL client version'
  printf '%s\n' "$psql_version" | awk '$1 == "psql" && $2 == "(PostgreSQL)" && $3 + 0 >= 16 { supported = 1 } END { exit !supported }' ||
    fail 'host PostgreSQL client requires psql and libpq 16 or later for SCRAM enforcement'
  [ -t 2 ] || fail 'use an interactive terminal for PostgreSQL password prompts'
  pg_settings
  secrets=$(runtime_dir "$TEMPORAL_SECRETS_DIR") || exit 1
  for store in temporal_persistence temporal_visibility; do
    private_file "$secrets/$store.password" || fail "$store password custody"
  done
  schema_script="$repo/deploy/g5/temporal-schema.sh"
  [ "$(CDPATH='' cd -- "$repo/deploy/g5" && pwd -P)" = "$repo/deploy/g5" ] &&
    [ -s "$schema_script" ] && [ -f "$schema_script" ] && [ ! -L "$schema_script" ] || fail 'invalid schema script source'
  admin_image=$(awk '$1 == "FROM" && $2 ~ /^temporalio\/admin-tools:.*@sha256:/ { print $2 }' "$schema_dir/schema-tools.Dockerfile")
  image_id "$admin_image" >/dev/null

  if exists pg; then
    network existing
    pg_volumes
    check_pg false
  else
    network create
    ensure_volume "$pg_volume"
    ensure_volume "$pg_secret"
    pg_volumes
    d create --name pg --pull=never --restart unless-stopped --network "$PG_NETWORK" --network-alias pg \
      -p "127.0.0.1:$G5_PG_PORT:5432" \
      --mount "type=volume,src=$pg_volume,dst=$pg_dest,volume-nocopy" \
      --mount "type=volume,src=$pg_secret,dst=$pg_secret_dest,readonly,volume-nocopy" \
      -e "PGDATA=$pgdata" -e "POSTGRES_USER=$G5_BOOTSTRAP_LOGIN" -e POSTGRES_DB=postgres \
      -e "POSTGRES_PASSWORD_FILE=$pg_secret_dest/pg-superuser.password" \
      -e 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust' "$pg_id" >/dev/null
    check_pg false
  fi
  volume_state=$(pg_volume_state) || exit 1
  if [ "$volume_state" = empty ]; then
    [ "$(d container inspect --format '{{.State.Running}}' pg)" = false ] || fail 'running PG has an empty volume'
    : "${G5_PG_BOOTSTRAP_DIR:?set the bootstrap password directory}"
    bootstrap=$(runtime_dir "$G5_PG_BOOTSTRAP_DIR") || exit 1
    password="$bootstrap/pg-superuser.password"
    private_file "$password" || fail 'bootstrap password custody'
    check_pg false
    stage_file "$pg_secret" pg-superuser.password 999:999 0400 "$password"
  else
    check_pg_bootstrap_secret
  fi
  start pg
  check_pg true
  attempts=0
  until d exec -e PGREQUIREAUTH=scram-sha-256 pg pg_isready \
    -q -h 127.0.0.1 -p 5432 -d postgres -U "$G5_BOOTSTRAP_LOGIN"; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 60 ] || fail 'PG readiness timeout'
    sleep 1
  done

  cluster_id=$(d exec --user postgres -e LC_ALL=C pg pg_controldata "$pgdata" |
    awk -F ': *' '$1 == "Database system identifier" { print $2 }')
  case "$cluster_id" in ''|*[!0-9]*) fail 'cannot identify the pinned PostgreSQL cluster' ;; esac

  # Validate existing roles and database ACLs before making any database changes.
  pg_admin postgres -v runtime_db="$G5_RUNTIME_DB" <<'SQL'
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
    pg_admin postgres -v store="$store" <<'SQL'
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
  versions=$(
    schema_volume=$(d volume create --driver local) || fail 'create temporary schema volume'
    trap 'd volume rm "$schema_volume" >/dev/null || exit 1' EXIT
    trap 'exit 1' HUP INT TERM
    volume_path "$schema_volume" >/dev/null || exit 1
    network existing
    check_pg true
    stage_file "$schema_volume" temporal-schema.sh 999:999 0400 "$schema_script"
    for store in temporal_persistence temporal_visibility; do
      stage_file "$schema_volume" "$store.password" 999:999 0400 "$secrets/$store.password"
    done
    network existing
    check_pg true
    d run --rm --pull=never --user postgres --network "$PG_NETWORK" -e G5_TEMPORAL_DB_HOST=pg \
      --mount "type=volume,src=$schema_volume,dst=/run/secrets/temporal,readonly,volume-nocopy" \
      "$schema_image" sh /run/secrets/temporal/temporal-schema.sh /run/secrets/temporal 2>/dev/null
  ) || fail 'Temporal schema setup failed; check secret custody and both datastores'
  for store in temporal_persistence temporal_visibility; do
    probe="${store}_probe"
    pg_admin "$store" -v store="$store" -v probe="$probe" <<'SQL'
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
    version=$(PGREQUIREAUTH=scram-sha-256 psql -XAt -W -v ON_ERROR_STOP=1 \
      -h 127.0.0.1 -p "$G5_PG_PORT" -U "$probe" -d "require_auth=scram-sha-256 dbname=$store" \
      -c 'SELECT curr_version FROM public.schema_version WHERE db_name=current_database()')
    node -e 'process.exit(/^[1-9][0-9]*[.][0-9]+$/.test(process.argv[1]) ? 0 : 1)' -- "$version" ||
      fail "$probe did not read a schema version"
    printf '%s\n' "$versions" | grep -Fx "$store=$version" || fail "$probe schema version mismatch"
  done
  printf 'PostgreSQL published at 127.0.0.1:%s\n' "$G5_PG_PORT"
  printf 'Temporal database ACLs verified\nHOST_PGDATA=%s\n' "$host_pgdata"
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

check_temporal_config_mounts() (
  # Include stopped containers, whose mounts would become accessible on restart.
  containers=$(d container ls --all --quiet --no-trunc) || fail 'list containers for Temporal config volume'
  while IFS= read -r container; do
    [ -n "$container" ] && [ "$container" != "$1" ] || continue
    mounts=$(d container inspect --format '{{json .Mounts}}' "$container") ||
      fail 'inspect container mounts for Temporal config volume'
    node -e '
      const mounts = JSON.parse(process.argv[1]) ?? [];
      const [volume, configSource] = process.argv.slice(2);
      const path = require("node:path").posix;
      const contains = (parent, child) => {
        const relative = path.relative(parent, child);
        return relative !== ".." && !relative.startsWith("../");
      };
      if (!Array.isArray(mounts) || mounts.some(mount => mount.Name === volume ||
        (mount.Type === "bind" && (!path.isAbsolute(mount.Source) ||
          contains(configSource, mount.Source) || contains(mount.Source, configSource))))) process.exitCode = 1;
    ' -- "$mounts" "$config_volume" "$config_source" 2>/dev/null || fail 'Temporal config volume is mounted by another container or mounts are invalid'
  done <<EOF
$containers
EOF
)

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
  [ "${config##*/}" = production.yaml ] || fail 'commission must render production.yaml'
  config_dir=$(runtime_dir "$(dirname -- "$config")") || exit 1
  config="$config_dir/production.yaml"
  dynamic="$config_dir/production-dynamic.yaml"
  runtime_uid=$(id -u)
  [ "$runtime_uid" -gt 0 ] || fail 'Temporal must run as a non-root UID'
  private_file "$config" || fail 'Temporal config custody'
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
  config_volume=g5rt-temporal-config
  config_dest=/etc/temporal/config
  config_mount="type=volume,src=$config_volume,dst=$config_dest,readonly,volume-nocopy"
  entry='["temporal-server"]'
  args='["--root","/etc/temporal","--env","production","start"]'

  network existing
  pg_volumes
  check_pg true
  temporal_id=''
  if exists g5-temporal; then
    temporal_exists=true
    temporal_id=$(d container inspect --format '{{.Id}}' g5-temporal) || fail 'read Temporal container ID'
    [ -n "$temporal_id" ] || fail 'missing Temporal container ID'
    [ -f "$dynamic" ] || fail 'existing Temporal dynamic config missing'
  else
    temporal_exists=false
    ensure_volume "$config_volume"
  fi
  config_source=$(volume_path "$config_volume") || exit 1
  temporal_mounts=$(node -e 'console.log(JSON.stringify([["volume", ...process.argv.slice(1), false]]))' \
    -- "$config_volume" "$config_source" "$config_dest")
  if [ "$temporal_exists" = true ]; then
    check_container g5-temporal "$server_id" 7233 7233 "$temporal_mounts" "$entry" "$args" false "$server_user"
  fi
  check_temporal_config_mounts "$temporal_id"
  if [ ! -e "$dynamic" ] && [ ! -L "$dynamic" ]; then
    (set -C; printf '{}\n' >"$dynamic")
  fi
  private_file "$dynamic" || fail 'invalid Temporal dynamic config custody'
  if [ "$temporal_exists" = false ]; then
    stage_file "$config_volume" production.yaml "$server_user" 0600 "$config"
    stage_file "$config_volume" production-dynamic.yaml "$server_user" 0600 "$dynamic"
  fi
  # Probe permissions and compare the staged bytes before using either config.
  # shellcheck disable=SC2016
  for file in "$config" "$dynamic"; do
    d run --rm -i --pull=never --network none --user "$server_user" --entrypoint /bin/sh \
      --mount "$config_mount" "$server_id" -ec '
        config="/etc/temporal/config/$1"
        test -r "$config" && test "$(stat -c "%u:%a" "$config")" = "$(id -u):600" &&
          cmp -s "$config" -
      ' -- "${file##*/}" <"$file" >/dev/null ||
      fail 'Temporal server UID cannot read the configs at mode 0600 or staged config differs'
  done
  if [ "$temporal_exists" = false ]; then
    # The numeric UID may be absent from the image passwd file. Docker supplies HOME.
    d create --name g5-temporal --pull=never --network "$PG_NETWORK" -p 127.0.0.1:7233:7233 \
      --user "$server_user" --env USER=temporal --mount "$config_mount" \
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
