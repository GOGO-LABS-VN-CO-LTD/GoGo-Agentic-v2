#!/bin/sh
set -eu

# Run with the G5 schema image containing Temporal schema tools and psql.
host=${G5_TEMPORAL_DB_HOST:?}
port=${G5_TEMPORAL_DB_PORT:-5432}
secrets=${1:?usage: temporal-schema.sh SECRET_DIRECTORY [temporal_persistence|temporal_visibility]}
selection=${2:-both}
case "$selection" in
  both|temporal_persistence|temporal_visibility) ;;
  *) exit 64 ;;
esac

for database in temporal_persistence temporal_visibility; do
  [ "$selection" = both ] || [ "$selection" = "$database" ] || continue
  case "$database" in
    temporal_persistence) tree=temporal ;;
    temporal_visibility) tree=visibility ;;
  esac
  path="/etc/temporal/schema/postgresql/v12/$tree/versioned"
  target=$(for item in "$path"/v*/manifest.json; do
    [ -f "$item" ] || continue
    version=${item%/manifest.json}
    printf '%s\n' "${version##*/v}"
  done | sort -t . -k 1,1n -k 2,2n | tail -n 1)
  test -n "$target"
  SQL_PASSWORD=$(cat "$secrets/$database.password")
  test -n "$SQL_PASSWORD"
  PGPASSWORD=$SQL_PASSWORD
  export SQL_PASSWORD PGPASSWORD
  pg() {
    psql -XAt -v ON_ERROR_STOP=1 -h "$host" -p "$port" -U "$database" -d "$database" -c "$1"
  }
  schema_tool() {
    temporal-sql-tool --ep "$host" -p "$port" --plugin postgres12 -u "$database" --db "$database" "$@"
  }
  read_version() {
    pg "SELECT curr_version FROM public.schema_version WHERE db_name=current_database()"
  }
  if [ "$(pg "SELECT to_regclass('public.schema_version') IS NULL AND to_regclass('public.schema_update_history') IS NULL")" = t ]; then
    test "$(pg "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')")" = 0
    printf '%s before=absent\n' "$database"
    schema_tool setup-schema -v 0.0
  else
    before=$(read_version)
    [ -n "$before" ] || { printf '%s schema_version_missing\n' "$database" >&2; exit 1; }
    printf '%s before=%s\n' "$database" "$before"
  fi
  if [ "$(read_version)" != "$target" ]; then
    schema_tool update-schema -d "$path"
  fi
  [ "$(read_version)" = "$target" ] || { printf '%s schema_version_mismatch\n' "$database" >&2; exit 1; }
  printf '%s=%s\n' "$database" "$target"
  unset SQL_PASSWORD PGPASSWORD
done
