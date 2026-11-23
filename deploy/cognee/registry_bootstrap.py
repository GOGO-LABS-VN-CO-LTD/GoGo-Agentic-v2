"""A3 S5 · isolated registry bootstrap and grant verification (design §3.1). Dormant control.

One PostgreSQL cluster holds three databases: `registry` (Agentic), `temporal_persistence` and
`temporal_visibility`. Control, not the suite, runs every privileged step before the suite starts, as
`registry_bootstrap`: the NOLOGIN group roles the migrations expect (`v2_owner`, `v2_policy`,
`v2_provision`, `v2_runtime_admin`, `v2_recovery`, `v2_app`, the same set `test/integration/pg-fixture.ts`
creates), the `vector` extension, the databases, the migrations (`SET ROLE v2_owner`) and the deployment
seed (`SET ROLE v2_provision`). The suite receives only the three limited login roles, each a member of
exactly the group roles the application assumes with `SET LOCAL ROLE`, and never the bootstrap or Temporal
credential.

Then control proves the isolation from catalog facts and live probes it ran itself: each suite login is
refused CONNECT to both Temporal databases, cannot write DDL, create roles or databases, cannot SET ROLE
to `v2_owner` or `temporal_service`, reaches no privileged role through membership, owns no database, and
PUBLIC holds no CONNECT on the Temporal databases. A positive probe with `temporal_service` shows the
Temporal databases work. A missing fact or probe, or a probe that errored instead of being refused, leaves
the isolation unproven: BR-20 stays BLOCKED. A probe that was allowed where refusal is required is a FAIL.

Passwords are generated per run (hex) and reach psql only as variables on stdin (`\\set`). The Temporal
service password reaches the schema job only as the `SQL_PASSWORD` environment variable and the server
only in its config file. Never argv, never evidence. (That the pinned admin-tools `temporal-sql-tool`
reads `SQL_PASSWORD` is not yet observed on the image: S0 passed `--pw`. S6 rehearsal must confirm it.)
"""

import hashlib
import importlib.util
import json
import re
import secrets
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cops", Path(__file__).resolve().parent / "cops.py")
cops = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cops)
Refused = cops.Refused

BOOTSTRAP = "registry_bootstrap"
TEMPORAL_ROLE = "temporal_service"
GROUP_ROLES = ("v2_owner", "v2_policy", "v2_provision", "v2_runtime_admin", "v2_recovery", "v2_app")
MIGRATION_ROLE = "v2_owner"
PROVISION_ROLE = "v2_provision"
# The suite's login roles and the only group roles each may belong to (pg-fixture.ts, src/persistence).
SUITE_LOGINS = {
    "v2_app_fixture": ("v2_app",),
    "v2_runtime_admin_fixture": ("v2_app", "v2_runtime_admin"),
    "v2_recovery_fixture": ("v2_recovery",),
}
# No suite login may reach these, directly or through a chain of memberships.
PRIVILEGED = (BOOTSTRAP, TEMPORAL_ROLE, "v2_owner", "v2_policy", "v2_provision")
REGISTRY_DB = "registry"
TEMPORAL_DBS = ("temporal_persistence", "temporal_visibility")
FORBIDDEN_SUITE_ENV = ("A3_BOOTSTRAP_PASSWORD", "A3_TEMPORAL_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD", "SQL_PASSWORD")
HEX = re.compile(r"[a-f0-9]{64}")
ATTRIBUTES = ("super", "createrole", "createdb", "replication", "bypassrls")
_LIMITED = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"


def generate_passwords():
    """Fresh per-run hex passwords: bootstrap, Temporal service and each suite login."""
    return {name: secrets.token_hex(32) for name in (BOOTSTRAP, TEMPORAL_ROLE, *SUITE_LOGINS)}


def bootstrap_script():
    """psql script control feeds on stdin as the bootstrap superuser, before migrations. Passwords
    arrive as psql variables set earlier on the same stdin, never on the command line."""
    lines = [r"\set ON_ERROR_STOP on"]
    for role in GROUP_ROLES:
        lines.append(f"CREATE ROLE {role} NOLOGIN {_LIMITED};")
    lines.append("GRANT v2_policy, v2_recovery TO v2_owner;")
    lines.append(f"CREATE ROLE {TEMPORAL_ROLE} LOGIN NOINHERIT {_LIMITED} PASSWORD :'pw_{TEMPORAL_ROLE}';")
    for login, groups in SUITE_LOGINS.items():
        lines.append(f"CREATE ROLE {login} LOGIN {_LIMITED} IN ROLE {', '.join(groups)} PASSWORD :'pw_{login}';")
    lines.append(f"CREATE DATABASE {REGISTRY_DB} OWNER {BOOTSTRAP};")
    for db in TEMPORAL_DBS:
        lines.append(f"CREATE DATABASE {db} OWNER {TEMPORAL_ROLE};")
    for db in ("postgres", "template1", REGISTRY_DB) + TEMPORAL_DBS:
        lines.append(f"REVOKE ALL ON DATABASE {db} FROM PUBLIC;")
    lines.append(f"GRANT CONNECT ON DATABASE {REGISTRY_DB} TO {', '.join(SUITE_LOGINS)};")
    lines.append(f"GRANT CREATE ON DATABASE {REGISTRY_DB} TO {MIGRATION_ROLE};")
    lines.append(rf"\connect {REGISTRY_DB}")
    lines.append("REVOKE ALL ON SCHEMA public FROM PUBLIC;")
    lines.append(f"GRANT USAGE ON SCHEMA public TO {', '.join(GROUP_ROLES)};")
    lines.append(f"GRANT CREATE ON SCHEMA public TO {MIGRATION_ROLE};")
    lines.append("CREATE EXTENSION vector WITH SCHEMA public;")
    return "\n".join(lines) + "\n"


def psql_stdin(passwords, script):
    """The whole stdin for one psql call: variables first, then the script."""
    if type(passwords) is not dict or set(passwords) != {BOOTSTRAP, TEMPORAL_ROLE, *SUITE_LOGINS} \
            or not all(type(value) is str and HEX.fullmatch(value) for value in passwords.values()):
        raise Refused("registry_passwords_invalid")
    head = [rf"\set pw_{name} '{value}'" for name, value in sorted(passwords.items()) if name != BOOTSTRAP]
    return "\n".join(head) + "\n" + script


# Catalog facts control reads as bootstrap after migrations and seed.
CATALOG_QUERIES = {
    "roles": "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolinherit, rolcanlogin FROM pg_roles",
    "memberships": "SELECT m.rolname, r.rolname FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member JOIN pg_roles r ON r.oid = a.roleid",
    "databases": "SELECT datname, pg_get_userbyid(datdba), COALESCE(datacl::text, '') FROM pg_database",
    "connect": "SELECT has_database_privilege(:'role', :'db', 'CONNECT')",
}
# Live probes control runs with each login's own credential. Each must be refused.
SUITE_PROBES = tuple([("connect", db) for db in TEMPORAL_DBS]
                     + [("ddl", REGISTRY_DB), ("create-role", REGISTRY_DB), ("create-db", REGISTRY_DB),
                        ("set-role-owner", REGISTRY_DB), ("set-role-temporal", REGISTRY_DB)])
SERVICE_PROBES = tuple(("connect", db) for db in TEMPORAL_DBS)


def _public_connect(acl):
    """True when an ACL text grants CONNECT (c) to PUBLIC (the empty grantee)."""
    if acl == "":
        return True  # NULL ACL means the default: PUBLIC holds CONNECT and TEMPORARY
    for item in acl.strip("{}").split(","):
        grantee, _, rights = item.partition("=")
        if grantee == "" and "c" in rights.split("/")[0]:
            return True
    return False


def _reach(memberships, start):
    """Every role `start` can reach through memberships (SET ROLE works along any chain)."""
    edges = {}
    for member, granted in memberships:
        edges.setdefault(member, set()).add(granted)
    seen, todo = set(), [start]
    while todo:
        for granted in edges.get(todo.pop(), ()):
            if granted not in seen:
                seen.add(granted)
                todo.append(granted)
    return seen


def verify_isolation(facts):
    """Verdict on control's own catalog facts and probes. Missing proof is BLOCKED, never PASS."""
    keys = {"roles", "memberships", "databases", "connect", "probes", "suiteEnvNames"}
    if type(facts) is not dict or set(facts) != keys:
        return {"verdict": "blocked", "code": "registry_isolation_unproven"}
    roles, databases, connect = facts["roles"], facts["databases"], facts["connect"]
    try:
        for role in (*SUITE_LOGINS, *GROUP_ROLES, TEMPORAL_ROLE):
            entry = roles[role]
            if any(entry[name] is not False for name in ATTRIBUTES):
                return {"verdict": "fail", "code": "registry_role_privileged"}
        for login in SUITE_LOGINS:
            if roles[login]["login"] is not True:
                return {"verdict": "blocked", "code": "registry_isolation_unproven"}
        memberships = [tuple(pair) for pair in facts["memberships"]]
        if not all(len(pair) == 2 and all(type(item) is str for item in pair) for pair in memberships):
            return {"verdict": "blocked", "code": "registry_isolation_unproven"}
        for login, groups in SUITE_LOGINS.items():
            direct = {granted for member, granted in memberships if member == login}
            if direct - set(groups) or _reach(memberships, login) & set(PRIVILEGED):
                return {"verdict": "fail", "code": "registry_suite_can_set_role"}
            if direct != set(groups):
                return {"verdict": "blocked", "code": "registry_isolation_unproven"}
        for name, entry in databases.items():
            if entry["owner"] not in (BOOTSTRAP, TEMPORAL_ROLE):
                return {"verdict": "fail", "code": "registry_unexpected_database_owner"}
        for db in TEMPORAL_DBS:
            if databases[db]["owner"] != TEMPORAL_ROLE:
                return {"verdict": "fail", "code": "registry_temporal_owner"}
            if _public_connect(databases[db]["acl"]):
                return {"verdict": "fail", "code": "registry_public_connect"}
            for login in SUITE_LOGINS:
                if connect[login][db] is not False:
                    return {"verdict": "fail", "code": "registry_suite_can_connect_temporal"}
        if databases[REGISTRY_DB]["owner"] != BOOTSTRAP:
            return {"verdict": "fail", "code": "registry_owner"}
        names = facts["suiteEnvNames"]
        if type(names) is not list or any(name in FORBIDDEN_SUITE_ENV for name in names):
            return {"verdict": "fail", "code": "suite_holds_privileged_credential"}
        probes = {}
        for probe in facts["probes"]:
            if set(probe) != {"role", "action", "db", "result"} or probe["result"] not in ("denied", "allowed", "error"):
                return {"verdict": "blocked", "code": "registry_isolation_unproven"}
            key = (probe["role"], probe["action"], probe["db"])
            if key in probes:
                return {"verdict": "blocked", "code": "registry_isolation_unproven"}
            probes[key] = probe["result"]
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"verdict": "blocked", "code": "registry_isolation_unproven"}
    for login in SUITE_LOGINS:
        for action, db in SUITE_PROBES:
            result = probes.get((login, action, db))
            if result == "allowed":
                return {"verdict": "fail", "code": "registry_isolation_breached"}
            if result != "denied":
                return {"verdict": "blocked", "code": "registry_isolation_unproven"}
    for action, db in SERVICE_PROBES:
        if probes.get((TEMPORAL_ROLE, action, db)) != "allowed":
            return {"verdict": "blocked", "code": "registry_service_positive_missing"}
    digest = hashlib.sha256(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"verdict": "pass", "code": None, "factsDigest": digest}


def render_temporal_config(password):
    """Server config for the pinned 1.32.2 image (S0 layout), SQL stores on the registry cluster.
    Control writes it, as S0 did, into a mode-0700 scratch directory and binds the file read-only."""
    if type(password) is not str or not HEX.fullmatch(password):
        raise Refused("registry_passwords_invalid")
    stores = []
    for name, db in (("primary", TEMPORAL_DBS[0]), ("visibility", TEMPORAL_DBS[1])):
        stores.append(f"    {name}:\n      sql:\n        pluginName: postgres12\n        databaseName: {db}\n"
                      f"        connectAddr: 'registry:5432'\n        connectProtocol: tcp\n        user: {TEMPORAL_ROLE}\n"
                      f"        password: '{password}'\n        maxConns: 4\n        maxIdleConns: 2\n")
    services = "".join(f"  {svc}:\n    rpc:\n      grpcPort: {port}\n      membershipPort: {port - 300}\n      bindOnIP: '0.0.0.0'\n"
                       for svc, port in (("frontend", 7233), ("history", 7234), ("matching", 7235), ("worker", 7239)))
    return ("log:\n  level: warn\npersistence:\n  defaultStore: primary\n  visibilityStore: visibility\n"
            "  numHistoryShards: 1\n  datastores:\n" + "".join(stores)
            + "global:\n  membership:\n    broadcastAddress: '127.0.0.1'\n    maxJoinDuration: 30s\nservices:\n" + services
            + "clusterMetadata:\n  enableGlobalNamespace: false\n  failoverVersionIncrement: 10\n"
            "  masterClusterName: active\n  currentClusterName: active\n  clusterInformation:\n    active:\n"
            "      enabled: true\n      initialFailoverVersion: 1\n      rpcName: frontend\n      rpcAddress: '127.0.0.1:7233'\n"
            "dcRedirectionPolicy:\n  policy: noop\npublicClient:\n  hostPort: '127.0.0.1:7233'\n"
            "dynamicConfigClient:\n  filepath: /etc/temporal/config/a3-dynamic.yaml\n  pollInterval: 30s\n")


def render_dynamic_config():
    """The dynamic config file S0 bound beside the server config: empty overrides."""
    return "{}\n"
