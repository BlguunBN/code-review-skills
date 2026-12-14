#!/usr/bin/env python3
"""Disposable database evidence (V5 C5).

A V5 database profile never runs against a linked or live database. The
supervisor builds a ``database_job`` (pinned image, ordered migration
inventory, expected schema hashes from one trusted exporter, test/exporter
tool digests, fresh instance identity) and runs the pinned harness in the
C3 worker on a private socket; the instance is destroyed on every exit.
The harness returns a proof whose assertions run as non-owner roles
(same-tenant allowed, cross-tenant and unauthenticated denied). This
module only builds the job spec and verifies the proof against the pins —
the proof is finalized as a C4 receipt and anchored in the execution
manifest, so lines between proof fields and operator pins are checked at
scan time and again by the attester.

Stdlib only. Requires Python 3.11+.
"""

import re
import uuid

_DIGEST64 = re.compile(r"[0-9a-f]{64}")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-/:]*@sha256:[0-9a-f]{64}")
_MIGRATION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.sql")
_DSN_KEYS = {"connection", "dsn", "url", "database_url", "connection_string"}
_PROOF_KEYS = {"instance_id", "image", "tools", "migrations", "schema_before",
               "schema_after", "assertions", "roles", "project_ref"}
_ROLE_KEYS = ("test", "schema_owner", "exporter", "unauthenticated")
_TEST_ROLE_DENYLIST = {"owner", "postgres", "superuser", "service_role", "authenticator"}
DEFAULT_ROLES = {"test": "app_test", "schema_owner": "migrator",
                 "exporter": "schema_exporter", "unauthenticated": "anonymous"}
DEFAULT_ASSERTIONS = [
    {"name": "same_tenant_read", "scenario": "same-tenant", "outcome": "allowed"},
    {"name": "cross_tenant_read", "scenario": "cross-tenant", "outcome": "denied"},
    {"name": "unauthenticated_read", "scenario": "unauthenticated", "outcome": "denied"},
]
_MIGRATIONS_PREFIX = "supabase/migrations/"


class ProofError(ValueError):
    """Database proof rejection carrying the failure kind.

    ``kind`` is 'missing' (an expected assertion was not reported),
    'unauthorized' (a denied-access assertion was allowed), 'misdeclared'
    (an allowed-access assertion was denied), or 'invalid' otherwise.
    """

    def __init__(self, message, kind="invalid", assertion=None):
        super().__init__(message)
        self.kind = kind
        self.assertion = assertion


def _is_digest64(value):
    return isinstance(value, str) and bool(_DIGEST64.fullmatch(value))


def _require_image(value, field):
    if not isinstance(value, str) or not _IMAGE.fullmatch(value):
        raise ValueError(f"{field} must be a digest-pinned image")
    return value


def _require_digest(value, field):
    if not _is_digest64(value):
        raise ValueError(f"{field} must be a 64-hex digest")
    return value


def _normalize_migrations(values):
    """Validate migration basenames and return them sorted (no dupes)."""
    if not isinstance(values, (list, tuple)):
        raise ValueError("migration inventory must be a list")
    seen = set()
    normalized = []
    for value in values:
        if (not isinstance(value, str) or not value or "/" in value or "\\" in value
                or ".." in value or not _MIGRATION_NAME.fullmatch(value)):
            raise ValueError(f"invalid migration name: {value!r}")
        if value in seen:
            raise ValueError(f"duplicate migration name: {value}")
        seen.add(value)
        normalized.append(value)
    return sorted(normalized)


def _reject_connection_keys(node):
    if isinstance(node, str):
        lowered = node.lower()
        if "postgres://" in lowered or "postgresql://" in lowered:
            raise ProofError("database proof carries a live connection reference")
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.lower() in _DSN_KEYS:
                raise ProofError("database proof carries a live connection reference")
            _reject_connection_keys(value)
    elif isinstance(node, list):
        for item in node:
            _reject_connection_keys(item)


def verify_database(proof, expected) -> None:
    """Raise ValueError unless ``proof`` matches every supervisor pin."""
    if not isinstance(proof, dict) or not isinstance(expected, dict):
        raise ValueError("database proof and expected pins must be objects")
    extra = set(proof) - _PROOF_KEYS
    if extra:
        raise ValueError(f"database proof carries unexpected fields: {sorted(extra)}")
    if "project_ref" not in proof:
        raise ValueError("database proof is missing project_ref")
    _reject_connection_keys(proof)
    if proof.get("instance_id") != expected.get("instance_id"):
        raise ValueError("database proof instance mismatch")
    _require_image(proof.get("image"), "database proof image")
    if proof.get("image") != expected.get("image"):
        raise ValueError("database proof image mismatch")
    tools = proof.get("tools")
    expected_tools = expected.get("tools")
    if not isinstance(tools, dict) or not isinstance(expected_tools, dict):
        raise ValueError("missing pin: database proof tools")
    for field in ("test", "exporter"):
        _require_digest(tools.get(field), f"missing pin: tools.{field}")
        if tools.get(field) != expected_tools.get(field):
            raise ValueError(f"database proof tools.{field} mismatch")
    if proof.get("migrations") != expected.get("migrations"):
        raise ValueError("database proof migrations mismatch")
    for field in ("schema_before", "schema_after"):
        _require_digest(proof.get(field), f"database proof {field}")
        if proof.get(field) != expected.get(field):
            raise ValueError(f"database proof {field} mismatch")
    expected_roles = expected.get("roles")
    if not isinstance(expected_roles, dict):
        raise ValueError("expected database roles are missing")
    roles = proof.get("roles")
    if not isinstance(roles, dict):
        raise ValueError("database proof roles are not separated")
    for key in _ROLE_KEYS:
        value = roles.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"database proof role missing: {key}")
        if value != expected_roles.get(key):
            raise ValueError("database proof roles are not separated")
    if roles["test"].lower() in _TEST_ROLE_DENYLIST:
        raise ValueError("database proof roles are not separated")
    assertions = proof.get("assertions")
    if not isinstance(assertions, list) or not assertions:
        raise ValueError("database proof assertions are missing")
    outcomes = {}
    for item in assertions:
        if not isinstance(item, dict):
            raise ValueError("database proof assertion must be an object")
        name, scenario, outcome = item.get("name"), item.get("scenario"), item.get("outcome")
        if not all(isinstance(part, str) and part for part in (name, scenario, outcome)):
            raise ValueError("database proof assertion is incomplete")
        if outcome not in ("allowed", "denied"):
            raise ValueError(f"database proof assertion {name} ({scenario}) was skipped or invalid")
        key = (name, scenario)
        if key in outcomes:
            raise ValueError(f"database proof assertion {name} ({scenario}) is duplicated")
        expected_role = (roles["test"] if scenario in ("same-tenant", "cross-tenant")
                         else roles["unauthenticated"] if scenario == "unauthenticated" else None)
        if expected_role is not None and item.get("role") != expected_role:
            raise ValueError(f"database proof assertion {name} ({scenario}) ran as the wrong role")
        outcomes[key] = outcome
    expected_assertions = expected.get("assertions")
    if not isinstance(expected_assertions, list) or not expected_assertions:
        raise ValueError("expected database assertions are missing")
    required = {(item["name"], item["scenario"], item["outcome"]) for item in DEFAULT_ASSERTIONS}
    declared = {(w.get("name"), w.get("scenario"), w.get("outcome"))
                for w in expected_assertions if isinstance(w, dict)}
    if not required <= declared:
        raise ValueError("expected database assertions do not cover the required matrix")
    for wanted in expected_assertions:
        if not isinstance(wanted, dict):
            raise ValueError("expected database assertion must be an object")
        key = (wanted.get("name"), wanted.get("scenario"))
        if key not in outcomes:
            raise ProofError(f"database proof is missing assertion: {key[0]} ({key[1]})",
                             kind="missing", assertion=key[0])
        if outcomes[key] != wanted.get("outcome"):
            kind = "unauthorized" if wanted.get("outcome") == "denied" else "misdeclared"
            raise ProofError(f"assertion outcome mismatch: {key[0]} ({key[1]})",
                             kind=kind, assertion=key[0])
    if proof.get("project_ref") != expected.get("project_ref"):
        raise ValueError("database proof project mismatch")


def database_job(plan, policy) -> dict:
    """Build the isolated disposable-database job spec from operator pins."""
    if not isinstance(policy, dict):
        raise ValueError("database worker policy must be an object")
    if policy.get("project_ref") is not None:
        raise ValueError("linked projects are not permitted in the disposable database lane")
    image = _require_image(policy.get("image"), "database image")
    tools_section = policy.get("database_tools")
    if not isinstance(tools_section, dict):
        raise ValueError("missing pin: database_tools")
    tools = {field: _require_digest(tools_section.get(field), f"missing pin: database_tools.{field}")
             for field in ("test", "exporter")}
    schema_before = _require_digest(policy.get("schema_before"), "schema_before")
    schema_after = _require_digest(policy.get("schema_after"), "schema_after")
    bundle = policy.get("bundle")
    if not isinstance(bundle, str) or not bundle:
        raise ValueError("database bundle must be a non-empty path")
    harness = policy.get("harness") or "/opt/reviewgate/database-harness"
    if (not isinstance(harness, str) or not harness or not harness.startswith("/")
            or ".." in harness.split("/") or any(char.isspace() for char in harness)):
        raise ValueError("database harness must be a single absolute path")
    plan_paths = plan.get("paths") if isinstance(plan, dict) else None
    if not isinstance(plan_paths, list):
        plan_paths = []
    for path in plan_paths:
        if isinstance(path, str) and path.startswith(_MIGRATIONS_PREFIX) and "/" in path[len(_MIGRATIONS_PREFIX):]:
            raise ValueError("database migration inventory must contain direct children only")
    planned = [path[len(_MIGRATIONS_PREFIX):] for path in plan_paths
               if isinstance(path, str) and path.startswith(_MIGRATIONS_PREFIX)
               and "/" not in path[len(_MIGRATIONS_PREFIX):]]
    migrations = _normalize_migrations(planned if planned else policy.get("migrations"))
    if not migrations:
        raise ValueError("database migration inventory is empty")
    roles = dict(DEFAULT_ROLES)
    policy_roles = policy.get("roles")
    if isinstance(policy_roles, dict):
        for key in _ROLE_KEYS:
            if isinstance(policy_roles.get(key), str) and policy_roles[key]:
                roles[key] = policy_roles[key]
    if len({roles[key] for key in _ROLE_KEYS}) != len(_ROLE_KEYS) or roles["test"].lower() in _TEST_ROLE_DENYLIST:
        raise ValueError("database roles are not separated")
    instance_id = uuid.uuid4().hex
    assertions = [dict(item) for item in DEFAULT_ASSERTIONS]
    expected = {
        "instance_id": instance_id,
        "image": image,
        "tools": tools,
        "migrations": migrations,
        "schema_before": schema_before,
        "schema_after": schema_after,
        "assertions": assertions,
        "roles": roles,
        "project_ref": None,
    }
    return {
        "kind": "execute",
        "id": "database-policy-tests",
        "bundle": bundle,
        "image": image,
        "command": [harness],
        "migrations": migrations,
        "assertions": assertions,
        "socket": "/job/db.sock",
        "destroy": True,
        "expected": expected,
    }
