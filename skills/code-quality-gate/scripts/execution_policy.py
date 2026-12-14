#!/usr/bin/env python3
"""Explicit execution capabilities and scrubbed child environments (V5 C2).

Authorization is deny-by-default: a missing or unknown level authorizes
nothing, and patch/publish/merge are rejected at every level. Remote export
is a separate explicit allowlist, never implied by the level ordering.

``child_env`` builds a fresh environment for candidate-adjacent children
from a small forward list plus fixed scratch home/temp and locale settings.
It never forwards FAKE_* test knobs, ambient GIT_* overrides, passthrough
lists, profile directories, or signing/HMAC key variables under any name —
key-like denial wins even over an explicit ``passthrough`` prefix (which
exists only so the trusted verifier can pass its own FAKE_GIT_* doubles).
The sole
passthrough consumer is the trusted verifier injecting its own FAKE_GIT_*
test doubles; V5 children never pass it. Only the trusted verification
process (the attester/supervisor) may receive the selected signing key.

Stdlib only. Requires Python 3.11+.
"""

import tempfile
from collections.abc import Mapping
from pathlib import Path

LEVELS = ("read", "investigate", "test")
ALWAYS_FORBIDDEN = {"patch", "publish", "merge"}

_FORWARD_KEYS = {
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    "PYTHONIOENCODING", "PYTHONUTF8",
}
_DENIED_MARKERS = ("ATTESTATION", "HMAC")
_AMBIGUOUS = object()
_DEFAULT_SCRATCH = None


def _lookup(policy, key):
    """Case-insensitive mapping lookup; disagreeing duplicates fail closed."""
    matches = [value for name, value in policy.items()
               if isinstance(name, str) and name.lower() == key]
    if not matches:
        return None
    if any(match != matches[0] for match in matches[1:]):
        return _AMBIGUOUS
    return matches[0]


def _valid_allowlist(value):
    if value is True:
        return True
    if isinstance(value, (list, tuple, set)):
        return any(isinstance(item, str) and item.strip() for item in value)
    return False


def authorize(policy: dict, action: str) -> bool:
    """Return True only when ``policy`` explicitly permits ``action``.

    Levels are ordered read < investigate < test; a higher level includes
    the lower ones. Unknown levels and unknown actions authorize nothing.
    ``patch``/``publish``/``merge`` are always rejected. ``export`` requires
    its own non-empty allowlist in the policy; use ``authorize_export`` to
    check a specific destination.
    """
    if not isinstance(policy, dict) or not isinstance(action, str):
        return False
    action = action.strip().lower()
    if action in ALWAYS_FORBIDDEN:
        return False
    if action == "export":
        return _valid_allowlist(_lookup(policy, "export"))
    if action not in LEVELS:
        return False
    level = _lookup(policy, "level")
    if not isinstance(level, str):
        return False
    level = level.strip().lower()
    if level not in LEVELS:
        return False
    return LEVELS.index(action) <= LEVELS.index(level)


def authorize_export(policy: dict, destination: str) -> bool:
    """Return True only when the export allowlist names ``destination``."""
    if not isinstance(policy, dict) or not isinstance(destination, str):
        return False
    destination = destination.strip()
    if not destination:
        return False
    allowed = _lookup(policy, "export")
    if allowed is True:
        return True
    if isinstance(allowed, (list, tuple, set)):
        return any(isinstance(item, str) and item.strip() == destination for item in allowed)
    return False


def policy_for(config) -> dict:
    """Resolve the execution policy from operator config.

    An explicit ``execution_policy`` key wins (a malformed non-dict value
    resolves to the deny-all empty policy, never an upgrade). Otherwise a
    trusted-local V5 lane defaults to the full ``test`` level; anything
    else gets the deny-all empty policy.
    """
    if not isinstance(config, dict):
        return {}
    if "execution_policy" in config:
        explicit = config.get("execution_policy")
        return dict(explicit) if isinstance(explicit, dict) else {}
    v5 = config.get("v5")
    if isinstance(v5, dict) and v5.get("enabled") is True and v5.get("execution") in ("trusted-local", "restricted"):
        return {"level": "test"}
    return {}


def context_policy(ctx):
    """Effective ``(policy, applies)`` for a run context dict.

    ``applies`` is True for V5-shaped contexts (a scratch directory is
    bound or an explicit policy key is present); legacy contexts without
    either are not gated. A context policy dict wins; otherwise the policy
    is derived from the context config via ``policy_for``.
    """
    if not isinstance(ctx, dict):
        return {}, False
    policy = ctx.get("execution_policy")
    if not isinstance(policy, dict):
        policy = policy_for(ctx.get("config") or {})
    applies = ctx.get("scratch_dir") is not None or isinstance(ctx.get("execution_policy"), dict)
    return policy, applies


def default_scratch() -> Path:
    """Per-process private scratch directory for trusted local children."""
    global _DEFAULT_SCRATCH
    if _DEFAULT_SCRATCH is None:
        _DEFAULT_SCRATCH = Path(tempfile.mkdtemp(prefix="reviewgate-scratch-"))
    return _DEFAULT_SCRATCH


def _key_denied(upper_name):
    """Signing/HMAC key names are denied even over an explicit passthrough."""
    return (any(marker in upper_name for marker in _DENIED_MARKERS)
            or upper_name.endswith("_KEY") or upper_name == "KEY")


def _prefix_denied(upper_name):
    return upper_name.startswith("FAKE_") or upper_name.startswith("GIT_")


def _passthrough_match(upper_name, prefixes):
    for prefix in prefixes:
        if upper_name == prefix or (prefix.endswith("_") and upper_name.startswith(prefix)):
            return True
    return False


def child_env(source: dict, scratch: Path, passthrough=()) -> dict:
    """Build a scrubbed child environment rooted at ``scratch``.

    Only a fixed forward list (operator tool paths and process basics) is
    copied from ``source`` under canonical uppercase names; FAKE_*, GIT_*,
    key-like names and profile directories are dropped — denial wins even
    over ``passthrough``. Home and temp variables point at ``scratch`` and
    the locale is pinned. ``passthrough`` prefixes (exact name or
    trailing-underscore prefix) exist for trusted-verifier test doubles only.
    """
    if scratch is None or not str(scratch):
        raise ValueError("child_env requires a scratch directory")
    items = source.items() if isinstance(source, Mapping) else ()
    prefixes = {entry.upper() for entry in passthrough if isinstance(entry, str) and entry}
    env = {}
    for key, value in items:
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        upper = key.upper()
        if _key_denied(upper):
            continue
        if _passthrough_match(upper, prefixes):
            env[upper] = value
        elif not _prefix_denied(upper) and upper in _FORWARD_KEYS:
            env[upper] = value
    base = str(Path(scratch))
    env.update({
        "HOME": base,
        "USERPROFILE": base,
        "TEMP": base,
        "TMP": base,
        "TMPDIR": base,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env
