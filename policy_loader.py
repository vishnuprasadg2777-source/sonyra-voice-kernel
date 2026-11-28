"""
SONYRA Startup Policy Pre-Flight Validator (policy_loader.py)
Validates policies/active_policy.json on startup and pins its SHA-256 hash.
Zero external dependencies (Python 3 standard library only).
"""

import hashlib
import json
import os
from typing import Any, Dict, Tuple

DEFAULT_POLICY_PATH = os.path.join(os.path.dirname(__file__), "policies", "active_policy.json")


class PolicyValidationError(RuntimeError):
    """Raised when active_policy.json fails deterministic pre-flight validation."""


def load_and_validate_policy(path: str = DEFAULT_POLICY_PATH) -> Tuple[Dict[str, Any], str]:
    if not os.path.isfile(path):
        raise PolicyValidationError(f"Policy file missing: {path}")

    with open(path, "rb") as raw_f:
        raw_bytes = raw_f.read()

    policy_hash = hashlib.sha256(raw_bytes).hexdigest()

    try:
        policy = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyValidationError(f"Malformed JSON in policy file: {exc}") from exc

    required_top = ["policy_version", "protected_files", "confidence_threshold", "profiles"]
    for key in required_top:
        if key not in policy:
            raise PolicyValidationError(f"Missing required policy key: {key}")

    if not isinstance(policy["profiles"], dict) or not policy["profiles"]:
        raise PolicyValidationError("Policy must define at least one industry profile.")

    for prof_id, prof in policy["profiles"].items():
        for field in ("label", "default_action", "allowed_actions", "entities", "targets", "constraints"):
            if field not in prof:
                raise PolicyValidationError(f"Profile '{prof_id}' missing field '{field}'")
        if not prof["entities"] or not prof["targets"]:
            raise PolicyValidationError(f"Profile '{prof_id}' must define non-empty entities and targets.")

    return policy, policy_hash


def get_profile(policy: Dict[str, Any], profile_id: str) -> Dict[str, Any]:
    profiles = policy.get("profiles", {})
    if profile_id in profiles:
        return profiles[profile_id]
    return profiles["supply_chain"]
