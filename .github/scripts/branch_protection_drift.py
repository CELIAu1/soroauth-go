#!/usr/bin/env python3
"""Compare live branch rules against the committed policy and Makefile index."""

import json
import os
import sys
from pathlib import Path


REQUIRED_REVIEW_THREAD_RESOLUTION = "required_review_thread_resolution"


def normalize_live(payload):
    """Normalize legacy branch protection and ruleset API shapes."""
    if isinstance(payload, list):
        payload = {"rules": payload}
    if "rules" in payload:
        rules = payload.get("rules") or []
        normalized = {
            "required_status_checks": [],
            "required_review_thread_resolution": False,
            "required_pull_request_reviews": {
                "required_approving_review_count": 0,
                "require_code_owner_reviews": False,
                "dismiss_stale_reviews": False,
                "require_last_push_approval": False,
            },
            "enforce_admins": False,
            "require_linear_history": False,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "strict_required_status_checks": False,
            "merge_methods": [],
        }
        for rule in rules:
            rule_type = rule.get("type")
            if rule_type == "required_status_checks":
                checks = rule.get("parameters", {}).get("required_status_checks", [])
                normalized["required_status_checks"] = sorted(
                    check.get("context") or check.get("name", "") for check in checks
                )
                normalized["strict_required_status_checks"] = bool(
                    rule.get("parameters", {}).get("strict_required_status_checks")
                )
            elif rule_type == REQUIRED_REVIEW_THREAD_RESOLUTION:
                normalized[REQUIRED_REVIEW_THREAD_RESOLUTION] = True
            elif rule_type == "pull_request":
                params = rule.get("parameters", {})
                normalized["required_pull_request_reviews"] = {
                    "required_approving_review_count": params.get("required_approving_review_count", 0),
                    "require_code_owner_reviews": params.get("require_code_owner_reviews", False),
                    "dismiss_stale_reviews": params.get("dismiss_stale_reviews_on_push", False),
                    "require_last_push_approval": params.get("require_last_push_approval", False),
                }
                allowed = params.get("allowed_merge_methods")
                if allowed is not None:
                    normalized["merge_methods"] = sorted(
                        str(method).lower() for method in allowed
                    )
            elif rule_type == "required_linear_history":
                normalized["require_linear_history"] = True
            elif rule_type == "non_fast_forward":
                normalized["allow_force_pushes"] = False
            elif rule_type == "deletion":
                normalized["allow_deletions"] = False
            elif rule_type == "merge_queue":
                normalized["merge_methods"] = sorted(
                    rule.get("parameters", {}).get("merge_method", [])
                )
        return normalized

    status = payload.get("required_status_checks") or {}
    reviews = payload.get("required_pull_request_reviews") or {}
    return {
        "required_status_checks": sorted(status.get("contexts") or []),
        "required_review_thread_resolution": bool(payload.get("required_conversation_resolution")),
        "required_pull_request_reviews": {
            "required_approving_review_count": reviews.get("required_approving_review_count", 0),
            "require_code_owner_reviews": reviews.get("require_code_owner_reviews", False),
            "dismiss_stale_reviews": reviews.get("dismiss_stale_reviews", False),
            "require_last_push_approval": reviews.get("require_last_push_approval", False),
        },
        "enforce_admins": bool(payload.get("enforce_admins", {}).get("enabled")) if isinstance(payload.get("enforce_admins"), dict) else bool(payload.get("enforce_admins")),
        "require_linear_history": bool(payload.get("required_linear_history", {}).get("enabled")) if isinstance(payload.get("required_linear_history"), dict) else bool(payload.get("required_linear_history")),
        "allow_force_pushes": bool(payload.get("allow_force_pushes")),
        "allow_deletions": bool(payload.get("allow_deletions")),
        "strict_required_status_checks": bool(status.get("strict")),
        "merge_methods": [],
    }


def compare_policy(live, committed):
    differences = []
    for key in (
        "required_status_checks",
        "required_review_thread_resolution",
        "required_pull_request_reviews",
        "enforce_admins",
        "require_linear_history",
        "allow_force_pushes",
        "allow_deletions",
        "strict_required_status_checks",
        "merge_methods",
    ):
        live_value = live.get(key)
        committed_value = committed.get(key)
        if key == "required_status_checks" and isinstance(live_value, list):
            live_value = sorted(live_value)
        if isinstance(committed_value, list):
            committed_value = sorted(committed_value)
        if live_value != committed_value:
            differences.append(
                f"{key}: live={live_value!r} committed={committed_value!r}"
            )
    return differences


def makefile_mentions_required_checks(makefile: Path, required: list[str]) -> list[str]:
    text = makefile.read_text(encoding="utf-8")
    missing = [check for check in required if f"Required: " not in text or check not in text]
    return missing


def main():
    """Main entry point for branch protection drift detection."""
    live_str = os.environ.get("LIVE_PROTECTION_JSON", "")
    committed_str = os.environ.get("COMMITTED_PROTECTION_JSON", "")
    committed_path = os.environ.get(
        "COMMITTED_PROTECTION_PATH", ".github/branch-protection.json"
    )
    makefile_path = os.environ.get("MAKEFILE_PATH", "Makefile")
    try:
        if committed_str:
            committed = json.loads(committed_str)
        else:
            committed = json.loads(Path(committed_path).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        print(f"Failed to parse policy JSON: {exc}")
        sys.exit(1)

    differences = []
    if os.environ.get("MAKEFILE_ONLY") != "1":
        if not live_str:
            print("Missing LIVE_PROTECTION_JSON")
            sys.exit(1)
        try:
            live_payload = json.loads(live_str)
            live = normalize_live(live_payload)
        except json.JSONDecodeError as exc:
            print(f"Failed to parse live policy JSON: {exc}")
            sys.exit(1)
        differences.extend(compare_policy(live, committed))
    missing = makefile_mentions_required_checks(
        Path(makefile_path), committed.get("required_status_checks", [])
    )
    if missing:
        differences.append(
            "Makefile required-check index missing: " + ", ".join(missing)
        )

    if differences:
        print("DRIFT_DETECTED=true")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("drift_detected=true\n")
        report = Path(os.environ.get("DRIFT_REPORT", "/tmp/drift-report.md"))
        report.parent.mkdir(parents=True, exist_ok=True)
        with report.open("w", encoding="utf-8") as f:
            f.write("# Branch Protection Drift Detected\n\n")
            f.write(f"Found {len(differences)} differences between live and committed branch protection configuration.\n\n")
            f.write("## Differences\n")
            for d in differences:
                f.write(f"- {d}\n")
            f.write("\n---\n")
            f.write("## Committed Configuration\n```json\n")
            json.dump(committed, f, indent=2)
            f.write("\n```\n")
            f.write("## Live Configuration\n```json\n")
            json.dump(live, f, indent=2)
            f.write("\n```\n")
    else:
        print("NO_DRIFT_DETECTED=true")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("drift_detected=false\n")


if __name__ == "__main__":
    main()