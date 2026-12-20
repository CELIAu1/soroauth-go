import json
import tempfile
import unittest
from pathlib import Path

import branch_protection_drift


class BranchProtectionDriftTest(unittest.TestCase):
    def test_required_check_renamed_is_drift(self):
        policy = json.loads(Path(".github/branch-protection.json").read_text())
        live = {
            "rules": [
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "strict_required_status_checks": True,
                        "required_status_checks": [
                            {"context": "vet and test"},
                            {"context": "renamed golden check"},
                            {"context": "contracts build and test"},
                            {"context": "supply chain scan"},
                        ],
                    },
                },
                {"type": "required_review_thread_resolution"},
                {"type": "required_linear_history"},
                {
                    "type": "pull_request",
                    "parameters": {
                        "required_approving_review_count": 1,
                        "dismiss_stale_reviews_on_push": True,
                        "require_code_owner_reviews": False,
                        "require_last_push_approval": False,
                    },
                },
            ]
        }
        differences = branch_protection_drift.compare_policy(
            branch_protection_drift.normalize_live(live), policy
        )
        self.assertTrue(any("required_status_checks" in item for item in differences))

    def test_required_review_thread_resolution_is_compared(self):
        policy = json.loads(Path(".github/branch-protection.json").read_text())
        live = branch_protection_drift.normalize_live({"rules": []})
        differences = branch_protection_drift.compare_policy(live, policy)
        self.assertTrue(
            any("required_review_thread_resolution" in item for item in differences)
        )

    def test_makefile_index_uses_committed_required_checks(self):
        policy = json.loads(Path(".github/branch-protection.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            makefile = Path(tmp) / "Makefile"
            makefile.write_text("Required: vet and test\n", encoding="utf-8")
            missing = branch_protection_drift.makefile_mentions_required_checks(
                makefile, policy["required_status_checks"]
            )
        self.assertIn("golden vectors are reproducible", missing)


if __name__ == "__main__":
    unittest.main()
