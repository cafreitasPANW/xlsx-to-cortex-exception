import copy
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openpyxl import Workbook

import migrate


def entry():
    source = {
        "sheet": "Sheet",
        "row": 2,
        "values": dict(zip(migrate.HEADERS, [
            "org/repo", 123, "/example.py", "/example.py:hash", "Rule",
            "HIGH", "SUPPRESSED", "author", "reviewer", "comment",
        ])),
    }
    return {
        "source": source, "source_sha256": migrate.source_hash(source),
        "decision": "equivalent", "equivalence_evidence": "Verified exact PR and resource scope",
        "description": "Reviewed", "reasonCategory": "OTHER",
        "conditions": [{"AND": [
            {"SEARCH_FIELD": "Finding Type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "SECRETS"},
            {"SEARCH_FIELD": "Repository File Path", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "/example.py"},
        ]}],
        "assetGroupIds": [123], "dateExpires": None,
    }


class PrepareTests(unittest.TestCase):
    def test_inventory_preserves_source_and_blocks_formula(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.xlsx"
            book = Workbook()
            sheet = book.active
            sheet.title = "Sheet"
            sheet.append(list(migrate.HEADERS))
            sheet.append(list(entry()["source"]["values"].values()))
            book.save(path)
            result = migrate.prepare(path, "Sheet")
            self.assertEqual(len(result["entries"]), 1)
            prepared = result["entries"][0]
            self.assertEqual(prepared["decision"], "needs_review")
            self.assertEqual(prepared["source"]["values"]["PR Number"], 123)
            sheet["A2"] = "=1+1"
            book.save(path)
            with self.assertRaisesRegex(migrate.MigrationError, "Formula"):
                migrate.prepare(path, "Sheet")


class ReviewTests(unittest.TestCase):
    def test_only_equivalent_rows_are_selected(self):
        ready = entry()
        pending = copy.deepcopy(ready)
        pending["decision"] = "needs_review"
        selected, skipped = migrate.reviewed_entries({"format": 1, "entries": [pending, ready]})
        self.assertEqual((len(selected), skipped), (1, 1))
        self.assertEqual(selected[0][1]["bindings"], [{"policyType": "appsec", "mode": "GLOBAL"}])

    def test_invalid_reviews_fail_closed(self):
        for change in ("source", "evidence", "conditions", "type", "expiry", "status"):
            item = entry()
            if change == "source":
                item["source"]["values"]["PR Number"] = 999
            elif change == "evidence":
                item["equivalence_evidence"] = ""
            elif change == "conditions":
                item["conditions"] = []
            elif change == "type":
                item["conditions"][0]["AND"].pop(0)
            elif change == "expiry":
                item["dateExpires"] = "2000-01-01T00:00:00Z"
            else:
                item["source"]["values"]["Status"] = "OPEN"
                item["source_sha256"] = migrate.source_hash(item["source"])
            with self.subTest(change=change), self.assertRaises(migrate.MigrationError):
                migrate.reviewed_entries({"format": 1, "entries": [item]})

    def test_duplicate_rows_are_rejected(self):
        with self.assertRaisesRegex(migrate.MigrationError, "duplicate"):
            migrate.reviewed_entries({"format": 1, "entries": [entry(), entry()]})


class ApplyTests(unittest.TestCase):
    def test_collision_prevents_all_posts(self):
        item = entry()
        payload = migrate.build_payload(item)
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", return_value=[{"name": payload["name"].upper()}]
        ) as request:
            with self.assertRaisesRegex(migrate.MigrationError, "reconciliation"):
                migrate.apply([(item, payload)], {}, Path(directory) / "results.jsonl")
            self.assertEqual(request.call_count, 1)

    def test_success_is_journaled_and_failure_stops(self):
        first = entry()
        second = copy.deepcopy(first)
        second["source"]["row"] = 3
        second["source_sha256"] = migrate.source_hash(second["source"])
        ready = [(item, migrate.build_payload(item)) for item in (first, second)]
        responses = [[], {"id": "test-id", "status": "PENDING_APPROVAL"},
                     migrate.MigrationError("network error")]
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", side_effect=responses
        ) as request:
            journal = Path(directory) / "results.jsonl"
            with self.assertRaisesRegex(migrate.MigrationError, "network error"):
                migrate.apply(ready, {}, journal)
            records = [json.loads(line) for line in journal.read_text().splitlines()]
            self.assertEqual([record["action"] for record in records], ["attempt", "created", "attempt"])
            self.assertEqual(records[1]["id"], "test-id")
            self.assertEqual(request.call_count, 3)

    def test_identical_active_exception_is_reused(self):
        item = entry()
        payload = migrate.build_payload(item)
        existing = {**payload, "id": "existing-id", "status": "APPROVED"}
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", return_value=[existing]
        ) as request:
            journal = Path(directory) / "results.jsonl"
            migrate.apply([(item, payload)], {}, journal)
            self.assertEqual(request.call_count, 1)
            record = json.loads(journal.read_text())
            self.assertEqual((record["action"], record["id"]), ("existing", "existing-id"))

    def test_legacy_name_is_reused_without_duplicate(self):
        item = entry()
        payload = migrate.build_payload(item)
        legacy_name = migrate.LEGACY_NAME_PREFIX + payload["name"][len(migrate.NAME_PREFIX):]
        existing = {**payload, "name": legacy_name, "id": "existing-id", "status": "APPROVED"}
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", return_value=[existing]
        ) as request:
            journal = Path(directory) / "results.jsonl"
            migrate.apply([(item, payload)], {}, journal)
            self.assertEqual(request.call_count, 1)
            self.assertEqual(json.loads(journal.read_text())["existing_name"], legacy_name)

    def test_both_names_stop_before_creation(self):
        item = entry()
        payload = migrate.build_payload(item)
        legacy_name = migrate.LEGACY_NAME_PREFIX + payload["name"][len(migrate.NAME_PREFIX):]
        existing = [{**payload, "id": "one", "status": "APPROVED"},
                    {**payload, "name": legacy_name, "id": "two", "status": "APPROVED"}]
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", return_value=existing
        ) as request:
            with self.assertRaisesRegex(migrate.MigrationError, "reconciliation"):
                migrate.apply([(item, payload)], {}, Path(directory) / "results.jsonl")
            self.assertEqual(request.call_count, 1)

    def test_rejected_exception_is_not_reused(self):
        item = entry()
        payload = migrate.build_payload(item)
        with tempfile.TemporaryDirectory() as directory, patch.object(
            migrate, "request_api", return_value=[{**payload, "id": "id", "status": "REJECTED"}]
        ):
            with self.assertRaisesRegex(migrate.MigrationError, "reconciliation"):
                migrate.apply([(item, payload)], {}, Path(directory) / "results.jsonl")

    def test_http_origin_validation(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            "os.environ", {"CORTEX_BASE_URL": "https://example.com/path",
                           "CORTEX_API_KEY": "secret", "CORTEX_API_KEY_ID": "id"}
        ):
            with self.assertRaisesRegex(migrate.MigrationError, "HTTPS origin"):
                migrate.load_env(Path(directory) / ".env")


class AutomaticTests(unittest.TestCase):
    def rule(self, name="Rule", scanner="SECRETS"):
        return {"id": "APPSEC_TEST_1", "name": name, "scanner": scanner, "isEnabled": True}

    def inventory(self):
        return {"entries": [entry()]}

    def test_example_payload_and_round_trip(self):
        result = migrate.automatic_plan(self.inventory(), [self.rule()])
        ready, blocked = migrate.automatic_entries(result)
        payload = ready[0][1]
        self.assertRegex(payload["name"], r"^prisma_policy_exception_[0-9a-f]{24}$")
        self.assertEqual(blocked, 0)
        self.assertEqual(payload["reasonCategory"], "OTHER")
        self.assertIn("Automatically generated from Prisma Cloud", payload["description"])
        self.assertEqual(payload["conditions"], [{"AND": [
            {"SEARCH_FIELD": "Finding Type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "SECRETS"},
            {"SEARCH_FIELD": "Finding Name", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "Rule"},
            {"SEARCH_FIELD": "File Path", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": "/example.py"},
            {"SEARCH_FIELD": "Repository Name", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": "org/repo"},
        ]}])

    def test_iac_suffix_matches_without_fuzzy_mapping(self):
        rule = self.rule("Rule misconfiguration detected in code", "IAC")
        result = migrate.automatic_plan(self.inventory(), [rule])
        self.assertEqual(result["exceptionCount"], 1)
        self.assertEqual(result["entries"][0]["payload"]["conditions"][0]["AND"][0]["SEARCH_VALUE"],
                         "IAC_MISCONFIGURATION")
        self.assertEqual(result["ruleMappings"]["Rule"]["name"], rule["name"])
        result = migrate.automatic_plan(self.inventory(), [self.rule("Similar Rule", "IAC")])
        self.assertEqual(len(result["blocked"]), 1)

    def test_missing_and_ambiguous_rules_are_blocked(self):
        for rules in ([], [self.rule(), {**self.rule(), "id": "APPSEC_TEST_2"}]):
            with self.subTest(rules=rules):
                result = migrate.automatic_plan(self.inventory(), rules)
                self.assertEqual(result["exceptionCount"], 0)
                self.assertEqual(len(result["blocked"]), 1)

    def test_override_must_resolve_to_a_real_rule(self):
        result = migrate.automatic_plan(self.inventory(), [self.rule("Renamed")], {"Rule": "APPSEC_TEST_1"})
        self.assertEqual(result["exceptionCount"], 1)
        result = migrate.automatic_plan(self.inventory(), [self.rule()], {"Rule": "nonexistent"})
        self.assertEqual(len(result["blocked"]), 1)
        with self.assertRaises(migrate.MigrationError):
            migrate.automatic_plan(self.inventory(), [self.rule()], [])

    def test_missing_scope_is_blocked(self):
        for key in ("Repository", "File Path", "Policy ID"):
            inventory = self.inventory()
            inventory["entries"][0]["source"]["values"][key] = None
            with self.subTest(key=key):
                result = migrate.automatic_plan(inventory, [self.rule()])
                self.assertEqual(len(result["blocked"]), 1)

    def test_duplicate_prs_share_stable_exception(self):
        inventory = self.inventory()
        second = copy.deepcopy(inventory["entries"][0])
        second["source"]["row"] = 99
        second["source"]["values"]["PR Number"] = 456
        second["source_sha256"] = migrate.source_hash(second["source"])
        inventory["entries"].append(second)
        result = migrate.automatic_plan(inventory, [self.rule()])
        self.assertEqual(result["exceptionCount"], 1)
        self.assertEqual(result["entries"][0]["source_rows"], [2, 99])
        self.assertEqual([s["values"]["PR Number"] for s in result["entries"][0]["sources"]], [123, 456])
        reversed_result = migrate.automatic_plan({"entries": list(reversed(inventory["entries"]))}, [self.rule()])
        self.assertEqual(result["entries"][0]["payload"], reversed_result["entries"][0]["payload"])

    def test_plan_edits_are_rejected(self):
        result = migrate.automatic_plan(self.inventory(), [self.rule()])
        result["entries"][0]["payload"]["conditions"][0]["AND"].pop()
        with self.assertRaises(migrate.MigrationError):
            migrate.automatic_entries(result)

    def test_rules_pagination(self):
        responses = [
            {"rules": [self.rule()], "nextOffset": 100},
            {"rules": [self.rule("Other")], "nextOffset": None},
        ]
        with patch.object(migrate, "request_api", side_effect=responses) as request:
            self.assertEqual(len(migrate.get_rules({})), 2)
            self.assertIn("offset=100", request.call_args.kwargs["endpoint"])
        with patch.object(migrate, "request_api", return_value={"rules": [], "nextOffset": 0}):
            with self.assertRaisesRegex(migrate.MigrationError, "advance"):
                migrate.get_rules({})

    def test_apply_requires_scope_and_partial_confirmation(self):
        result = migrate.automatic_plan(self.inventory(), [self.rule()])
        result["blocked"] = [{"row": 3, "policy": "missing", "error": "not found"}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            migrate.write_private_json(path, result)
            for extra, message in (([], "scope-change"), (["--accept-scope-change"], "blocked")):
                with patch("sys.argv", ["migrate.py", "apply", str(path), "--confirm-global",
                                        "--journal", str(Path(directory) / "journal.jsonl"), *extra]), \
                        patch.object(migrate, "request_api") as request:
                    with self.assertRaisesRegex(migrate.MigrationError, message):
                        migrate.main()
                    request.assert_not_called()

    def test_summary_displays_mapping_and_blocked_reason(self):
        result = migrate.automatic_plan(self.inventory(), [self.rule()])
        result["blocked"] = [
            {"row": 8, "policy": "Custom rule", "error": "Expected one Cortex rule, found 0; provide a policy-to-rule-ID mapping"},
            {"row": 9, "policy": "Custom rule", "error": "Expected one Cortex rule, found 0; provide a policy-to-rule-ID mapping"},
        ]
        result["sourceRows"] = 3
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            migrate.print_automatic_summary(result)
        text = out.getvalue()
        for expected in ("Prisma : Rule", "Cortex : Rule [APPSEC_TEST_1]", "Custom rule",
                         "No matching rule found", "8, 9 (2 total)", "Mapped rows:          1"):
            self.assertIn(expected, text)

    def test_simple_workflow_requires_confirmation_and_reports_partial_apply(self):
        inventory = self.inventory()
        second = copy.deepcopy(inventory["entries"][0])
        second["source"]["row"] = 3
        second["source"]["values"]["Policy ID"] = "Missing rule"
        second["source_sha256"] = migrate.source_hash(second["source"])
        inventory["entries"].append(second)
        with tempfile.TemporaryDirectory() as directory:
            original = Path.cwd()
            try:
                import os
                os.chdir(directory)
                for answer, should_apply in (("no", False), ("CREATE", True)):
                    with patch("sys.argv", ["migrate.py", "migrate", "input.xlsx"]), \
                            patch.object(migrate, "load_env", return_value={"CORTEX_BASE_URL": "https://example.com"}), \
                            patch.object(migrate, "prepare", return_value=inventory), \
                            patch.object(migrate, "get_rules", return_value=[self.rule()]), \
                            patch("builtins.input", return_value=answer), \
                            patch.object(migrate, "apply") as apply, \
                            contextlib.redirect_stdout(io.StringIO()) as output:
                        if should_apply:
                            with self.assertRaisesRegex(migrate.MigrationError, "1 rows were not migrated"):
                                migrate.main()
                            apply.assert_called_once()
                            self.assertEqual(len(apply.call_args.args[0]), 1)
                        else:
                            migrate.main()
                            apply.assert_not_called()
                            self.assertIn("Cancelled", output.getvalue())
                        self.assertIn("Missing rule", output.getvalue())
                        self.assertIn("https://example.com", output.getvalue())
            finally:
                os.chdir(original)

    def test_simple_workflow_without_interactive_input_does_not_apply(self):
        with patch("builtins.input", side_effect=EOFError), \
                contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(migrate.MigrationError, "no exceptions created"):
            migrate.confirm_migration({"blocked": []})

    def test_simple_limit_applies_only_selected_exceptions(self):
        inventory = self.inventory()
        second = copy.deepcopy(inventory["entries"][0])
        second["source"]["row"] = 3
        second["source"]["values"]["File Path"] = "/another.py"
        second["source_sha256"] = migrate.source_hash(second["source"])
        inventory["entries"].append(second)
        with patch("sys.argv", ["migrate.py", "migrate", "input.xlsx", "--limit", "1"]), \
                patch.object(migrate, "load_env", return_value={"CORTEX_BASE_URL": "https://example.com"}), \
                patch.object(migrate, "prepare", return_value=inventory), \
                patch.object(migrate, "get_rules", return_value=[self.rule()]), \
                patch.object(migrate, "write_private_json") as write, \
                patch.object(migrate, "apply") as apply, \
                patch("builtins.input", return_value="CREATE"), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            migrate.main()
        self.assertEqual(len(write.call_args.args[1]["entries"]), 2)
        apply.assert_called_once()
        self.assertEqual(len(apply.call_args.args[0]), 1)
        self.assertIn("Pilot limit: 1 of 2 planned exceptions selected; 1 deferred.", output.getvalue())

    def test_simple_limit_must_be_positive_before_network_access(self):
        for value in ("0", "-1"):
            with self.subTest(value=value), \
                    patch("sys.argv", ["migrate.py", "migrate", "input.xlsx", "--limit", value]), \
                    patch.object(migrate, "get_rules") as get_rules, \
                    self.assertRaisesRegex(migrate.MigrationError, "--limit must be a positive integer"):
                migrate.main()
            get_rules.assert_not_called()


if __name__ == "__main__":
    unittest.main()
