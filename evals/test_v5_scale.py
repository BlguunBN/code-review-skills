from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from v5_corpus import audit_set, development_cases


FIXTURES = Path(__file__).resolve().parent / "fixtures"
SEVERITIES = ("critical", "high", "high", "medium")
SEAL_CONTRACTS = (
    "Archive exports bind every document to one owning campus. A recipient must have an active role for that campus before the archive key is issued.",
    "The moderation queue preserves the ordering token when a message moves between review workers. A stale worker cannot overwrite a newer decision.",
    "A payment reversal releases only the reservation created by the same transaction. Retrying a settled reversal must leave the ledger unchanged.",
    "The media endpoint serves only objects whose storage prefix matches the requesting workspace. Private thumbnails inherit the original object's visibility.",
    "A scheduled report uses the reporting timezone stored with the account. A daylight transition cannot drop or repeat a billable date.",
    "A signed callback is accepted once for each provider event identifier. Replays with a different body are rejected and never change the original result.",
    "A placement decision belongs to the learner and application pair recorded in the admission packet. Changing one identifier cannot reuse the other application's status.",
    "The search cursor describes the last complete sort key, including its stable tie breaker. A page boundary cannot silently skip equal-ranked records.",
    "An uploaded worksheet becomes visible only after its scan receipt matches the immutable object digest. A failed scan must not publish the original object.",
    "The retention worker deletes only rows older than the tenant's configured interval. A future-dated correction remains available to the case owner.",
    "Invoice aggregation sums only settled ledger entries inside the billing period. Voided charges never contribute to the printed total.",
    "A timed exam submission locks the answer sheet after the network grace window. Late packets never overwrite an already graded attempt.",
    "The inventory sync ignores warehouse events older than the last accepted revision. Out-of-order deltas cannot revive a removed SKU.",
    "A patient referral transfers ownership only when the receiving clinic accepts the signed consent. Pending referrals remain private to the origin clinic.",
    "The payroll export excludes terminated employees after their final pay date. Retroactive bonuses still require an active approval record.",
    "A delivery route shares its live location only with the assigned driver and dispatcher. Completed routes expire from the tracking cache.",
    "The course forum hides deleted threads from students while retaining moderator audit history. Restored threads keep their original author.",
    "A bank transfer reserves funds before writing the external ledger entry. Failed settlement releases the reservation exactly once.",
    "The survey builder rejects branching rules that reference questions from another workspace. Draft previews never publish cross-tenant logic.",
    "A support ticket merge preserves internal notes from both tickets. Customer-visible replies remain attached to the original thread.",
    "The device enrollment endpoint accepts a certificate only when its serial matches an unexpired fleet record. Revoked devices cannot re-enroll silently.",
    "A payroll adjustment requires two distinct approvers before changing a locked pay run. The same approver cannot satisfy both slots.",
    "The notification digest collapses duplicate alerts for one recipient within an hour. Read alerts do not reappear in the afternoon email.",
    "A clinical scheduling search returns slots from the requesting practitioner's clinic. Shared rooms never expose another clinic's appointments.",
    "The grant proposal budget block prohibits spending categories that the awarding agency excluded. Draft allocations cannot bypass the funder cap.",
    "The inventory forecast drops negative demand outliers flagged by the warehouse audit. Missing history remains an explicit data gap.",
    "A student transcript release requires the registrar to verify the destination institution. Cached links expire after the pickup window.",
    "The escrow release job checks that both inspection reports are final before paying the contractor. Open disputes suspend release.",
    "A warehouse transfer accepts only pallet labels belonging to the source facility. Mis-scanned pallets stay quarantined for review.",
    "A waitlist promotion confirms the patient still needs an appointment before releasing the held slot. Cancelled requests never consume capacity.",
)
SEAL_SOURCES = (
    ("archive.py", "def export_item(item, campus, recipient):\n    return item.campus_id == campus.id and recipient.active\n", "def export_item(item, campus, recipient):\n    return item.campus_id == campus.id and recipient.campus_id == campus.id and recipient.active\n"),
    ("queue.ts", "export function move(task, worker) {\n  return { ...task, worker: worker.id };\n}\n", "export function move(task, worker) {\n  return { ...task, worker: worker.id, version: task.version + 1 };\n}\n"),
    ("ledger.sql", "update reservations set released = true where account_id = $1;\n", "update reservations set released = true where account_id = $1 and reversal_id = $2;\n"),
    ("media.py", "def visible(obj, workspace):\n    return obj.prefix.startswith(workspace.slug)\n", "def visible(obj, workspace):\n    return obj.prefix == workspace.storage_prefix\n"),
    ("calendar.ts", "export function billableDays(start, end) {\n  return Math.round((end - start) / 86400000);\n}\n", "export function billableDays(start, end, zone) {\n  return calendarDays(start, end, zone);\n}\n"),
    ("callback.go", "func Accept(event Event) bool {\n    return verify(event.Signature)\n}\n", "func Accept(event Event) bool {\n    return verify(event.Signature) && seen(event.ID) == false\n}\n"),
    ("placement.rb", "def status(learner, application)\n  Application.find(application).status\nend\n", "def status(learner, application)\n  Application.where(id: application, learner_id: learner).pick(:status)\nend\n"),
    ("cursor.json", "{\"sort\": \"rank\", \"after\": \"rank\"}\n", "{\"sort\": [\"rank\", \"id\"], \"after\": [\"rank\", \"id\"]}\n"),
    ("scan.yml", "scan:\n  publish_on: complete\n  digest: optional\n", "scan:\n  publish_on: complete\n  digest: required\n"),
    ("retention.py", "def retained(row, cutoff):\n    return row.created_at >= cutoff\n", "def retained(row, cutoff):\n    return row.created_at >= cutoff or row.corrected_at >= cutoff\n"),
)


def _id(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _changed_path(case):
    return next(file for file in case["files"] if file["path"] != "CONTRACT.md" and file.get("after", file.get("before")) != file.get("before"))


def sealed_stand_ins():
    """Synthetic interface stand-ins for custody/audit plumbing only.

    The ten source templates are intentionally repetitive and carry generated
    case tags. They validate partition, witness and audit structure; they are
    not the private 30-family holdout and must never be cited as detection
    evidence. The real sealed key is operator-only and needs independently
    authored defect families.
    """
    catalog = json.loads((FIXTURES / "v5-families.json").read_text(encoding="utf-8"))
    slots = sorted(family for family, split in catalog["families"].items() if split == "sealed")
    categories = [category for category, count in sorted(catalog["defects"]["sealed"].items()) for _ in range(count)]
    symbols = {
        "archive.py": "export_item", "queue.ts": "move", "ledger.sql": "reservations",
        "media.py": "visible", "calendar.ts": "billableDays", "callback.go": "Accept",
        "placement.rb": "status", "cursor.json": "sort", "scan.yml": "scan",
        "retention.py": "retained",
    }
    cases = []
    cursor = 0
    for family_index, family in enumerate(slots):
        contract = SEAL_CONTRACTS[family_index]
        path, before, after = SEAL_SOURCES[family_index % len(SEAL_SOURCES)]
        for index in range(5):
            truth = None
            candidate_after = after + f'\n# stand-in "{family}-{index}"\n'
            if index < 4:
                category = categories[cursor]
                cursor += 1
                truth = {
                    "root": f"stand-in-{family}-{index}",
                    "category": category,
                    "severity": SEVERITIES[(index + family_index) % 4],
                    "path": path,
                    "line": 2,
                    "cross_file": index == family_index % 4 or category == "cross-file",
                }
            else:
                candidate_after = before + f'\n# safe stand-in "{family}"\n'
            support_path = f"src/{family}_consumer.py"
            support_symbol = symbols[path]
            support_source = f"from .{family}_service import {support_symbol}\n\ndef consume(value):\n    return {support_symbol}\n"
            witness = {"kind": "static", "contract": contract, "reviewer": "test stand-in", "path": path, "line": 2}
            if truth and truth["cross_file"]:
                witness["support_path"] = support_path
                witness["symbol"] = support_symbol
            cases.append({
                "id": _id(f"sealed/{family}/{index}"),
                "family": family,
                "split": "sealed",
                "files": [
                    {"path": "CONTRACT.md", "before": contract},
                    {"path": path, "before": before, "after": candidate_after},
                    {"path": support_path, "before": support_source},
                ],
                "truth": truth,
                "witness": witness,
            })
    return cases


class ScaleTests(unittest.TestCase):
    def test_development_catalog_has_frozen_counts_and_primary_denominators(self):
        cases = development_cases()
        result = audit_set(cases)
        catalog = json.loads((FIXTURES / "v5-families.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 150)
        self.assertEqual(len({case["family"] for case in cases}), 30)
        self.assertEqual(sum(case["truth"] is None for case in cases), 30)
        self.assertEqual(len({case["id"] for case in cases}), 150)
        self.assertEqual(result["development"]["category_counts"], catalog["defects"]["dev"])
        self.assertEqual(result["development"]["severity_counts"], {"critical": 30, "high": 60, "medium": 30})
        self.assertEqual(result["development"]["normalized_patch_count"], 150)
        self.assertEqual(result["status"], "development-only")
        self.assertFalse(result["holdout_claim_allowed"])
        family_contracts = {}
        for family in {case["family"] for case in cases}:
            member = next(case for case in cases if case["family"] == family)
            family_contracts[family] = next(file["before"] for file in member["files"] if file["path"] == "CONTRACT.md")
        self.assertEqual(len(family_contracts), 30)
        pilot = json.loads((FIXTURES / "v5-dev.json").read_text(encoding="utf-8"))
        expanded_by_id = {case["id"]: case for case in cases}
        for case in pilot:
            self.assertEqual(expanded_by_id[case["id"]]["files"], case["files"])
            self.assertIsNotNone(expanded_by_id[case["id"]]["witness"])
            self.assertEqual(expanded_by_id[case["id"]]["split"], "dev")
        for family in {case["family"] for case in cases}:
            members = [case for case in cases if case["family"] == family]
            self.assertEqual(len(members), 5)
            self.assertEqual(Counter(case["truth"]["severity"] for case in members if case["truth"]),
                             {"critical": 1, "high": 2, "medium": 1})
            self.assertTrue(any(case["truth"] and case["truth"]["cross_file"] for case in members))
            self.assertEqual(len({case["truth"]["root"] for case in members if case["truth"]}), 4)
            for case in (case for case in members if case["truth"] and case["truth"]["cross_file"]):
                witness = case["witness"]
                self.assertIn("support_path", witness)
                self.assertIn("symbol", witness)
                support = next(file for file in case["files"] if file["path"] == witness["support_path"])
                changed = _changed_path(case)
                self.assertNotEqual(support["path"], changed["path"])
                self.assertEqual(support.get("after", support["before"]), support["before"])
                self.assertIn(witness["symbol"], changed.get("after", changed["before"]))
                self.assertIn(witness["symbol"], support["before"])
        self.assertEqual(cases, development_cases())

    def test_audit_validates_synthetic_sealed_interface_and_keeps_no_key(self):
        dev = development_cases()
        sealed = sealed_stand_ins()
        result = audit_set(dev, sealed)
        self.assertEqual(result["status"], "development-and-sealed-structure-validated")
        self.assertEqual(result["development"]["case_count"], 150)
        self.assertEqual(result["sealed"]["case_count"], 150)
        self.assertFalse(result["quality_claim_allowed"])
        self.assertEqual(len(sealed), 150)
        with self.assertRaisesRegex(ValueError, "family overlap|150|development family"):
            audit_set(dev, dev[:50])

    def test_rejects_missing_cases_and_severity_or_category_imbalance(self):
        cases = development_cases()
        with self.assertRaisesRegex(ValueError, "150"):
            audit_set(cases[:-1])
        changed_severity = deepcopy(cases)
        next(case for case in changed_severity if case["truth"])["truth"]["severity"] = "low"
        with self.assertRaisesRegex(ValueError, "severity"):
            audit_set(changed_severity)
        changed_category = deepcopy(cases)
        first_positive = next(case for case in changed_category if case["truth"])
        first_positive["truth"]["category"] = "dependency" if first_positive["truth"]["category"] != "dependency" else "api"
        with self.assertRaisesRegex(ValueError, "category"):
            audit_set(changed_category)

    def test_rejects_cosmetic_family_copies_and_repeated_controls(self):
        cases = development_cases()
        source = [case for case in cases if case["family"] == "f06"]
        cosmetic = deepcopy(cases)
        for index, case in enumerate(case for case in cosmetic if case["family"] == "f07"):
            source_case = source[index]
            contract = next(file for file in case["files"] if file["path"] == "CONTRACT.md")
            source_contract = next(file for file in source_case["files"] if file["path"] == "CONTRACT.md")
            contract["before"] = source_contract["before"].replace("workspace", "group")
            changed = _changed_path(case)
            source_changed = _changed_path(source_case)
            changed["path"] = source_changed["path"]
            changed["before"] = source_changed["before"].replace("workspace", "group")
            changed["after"] = source_changed["after"].replace("workspace", "group")
            case["witness"]["contract"] = contract["before"]
            case["witness"]["path"] = changed["path"]
            if case["truth"] is not None:
                case["truth"]["path"] = changed["path"]
        with self.assertRaisesRegex(ValueError, "cosmetic|duplicate normalized patch|contract"):
            audit_set(cosmetic)

        repeated = deepcopy(cases)
        clean_source = next(case for case in repeated if case["family"] == "f06" and case["truth"] is None)
        clean_target = next(case for case in repeated if case["family"] == "f07" and case["truth"] is None)
        target_contract = next(file for file in clean_target["files"] if file["path"] == "CONTRACT.md")
        source_changed = _changed_path(clean_source)
        target_changed = _changed_path(clean_target)
        target_changed["path"] = "src/copied_control.py"
        target_changed["before"] = source_changed["before"]
        target_changed["after"] = source_changed["after"]
        clean_target["witness"]["path"] = target_changed["path"]
        clean_target["witness"]["contract"] = target_contract["before"]
        with self.assertRaisesRegex(ValueError, "duplicate normalized patch|repeated control"):
            audit_set(repeated)

    def test_rejects_identifier_renamed_source_copy_with_novel_contract(self):
        cases = deepcopy(development_cases())
        source = next(case for case in cases if case["family"] == "f06" and case["truth"] and case["truth"]["root"].endswith("owner_filter_dropped"))
        target = next(case for case in cases if case["family"] == "f07" and case["truth"] and case["truth"]["root"].endswith("owner_filter_dropped"))
        source_file = _changed_path(source)
        target_file = _changed_path(target)
        target_path = target_file["path"]
        target_file["before"] = source_file["before"].replace("workspace", "group")
        target_file["after"] = source_file["after"].replace("workspace", "group")
        target_file["path"] = target_path
        target_contract = "# Boundary\n\nThe lunar archive capsule accepts a signed shard only after its checksum matches the notarized transfer receipt and the receiving cluster has consumed the prior generation.\n"
        for case in cases:
            if case["family"] != "f07":
                continue
            contract = next(file for file in case["files"] if file["path"] == "CONTRACT.md")
            contract["before"] = target_contract
            case["witness"]["contract"] = target_contract
        target["truth"]["path"] = target_path
        target["witness"]["path"] = target_path
        with self.assertRaisesRegex(ValueError, "cosmetic source copy"):
            audit_set(cases)

    def test_rejects_duplicate_defect_fingerprint_within_family(self):
        cases = deepcopy(development_cases())
        source = next(case for case in cases if case["id"] == "c297d045")
        target = next(case for case in cases if case["id"] == "c4f19ad2")
        source_file = _changed_path(source)
        target_file = _changed_path(target)
        target_file["before"] = source_file["before"]
        target_file["after"] = source_file["after"]
        target["truth"]["root"] = "f01:second-claimed-root-for-copied-key-change"
        target["truth"]["path"] = target_file["path"]
        target["truth"]["line"] = 2
        target["witness"]["path"] = target_file["path"]
        target["witness"]["line"] = 2
        with self.assertRaisesRegex(ValueError, "repeated defect fingerprint within family"):
            audit_set(cases)

    def test_rejects_unrelated_cross_file_support(self):
        cases = deepcopy(development_cases())
        case = next(case for case in cases if case["id"] == "c297d045")
        witness = case["witness"]
        self.assertIn("support_path", witness)
        self.assertIn("symbol", witness)
        support = next(file for file in case["files"] if file["path"] == witness["support_path"])
        support["before"] = "def unrelated_boundary():\n    return None\n"
        with self.assertRaisesRegex(ValueError, "cross-file witness.*symbol|related support"):
            audit_set(cases)

        dynamic = deepcopy(development_cases())
        dynamic_case = next(case for case in dynamic if case["id"] == "c297d045")
        dynamic_case["witness"] = {
            "kind": "dynamic",
            "failing_digest": "1" * 64,
            "fixed_digest": "2" * 64,
            "failing_exit": 1,
            "fixed_exit": 0,
        }
        with self.assertRaisesRegex(ValueError, "cross-file witness must bind"):
            audit_set(dynamic)

    def test_rejects_renamed_cross_file_adapter_clone(self):
        cases = deepcopy(development_cases())
        source = next(case for case in cases if case["family"] == "f18" and case["truth"] and case["truth"]["root"].endswith("wire_key_renamed_without_route_update"))
        target = next(case for case in cases if case["family"] == "f19" and case["truth"] and case["truth"]["category"] == "cross-file")
        source_file = _changed_path(source)
        target_file = _changed_path(target)
        target_file["before"] = source_file["before"].replace("attendance", "billing").replace("school_id", "account_id")
        target_file["after"] = source_file["after"].replace("attendance", "billing").replace("school_id", "account_id")
        target["truth"]["path"] = target_file["path"]
        target["truth"]["line"] = source["truth"]["line"]
        target["witness"]["path"] = target_file["path"]
        target["witness"]["line"] = source["witness"]["line"]
        target["witness"]["symbol"] = "to_billing_row"
        with self.assertRaisesRegex(ValueError, "structural source clone"):
            audit_set(cases)

    def test_rejects_renamed_structural_clone_within_family(self):
        cases = deepcopy(development_cases())
        source = next(case for case in cases if case["family"] == "f19" and case["truth"] and case["truth"]["root"].endswith("wire_key_renamed_without_route_update"))
        target = next(case for case in cases if case["family"] == "f19" and case["truth"] and case["truth"]["root"].endswith("status_enum_disagrees_with_caller"))
        source_file = _changed_path(source)
        target_file = _changed_path(target)
        target_file["before"] = source_file["before"].replace("to_billing_row", "to_billing_status")
        target_file["after"] = source_file["after"].replace("to_billing_row", "to_billing_status")
        target["truth"]["root"] = "billing_schedule_adapter:renamed_wire_clone"
        target["truth"]["path"] = target_file["path"]
        target["truth"]["line"] = 2
        target["witness"]["path"] = target_file["path"]
        target["witness"]["line"] = 2
        target["witness"]["symbol"] = "to_billing_status"
        with self.assertRaisesRegex(ValueError, "structural source clone across distinct cases"):
            audit_set(cases)

    def test_cross_file_symbol_requires_exact_token_or_qualified_name(self):
        cases = deepcopy(development_cases())
        case = next(case for case in cases if case["id"] == "c297d045")
        changed = _changed_path(case)
        support = next(file for file in case["files"] if file["path"] == case["witness"]["support_path"])
        changed["before"] += "\nowner_id = 1\n"
        changed["after"] += "\nowner_id = 1\n"
        support["before"] += "\nowner_id = 1\n"
        case["witness"]["symbol"] = "owner"
        with self.assertRaisesRegex(ValueError, "cross-file witness must bind"):
            audit_set(cases)

    def test_cross_file_qualified_symbol_rejects_prefix_collision(self):
        cases = deepcopy(development_cases())
        case = next(case for case in cases if case["family"] == "f34" and case["truth"] and case["truth"]["cross_file"])
        symbol = case["witness"]["symbol"]
        self.assertEqual(symbol, "@reviewgate/storage-sdk")
        support = next(file for file in case["files"] if file["path"] == case["witness"]["support_path"])
        support["before"] = support["before"].replace(symbol, symbol + "-extra")
        with self.assertRaisesRegex(ValueError, "cross-file witness must bind"):
            audit_set(cases)

    def test_rejects_cross_split_family_and_patch_overlap(self):
        dev = development_cases()
        sealed = sealed_stand_ins()
        with self.assertRaisesRegex(ValueError, "family overlap"):
            audit_set(dev, deepcopy(dev[:50]))
        copied_patch = deepcopy(sealed)
        dev_control = next(case for case in dev if case["truth"] is None)
        sealed_control = next(case for case in copied_patch if case["truth"] is None)
        sealed_contract = next(file for file in sealed_control["files"] if file["path"] == "CONTRACT.md")
        source_changed = _changed_path(dev_control)
        target_changed = _changed_path(sealed_control)
        target_changed["path"] = source_changed["path"]
        target_changed["before"] = source_changed["before"]
        target_changed["after"] = source_changed["after"]
        sealed_control["witness"]["path"] = target_changed["path"]
        sealed_control["witness"]["contract"] = sealed_contract["before"]
        with self.assertRaisesRegex(ValueError, "duplicate normalized patch"):
            audit_set(dev, copied_patch)

    def test_rejects_malformed_input_and_never_claims_without_sealed_source(self):
        cases = development_cases()
        for invalid in (None, {}, [], "cases"):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                audit_set(invalid)
        result = audit_set(cases, None)
        self.assertEqual(result["sealed"], None)
        self.assertEqual(result["status"], "development-only")
        self.assertFalse(result["holdout_claim_allowed"])
        with self.assertRaisesRegex(ValueError, "150"):
            audit_set(cases, [])
        with self.assertRaisesRegex(ValueError, "sealed fixture fields"):
            audit_set(cases, [{"family": []}])


if __name__ == "__main__":
    unittest.main()
