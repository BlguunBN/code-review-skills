from collections import Counter, defaultdict
from difflib import SequenceMatcher
import hashlib
import json
from pathlib import Path
import re

from prepare_git_cases import _validate_files, prepare_cases


CATALOG = Path(__file__).resolve().parent / "fixtures/v5-families.json"
SCORED_SPLITS = ("dev", "sealed")
SPLITS = (*SCORED_SPLITS, "pilot")
CASE_FIELDS = {"id", "family", "split", "files", "truth", "witness"}
TRUTH_FIELDS = {"root", "category", "severity", "path", "line", "cross_file"}
STATIC_FIELDS = {"kind", "contract", "reviewer", "path", "line"}
DYNAMIC_FIELDS = {"kind", "failing_digest", "fixed_digest", "failing_exit", "fixed_exit"}
BENCHMARK_LABEL = re.compile(
    rb"""\b(?:expected[ _-])?severity['"]?(?:\*\*)?\s*[:=]\s*(?:\*\*)?\s*['"]?"""
    rb"(?:critical|high|medium|low|info)\b",
    re.IGNORECASE,
)


def partition(families: dict[str, str]) -> dict[str, list[str]]:
    if not isinstance(families, dict):
        raise ValueError("expected a family to split mapping")
    result = {split: [] for split in SCORED_SPLITS}
    for family, split in families.items():
        if not _nonblank(family) or split not in SCORED_SPLITS:
            raise ValueError("family must have exactly one scored split")
        result[split].append(family)
    return {split: sorted(slots) for split, slots in result.items()}


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _canonical_hash(value: object) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalized_patch(files: dict) -> str:
    changes = []
    for path, (before, after) in sorted(files.items()):
        if before == after:
            continue
        old = [] if before is None else before.decode("utf-8").splitlines()
        new = [] if after is None else after.decode("utf-8").splitlines()
        edits = [
            (old[i:j], new[k:l])
            for tag, i, j, k, l in SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
            if tag != "equal"
        ]
        if edits or before is None or after is None:
            changes.append((path.casefold(), before is None, after is None, edits))
    if not changes:
        raise ValueError("fixture must contain normalized changes")
    return _canonical_hash(changes)


def _has_location(record: dict, files: dict) -> bool:
    path, line = record.get("path"), record.get("line")
    if not isinstance(path, str) or path not in files or type(line) is not int:
        return False
    before, after = files[path]
    return before != after and 1 <= line <= len((after if after is not None else before).splitlines())


def _validate_truth(truth: object, files: dict, categories: dict) -> None:
    if truth is None:
        return
    if (not isinstance(truth, dict) or set(truth) != TRUTH_FIELDS
            or not _nonblank(truth["root"])
            or not isinstance(truth["category"], str) or truth["category"] not in categories
            or truth["severity"] not in ("critical", "high", "medium", "low", "info")
            or type(truth["cross_file"]) is not bool or not _has_location(truth, files)):
        raise ValueError("invalid operator truth record")


def _validate_witness(witness: object, truth: dict | None, files: dict, contract: bytes, split: str) -> None:
    if not isinstance(witness, dict):
        raise ValueError("fixture requires a witness record")
    if split == "pilot" and witness == {"kind": "draft"}:
        return
    kind = witness.get("kind")
    if kind == "static":
        location = witness.get("path"), witness.get("line")
        if (set(witness) == STATIC_FIELDS
                and _nonblank(witness.get("reviewer")) and _nonblank(witness.get("contract"))
                and witness["contract"].splitlines() == contract.decode("utf-8").splitlines()
                and _has_location(witness, files)
                and (truth is None or location == (truth["path"], truth["line"]))):
            return
    if kind == "dynamic":
        failing, fixed = witness.get("failing_digest"), witness.get("fixed_digest")
        failing_exit, fixed_exit = witness.get("failing_exit"), witness.get("fixed_exit")
        if (set(witness) == DYNAMIC_FIELDS
                and isinstance(failing, str) and re.fullmatch(r"[0-9a-f]{64}", failing)
                and isinstance(fixed, str) and re.fullmatch(r"[0-9a-f]{64}", fixed) and failing != fixed
                and type(failing_exit) is int and failing_exit != 0
                and type(fixed_exit) is int and fixed_exit == 0):
            return
    raise ValueError("fixture requires a valid signed-off or dynamic witness")


def compile_set(cases: list[dict], destination: Path, split: str) -> dict:
    """Validate the supplied catalog, materialize one split and return its private manifest.

    Provide both dev and sealed inputs in one batch to check overlap across
    splits. Only the selected split's neutral Git artifacts are written.
    The returned manifest contains operator data and must stay private.
    """
    if split not in SPLITS or not isinstance(cases, list) or not cases:
        raise ValueError("expected fixture cases and a valid split")
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    families = defaultdict(list)
    family_splits = {}
    contracts = {}
    ids = set()
    patches = {}
    for case in cases:
        if not isinstance(case, dict) or case.keys() - CASE_FIELDS:
            raise ValueError("invalid fixture fields")
        case_id, family, case_split = case.get("id"), case.get("family"), case.get("split")
        if not isinstance(case_id, str) or not re.fullmatch(r"[0-9a-f]{8,64}", case_id) or case_id in ids:
            raise ValueError("fixture ID must be unique and opaque")
        ids.add(case_id)
        if not isinstance(family, str) or family not in catalog["families"] or case_split not in SPLITS:
            raise ValueError("unknown family or split")
        if family_splits.setdefault(family, case_split) != case_split:
            raise ValueError("family crosses partitions")
        expected_split = "pilot" if case_split == "pilot" and family in catalog["pilot"] else catalog["families"][family]
        if expected_split != case_split:
            raise ValueError("family is outside its assigned partition")
        files = _validate_files(case.get("files"))
        if any(BENCHMARK_LABEL.search(snapshot) for pair in files.values() for snapshot in pair if snapshot is not None):
            raise ValueError("fixture snapshot contains an explicit benchmark label")
        contract, after = files.get("CONTRACT.md", (None, None))
        if not contract or not contract.strip() or contract != after:
            raise ValueError("family requires one unchanged, shared CONTRACT.md")
        if contracts.setdefault(family, contract) != contract:
            raise ValueError("family requires one unchanged, shared CONTRACT.md")
        categories = catalog["defects"]["dev" if case_split == "pilot" else case_split]
        if case_split != "pilot" and "truth" not in case:
            raise ValueError("scored fixture requires a truth record or an explicit clean control")
        truth = case.get("truth")
        _validate_truth(truth, files, categories)
        _validate_witness(case.get("witness"), truth, files, contract, case_split)
        patch = _normalized_patch(files)
        if patch in patches:
            raise ValueError("duplicate normalized patch across fixtures")
        patches[patch] = case_id
        families[family].append(case)

    categories_by_split = {key: Counter() for key in SCORED_SPLITS}
    counts = Counter(family_splits.values())
    for family, members in families.items():
        case_split = family_splits[family]
        if len(members) != 5:
            raise ValueError("fixture family requires five candidates")
        if case_split == "pilot" and all("truth" not in case for case in members):
            continue
        if any("truth" not in case for case in members):
            raise ValueError("family truth records are incomplete")
        defects = [case["truth"] for case in members if case["truth"] is not None]
        if len(defects) != 4 or len({truth["root"] for truth in defects}) != 4:
            raise ValueError("fixture family requires four distinct defects and one clean control")
        if case_split != "pilot":
            categories_by_split[case_split].update(truth["category"] for truth in defects)
    for key, categories in categories_by_split.items():
        expected = Counter(catalog["defects"][key])
        if categories - expected or (counts[key] == catalog["controls"][key] and categories != expected):
            raise ValueError("fixture categories do not fit the frozen split quotas")

    selected = sorted((case for case in cases if case["split"] == split), key=lambda case: case["id"])
    if not selected:
        raise ValueError("requested split has no fixture cases")
    artifacts = prepare_cases(destination, [{"id": case["id"], "files": case["files"]} for case in selected])
    manifest = {
        "split": split,
        "scoreable": split in SCORED_SPLITS,
        "cases": artifacts,
        "families": {case["id"]: case["family"] for case in selected},
        "truth": {case["id"]: case["truth"] for case in selected if "truth" in case},
        "witnesses": {case["id"]: case["witness"] for case in selected},
        "normalized_patches": {case_id: digest for digest, case_id in patches.items() if case_id in artifacts},
    }
    return {**manifest, "manifest_sha256": _canonical_hash(manifest)}
