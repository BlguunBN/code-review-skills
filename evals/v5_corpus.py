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
STRUCTURAL_TOKEN = re.compile(
    r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|"
    r"[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|===|!==|=>|==|!=|<=|>=|&&|\|\||\?\?|"
    r"\+=|-=|\*=|/=|\*\*|\.\.\.|[^\s]"
)
STRUCTURAL_KEYWORDS = frozenset((
    "and", "as", "async", "await", "begin", "between", "break", "case", "catch", "class",
    "const", "continue", "create", "default", "delete", "do", "else", "end", "export",
    "extends", "false", "finally", "for", "from", "function", "if", "import", "in",
    "insert", "interface", "is", "let", "new", "not", "null", "of", "or", "private",
    "protected", "public", "raise", "return", "select", "static", "throw", "true", "try",
    "type", "undefined", "update", "using", "var", "when", "where", "with",
))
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


def _source_signatures(files: dict) -> list[str]:
    signatures = []
    for path, (before, after) in sorted(files.items()):
        if path != "CONTRACT.md" and before != after:
            old = before.decode("utf-8") if before is not None else ""
            new = after.decode("utf-8") if after is not None else ""
            old = re.sub(r"\b(?:workspace|group)_id\b", "scope_id", old)
            new = re.sub(r"\b(?:workspace|group)_id\b", "scope_id", new)
            signatures.append(_canonical_hash([old, new]))
    if not signatures:
        raise ValueError("fixture must contain normalized changes")
    return signatures


def _structural_source_signatures(files: dict) -> list[str]:
    signatures = []
    for path, (before, after) in sorted(files.items()):
        if path == "CONTRACT.md" or before == after:
            continue
        names = {}

        def normalize(source: bytes | None) -> str:
            text = "" if source is None else source.decode("utf-8")
            tokens = []
            for token in STRUCTURAL_TOKEN.findall(text):
                if token[:1] in ("'", '"'):
                    tokens.append(token)
                elif re.fullmatch(r"[A-Za-z_$][\w$]*", token):
                    lowered = token.lower()
                    if lowered in STRUCTURAL_KEYWORDS:
                        tokens.append(lowered)
                    else:
                        tokens.append(f"ID{names.setdefault(token, len(names))}")
                else:
                    tokens.append(token)
            return " ".join(tokens)

        signatures.append(_canonical_hash([normalize(before), normalize(after)]))
    if not signatures:
        raise ValueError("fixture must contain normalized changes")
    return signatures


def _contains_symbol(source: bytes | None, symbol: str) -> bool:
    if source is None:
        return False
    text = source.decode("utf-8")
    name_chars = r"A-Za-z0-9_$@./-" if any(char in symbol for char in "@./-") else r"A-Za-z0-9_$"
    boundary = rf"(?<![{name_chars}]){re.escape(symbol)}(?![{name_chars}])"
    return re.search(boundary, text) is not None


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
    cross_file = truth is not None and truth["cross_file"]
    support_fields = {"support_path", "symbol"} if cross_file else set()
    valid_support = True
    if cross_file:
        support_path, symbol = witness.get("support_path"), witness.get("symbol")
        changed_path = truth["path"]
        support = files.get(support_path) if isinstance(support_path, str) else None
        changed = files.get(changed_path)
        valid_support = (
            support_path != changed_path and support_path != "CONTRACT.md" and support is not None
            and support[0] == support[1] and changed is not None
            and isinstance(symbol, str) and re.fullmatch(r"[@A-Za-z_$][@A-Za-z0-9_$./-]*", symbol)
            and _contains_symbol(changed[0], symbol) and _contains_symbol(changed[1], symbol)
            and _contains_symbol(support[0], symbol)
        )
        if not valid_support:
            raise ValueError("cross-file witness must bind a shared symbol to an unchanged related support path")
    kind = witness.get("kind")
    if kind == "static":
        location = witness.get("path"), witness.get("line")
        required_fields = STATIC_FIELDS | support_fields
        if (set(witness) == required_fields
                and _nonblank(witness.get("reviewer")) and _nonblank(witness.get("contract"))
                and witness["contract"].splitlines() == contract.decode("utf-8").splitlines()
                and _has_location(witness, files)
                and (truth is None or location == (truth["path"], truth["line"]))):
            return
    if kind == "dynamic":
        failing, fixed = witness.get("failing_digest"), witness.get("fixed_digest")
        failing_exit, fixed_exit = witness.get("failing_exit"), witness.get("fixed_exit")
        if (set(witness) == (DYNAMIC_FIELDS | support_fields) and valid_support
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


def development_cases() -> list[dict]:
    """Load the frozen expanded development catalog and validate its shape."""
    path = Path(__file__).resolve().parent / "fixtures" / "v5-expanded.json"
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot load expanded development catalog: {error}") from error
    if not isinstance(cases, list):
        raise ValueError("expanded development catalog must be a list")
    audit_set(cases)
    return cases


def _audit_partition(cases: object, split: str, catalog: dict) -> dict:
    expected_families = {family for family, assigned in catalog["families"].items() if assigned == split}
    expected_categories = catalog["defects"][split]
    if not isinstance(cases, list) or len(cases) != len(expected_families) * 5:
        raise ValueError(f"{split} requires {len(expected_families) * 5} candidates")
    by_family = defaultdict(list)
    ids = set()
    patches = set()
    source_signatures = {}
    structural_source_signatures = {}
    control_signatures = {}
    defect_signatures = defaultdict(set)
    contracts = {}
    category_counts = Counter()
    severity_counts = Counter()
    roots_by_family = defaultdict(set)
    cross_file_families = set()
    inventory = []

    for case in cases:
        if not isinstance(case, dict) or set(case) != CASE_FIELDS:
            raise ValueError("invalid fixture fields")
        case_id, family = case["id"], case["family"]
        if not isinstance(case_id, str) or not re.fullmatch(r"[0-9a-f]{8,64}", case_id) or case_id in ids:
            raise ValueError("fixture ID must be unique and opaque")
        ids.add(case_id)
        if not isinstance(family, str) or family not in expected_families or case["split"] != split:
            raise ValueError(f"{split} family is outside its frozen partition")
        files = _validate_files(case["files"])
        if any(BENCHMARK_LABEL.search(snapshot) for pair in files.values() for snapshot in pair if snapshot is not None):
            raise ValueError("fixture snapshot contains an explicit benchmark label")
        contract, contract_after = files.get("CONTRACT.md", (None, None))
        if not contract or not contract.strip() or contract != contract_after:
            raise ValueError("family requires one unchanged, shared CONTRACT.md")
        if contracts.setdefault(family, contract) != contract:
            raise ValueError("family requires one unchanged, shared CONTRACT.md")
        truth = case["truth"]
        _validate_truth(truth, files, expected_categories)
        _validate_witness(case["witness"], truth, files, contract, split)
        patch = _normalized_patch(files)
        if patch in patches:
            raise ValueError("duplicate normalized patch or repeated control")
        patches.add(patch)
        if truth is not None:
            for signature in _source_signatures(files):
                if signature in defect_signatures[family]:
                    raise ValueError("repeated defect fingerprint within family")
                defect_signatures[family].add(signature)
                if signature in source_signatures and source_signatures[signature] != family:
                    raise ValueError("cosmetic source copy across families")
                source_signatures[signature] = family
            if truth["category"] == "cross-file":
                for signature in _structural_source_signatures(files):
                    if signature in structural_source_signatures and structural_source_signatures[signature] != case_id:
                        raise ValueError("structural source clone across distinct cases")
                    structural_source_signatures[signature] = case_id
        else:
            for signature in _source_signatures(files):
                if signature in control_signatures and control_signatures[signature] != family:
                    raise ValueError("repeated control structure across families")
                control_signatures[signature] = family
        by_family[family].append((case, files))
        inventory.append({"id": case_id, "family": family, "split": split, "truth": truth})
        if truth is not None:
            category_counts[truth["category"]] += 1
            severity_counts[truth["severity"]] += 1
            if truth["root"] in roots_by_family[family]:
                raise ValueError("family requires four distinct truth roots")
            roots_by_family[family].add(truth["root"])
            if truth["cross_file"]:
                changed_sources = [path for path, (before, after) in files.items()
                                   if path != "CONTRACT.md" and before != after]
                supporting_sources = [path for path, (before, after) in files.items()
                                      if path != "CONTRACT.md" and before == after]
                if not changed_sources or not supporting_sources:
                    raise ValueError("cross-file truth requires changed and supporting source files")
                cross_file_families.add(family)
            if truth["category"] == "cross-file" and not truth["cross_file"]:
                raise ValueError("cross-file category requires cross-file truth")

    if set(by_family) != expected_families:
        raise ValueError(f"{split} family inventory does not match frozen slots")
    for family, members in by_family.items():
        if len(members) != 5:
            raise ValueError("fixture family requires five candidates")
        defects = [case["truth"] for case, _ in members if case["truth"] is not None]
        controls = [case for case, _ in members if case["truth"] is None]
        if len(defects) != 4 or len(controls) != 1 or len(roots_by_family[family]) != 4:
            raise ValueError("fixture family requires four distinct defects and one clean control")
        if split == "dev" and Counter(truth["severity"] for truth in defects) != Counter(
                {"critical": 1, "high": 2, "medium": 1}):
            raise ValueError("development family severity counts are imbalanced")
    if split == "dev" and cross_file_families != expected_families:
        raise ValueError("every development family requires a cross-file defect")
    if category_counts != Counter(expected_categories):
        raise ValueError(f"{split} category denominators do not match frozen quotas")
    if split == "dev" and severity_counts != Counter({"critical": 30, "high": 60, "medium": 30}):
        raise ValueError("development severity denominators do not match frozen quotas")

    for first, second in ((left, right) for index, left in enumerate(contracts.values())
                          for right in list(contracts.values())[index + 1:]):
        if SequenceMatcher(None, first.decode("utf-8"), second.decode("utf-8"), autojunk=False).ratio() >= 0.94:
            raise ValueError("cosmetic family contract copies are not allowed")
    inventory.sort(key=lambda item: item["id"])
    return {
        "case_count": len(cases),
        "family_count": len(by_family),
        "control_count": sum(case["truth"] is None for case in cases),
        "category_counts": {key: category_counts[key] for key in expected_categories},
        "severity_counts": {key: severity_counts[key] for key in ("critical", "high", "medium")},
        "cross_file_family_count": len(cross_file_families),
        "inventory_sha256": _canonical_hash(inventory),
        "normalized_patch_count": len(patches),
    }


def audit_set(dev: list[dict], sealed: list[dict] | None = None) -> dict:
    """Audit development data and, only when supplied, sealed structure without claiming quality."""
    if not isinstance(dev, list):
        raise ValueError("development cases must be a list")
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    development = _audit_partition(dev, "dev", catalog)
    if sealed is None:
        return {
            "status": "development-only",
            "development": development,
            "sealed": None,
            "holdout_claim_allowed": False,
            "quality_claim_allowed": False,
        }
    dev_families = {case["family"] for case in dev}
    if not isinstance(sealed, list):
        raise ValueError("sealed cases must be a list")
    seal_families = set()
    for case in sealed:
        if not isinstance(case, dict) or not isinstance(case.get("family"), str):
            raise ValueError("invalid sealed fixture fields")
        seal_families.add(case["family"])
    if dev_families & seal_families:
        raise ValueError("family overlap across partitions")
    seal = _audit_partition(sealed, "sealed", catalog)
    dev_ids = {case["id"] for case in dev}
    if dev_ids & {case["id"] for case in sealed}:
        raise ValueError("case ID overlap across partitions")
    dev_patches = {_normalized_patch(_validate_files(case["files"])) for case in dev}
    seal_patches = {_normalized_patch(_validate_files(case["files"])) for case in sealed}
    if dev_patches & seal_patches:
        raise ValueError("duplicate normalized patch across partitions")
    dev_sources = {signature for case in dev if case["truth"] is not None
                   for signature in _source_signatures(_validate_files(case["files"]))}
    seal_sources = {signature for case in sealed if case["truth"] is not None
                    for signature in _source_signatures(_validate_files(case["files"]))}
    if dev_sources & seal_sources:
        raise ValueError("cosmetic source copy across partitions")
    dev_structures = {signature for case in dev
                      if case["truth"] is not None and case["truth"]["category"] == "cross-file"
                      for signature in _structural_source_signatures(_validate_files(case["files"]))}
    seal_structures = {signature for case in sealed
                       if case["truth"] is not None and case["truth"]["category"] == "cross-file"
                       for signature in _structural_source_signatures(_validate_files(case["files"]))}
    if dev_structures & seal_structures:
        raise ValueError("structural source clone across partitions")
    dev_controls = {signature for case in dev if case["truth"] is None
                    for signature in _source_signatures(_validate_files(case["files"]))}
    seal_controls = {signature for case in sealed if case["truth"] is None
                     for signature in _source_signatures(_validate_files(case["files"]))}
    if dev_controls & seal_controls:
        raise ValueError("repeated control structure across partitions")
    return {
        "status": "development-and-sealed-structure-validated",
        "development": development,
        "sealed": seal,
        "holdout_claim_allowed": False,
        "quality_claim_allowed": False,
    }
