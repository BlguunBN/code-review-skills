"""reviewgate launcher.

Resolves the code-quality-gate scripts directory and delegates to review.py.
Resolution order:
1. REVIEWGATE_SCRIPTS environment variable.
2. <checkout>/skills/code-quality-gate/scripts (editable install or checkout).
3. Sibling scripts/ directory next to this file (copied layout).
"""
import importlib.util
import os
import sys
from pathlib import Path


def _scripts_dir():
    override = os.environ.get("REVIEWGATE_SCRIPTS")
    if override:
        return Path(override)
    here = Path(__file__).resolve().parent
    checkout = here / "skills" / "code-quality-gate" / "scripts"
    if (checkout / "review.py").is_file():
        return checkout
    assets = here / "reviewgate_assets" / "skills" / "code-quality-gate" / "scripts"
    if (assets / "review.py").is_file():
        return assets
    installed = Path(sys.prefix) / "share" / "reviewgate" / "skills" / "code-quality-gate" / "scripts"
    if (installed / "review.py").is_file():
        return installed
    return here / "scripts"


def main(argv=None):
    scripts = _scripts_dir()
    target = scripts / "review.py"
    if not target.is_file():
        print(f"reviewgate: review.py not found under {scripts}; set REVIEWGATE_SCRIPTS", file=sys.stderr)
        return 2
    spec = importlib.util.spec_from_file_location("reviewgate_cli", target)
    module = importlib.util.module_from_spec(spec)
    sys.modules["reviewgate_cli"] = module
    spec.loader.exec_module(module)
    if argv is not None:
        sys.argv = [str(target), *argv]
    return module.main()


if __name__ == "__main__":
    raise SystemExit(main())
