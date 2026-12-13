"""reviewgate launcher.

Resolves the code-quality-gate scripts directory and delegates to review.py.
Resolution order:
1. REVIEWGATE_SCRIPTS environment variable (trusted operator input only;
   loaded unverified, so never set it from untrusted sources). Warns on
   stderr when used, and is ignored when argv contains --strict.
2. Installed share/ assets under sys.prefix (wheel install). An installed
   copy wins over any checkout copy next to this file.
3. <checkout>/skills/code-quality-gate/scripts next to this file (editable
   install or plain checkout).
4. Sibling scripts/ directory next to this file (copied layout).
"""
import importlib.util
import os
import sys
from pathlib import Path


def _scripts_dir(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    override = os.environ.get("REVIEWGATE_SCRIPTS")
    if override:
        if "--strict" in argv:
            print("reviewgate: REVIEWGATE_SCRIPTS ignored in strict mode (trusted input only)",
                  file=sys.stderr)
        else:
            print("reviewgate: using REVIEWGATE_SCRIPTS override (trusted input, loaded unverified)",
                  file=sys.stderr)
            return Path(override).expanduser()
    here = Path(__file__).resolve().parent
    installed = Path(sys.prefix) / "share" / "reviewgate" / "skills" / "code-quality-gate" / "scripts"
    if (installed / "review.py").is_file():
        return installed
    checkout = here / "skills" / "code-quality-gate" / "scripts"
    if (checkout / "review.py").is_file():
        return checkout
    return here / "scripts"


def main(argv=None):
    scripts = _scripts_dir(argv)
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
