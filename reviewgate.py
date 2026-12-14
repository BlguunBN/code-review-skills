"""Launch the installed skill, falling back to a checkout or copied scripts.

REVIEWGATE_SCRIPTS is a development override for non-strict checkouts only.
"""
import importlib.util
import os
import sys
from pathlib import Path


_STRICT_COMMANDS = {"assemble", "ingest-review", "triage"}


def _strict_sensitive(argv):
    tokens = [str(arg).split("=", 1)[0] for arg in argv]
    if "pre-pr" in tokens or any(token in _STRICT_COMMANDS for token in tokens):
        return True
    return any(token.startswith("--s") and "--strict".startswith(token) for token in tokens)


def _scripts_dir(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    here = Path(__file__).resolve().parent
    installed = Path(sys.prefix) / "share" / "reviewgate" / "skills" / "code-quality-gate" / "scripts"
    override = os.environ.get("REVIEWGATE_SCRIPTS")
    if (installed / "review.py").is_file():
        if override:
            print("reviewgate: REVIEWGATE_SCRIPTS ignored by installed launcher", file=sys.stderr)
        return installed
    if override:
        if _strict_sensitive(argv):
            print("reviewgate: REVIEWGATE_SCRIPTS ignored in strict mode", file=sys.stderr)
        else:
            print("reviewgate: using REVIEWGATE_SCRIPTS override (trusted input, loaded unverified)",
                  file=sys.stderr)
            return Path(override).expanduser()
    checkout = here / "skills" / "code-quality-gate" / "scripts"
    if (checkout / "review.py").is_file():
        return checkout
    return here / "scripts"


def main(argv=None):
    scripts = _scripts_dir(argv)
    target = scripts / "review.py"
    if not target.is_file():
        print(f"reviewgate: review.py not found under {scripts}", file=sys.stderr)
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
