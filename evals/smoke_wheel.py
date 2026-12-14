"""Install a locally built wheel into a clean venv and plan outside the checkout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import venv


def validate_manifest(packaged_paths, runtime_names, source_names):
    packaged_names = [Path(path).name for path in packaged_paths]
    if len(packaged_names) != len(set(packaged_names)):
        raise RuntimeError("wheel manifest contains duplicate runtime names")

    expected_names = {*runtime_names, "attest-report.py"}
    if set(packaged_names) != expected_names:
        raise RuntimeError("checkout runtime inventory differs from pyproject wheel manifest")
    if set(source_names) != expected_names:
        raise RuntimeError("checkout runtime inventory differs from runtime_names()")
    return set(packaged_names)


def smoke(wheel):
    root = Path(__file__).resolve().parents[1]
    source_scripts = root / "skills" / "code-quality-gate" / "scripts"
    if str(source_scripts) not in sys.path:
        sys.path.insert(0, str(source_scripts))
    import runners

    script_key = "share/reviewgate/skills/code-quality-gate/scripts"
    data_files = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "tool"
    ]["setuptools"]["data-files"]
    packaged_paths = data_files[script_key]
    packaged_names = validate_manifest(
        packaged_paths,
        runners.runtime_names(),
        (path.name for path in source_scripts.glob("*.py")),
    )

    with tempfile.TemporaryDirectory() as tmp:
        temp_root = Path(tmp)
        env = temp_root / "env"
        venv.EnvBuilder(with_pip=False).create(env)
        scripts = env / ("Scripts" if os.name == "nt" else "bin")
        subprocess.run([sys.executable, "-m", "pip", "--python", str(env), "install",
                        "--no-index", "--no-deps", str(Path(wheel).resolve())], cwd=temp_root, check=True)
        installed_scripts = env / "share" / "reviewgate" / "skills" / "code-quality-gate" / "scripts"
        if not installed_scripts.is_dir():
            raise RuntimeError("installed wheel is missing the ReviewGate runtime directory")
        installed_names = {path.name for path in installed_scripts.glob("*.py")}
        if installed_names != packaged_names:
            raise RuntimeError("installed wheel runtime names differ from pyproject manifest")

        clean = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
        clean["REVIEWGATE_SCRIPTS"] = str(temp_root / "missing")
        python = scripts / ("python.exe" if os.name == "nt" else "python")
        probe = (
            "import json,sys; sys.path.insert(0,sys.argv[1]); import runners; "
            "print(json.dumps({'names':runners.runtime_names(),"
            "'fingerprint':runners.implementation_fingerprint()}))"
        )
        runtime = json.loads(subprocess.check_output(
            [str(python), "-c", probe, str(installed_scripts)], cwd=temp_root, env=clean
        ))
        if runtime["names"] != list(runners.runtime_names()):
            raise RuntimeError("installed runtime_names() differs from checkout")
        if runtime["fingerprint"] != runners.implementation_fingerprint():
            raise RuntimeError("installed runtime bytes differ from checkout")

        repo = temp_root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Base"],
                       cwd=repo, check=True)
        (repo / "plain.py").write_text("import subprocess\n", encoding="utf-8")
        launcher = scripts / ("reviewgate.exe" if os.name == "nt" else "reviewgate")
        plan = json.loads(subprocess.check_output([launcher, "plan"], cwd=repo, env=clean))
        if "sensitive-import:plain.py:subprocess" not in plan["risk_reasons"]:
            raise RuntimeError("installed wheel failed candidate analysis")


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))
