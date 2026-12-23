#!/usr/bin/env python3
"""End-to-end methodical onboarding for splunk-soc-ai on a new machine.

Steps:
  1. Ensure a local .venv exists (optional --skip-venv).
  2. Install the .githooks/pre-commit secret guard.
  3. Generate a gitignored .env file via setup_env.py.
  4. Run the unit test suite to verify the environment.
  5. Optionally launch investigator/web_app.py.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv"


def _venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def _ensure_dependencies(python_exe: str) -> None:
    req = ROOT / "requirements.txt"
    if not req.is_file():
        return
    check = subprocess.run(
        [python_exe, "-c", "import cryptography"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check.returncode == 0:
        return
    print("  Installing dependencies from requirements.txt...")
    subprocess.run(
        [python_exe, "-m", "pip", "install", "--quiet", "-r", str(req)],
        cwd=ROOT,
        check=True,
    )


def step_venv(skip: bool) -> str:
    print("\n[1/5] Checking Python environment...")
    if skip:
        print(f"  Using current Python: {sys.executable}")
        _ensure_dependencies(sys.executable)
        return sys.executable
    vpy = _venv_python()
    if not vpy.is_file():
        print(f"  Creating virtual environment at {VENV_DIR}...")
        venv.EnvBuilder(with_pip=True).create(VENV_DIR)
    print(f"  Using venv Python: {vpy}")
    _ensure_dependencies(str(vpy))
    return str(vpy)


def step_env(python_exe: str, mode: str, force: bool) -> None:
    print("\n[2/5] Installing pre-commit secret guard & [3/5] Generating .env...")
    cmd = [python_exe, str(ROOT / "setup_env.py"), "--mode", mode]
    if force:
        cmd.append("--force")
    subprocess.run(cmd, cwd=ROOT, check=True)


def step_tests(python_exe: str) -> None:
    print("\n[4/5] Running unit tests...")
    subprocess.run(
        [python_exe, "-m", "unittest", "discover", "-s", "investigator/tests", "-v"],
        cwd=ROOT,
        check=True,
    )


def _read_env_value(key: str, default: str = "") -> str:
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return default
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith(f"{key}="):
            return line.split("=", 1)[1].strip() or default
    return default


def step_cac_auth() -> None:
    """On Windows cloud-es, offer the one-time interactive CAC login if not cached yet."""
    env_name = _read_env_value("SPLUNK_INVESTIGATOR_ENVIRONMENT", "local").lower()
    if env_name != "cloud-es" or os.name != "nt":
        return
    transport = _read_env_value("SPLUNK_INVESTIGATOR_CLOUD_TRANSPORT", "cac").lower()
    if transport == "python":
        return
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if not local_app_data:
        return
    cfg_path = Path(local_app_data) / "CloudEsSplunk" / "config.json"
    if cfg_path.is_file():
        return
    ps_script = ROOT / "splunk_helpers" / "Invoke-CloudEsSplunkRest.ps1"
    if not ps_script.is_file():
        return
    print("\n[auth] First-time Cloud ES CAC login not cached yet.")
    ans = input("  Run interactive CAC cert picker & save DPAPI credential now? [Y/n]: ").strip().lower()
    if ans in {"n", "no"}:
        return
    cmd = [
        "powershell.exe",
        "-ExecutionPolicy", "Bypass",
        "-File", str(ps_script),
        "-ForceReauth",
        "-SaveCredential",
        "-Search", "index=notable | head 1",
    ]
    base_url = _read_env_value("SPLUNK_CLOUD_ES_URL", "")
    username = _read_env_value("SPLUNK_CLOUD_USERNAME", "")
    if base_url:
        cmd.extend(["-BaseUrl", base_url])
    if username:
        cmd.extend(["-Username", username])
    subprocess.run(cmd, cwd=ROOT, check=False)


def step_launch(python_exe: str, launch: bool, skip_launch: bool, port: int) -> None:
    print("\n[5/5] Web UI launch...")
    if skip_launch:
        print("  Skipped (--skip-launch).")
        return
    if not launch:
        ans = input(f"  Launch Splunk Evidence Investigator on http://127.0.0.1:{port}? [Y/n]: ").strip().lower()
        if ans in {"n", "no"}:
            return
    env_name = _read_env_value("SPLUNK_INVESTIGATOR_ENVIRONMENT", "local")
    print(f"  Starting investigator/web_app.py --environment {env_name} --port {port}...")
    subprocess.run(
        [python_exe, str(ROOT / "investigator" / "web_app.py"), "--host", "127.0.0.1", "--port", str(port), "--environment", env_name],
        cwd=ROOT,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Methodical onboarding for splunk-soc-ai.")
    parser.add_argument("--mode", choices=["work", "local"], default="work", help="work (interactive) or local (offline mock)")
    parser.add_argument("--force-env", action="store_true", help="Overwrite existing .env")
    parser.add_argument("--skip-venv", action="store_true", help="Use current Python instead of creating .venv")
    parser.add_argument("--skip-tests", action="store_true", help="Skip unit test verification")
    parser.add_argument("--launch", action="store_true", help="Launch web_app.py without prompting")
    parser.add_argument("--skip-launch", action="store_true", help="Do not launch web_app.py")
    parser.add_argument("--port", type=int, default=8765, help="Web UI port (default: 8765)")
    args = parser.parse_args()

    python_exe = step_venv(args.skip_venv)
    step_env(python_exe, args.mode, args.force_env)
    if not args.skip_tests:
        step_tests(python_exe)
    if not args.skip_launch:
        step_cac_auth()
    step_launch(python_exe, args.launch, args.skip_launch, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
