"""Encrypted local staging for raw evidence. Deleted at investigation close."""
from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet


class EncryptedStaging:
    """Raw events live here only while an investigation is open, then are wiped."""

    def __init__(self, investigation_id: str, root: Path | None = None) -> None:
        base = Path(root) if root is not None else Path(os.environ.get(
            "INVESTIGATOR_STAGING_ROOT", str(Path.home() / ".splunk-investigator-staging")
        ))
        self.investigation_id = investigation_id
        self.directory = base / investigation_id
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, stat.S_IRWXU)
        except OSError:
            pass
        self._key_path = self.directory / ".staging.key"
        self._key = self._load_or_create_key()
        self._fernet = Fernet(self._key)
        self._objects: dict[str, Path] = {}

    def _load_or_create_key(self) -> bytes:
        env_key = os.environ.get("INVESTIGATOR_STAGING_KEY", "").strip()
        if env_key:
            return env_key.encode("utf-8") if not env_key.startswith("gAAAA") else env_key.encode("utf-8")
        if self._key_path.is_file():
            return self._key_path.read_bytes()
        key = Fernet.generate_key()
        self._key_path.write_bytes(key)
        try:
            os.chmod(self._key_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        return key

    def put_json(self, name: str, payload: Any) -> Path:
        blob = self._fernet.encrypt(json.dumps(payload, default=str).encode("utf-8"))
        path = self.directory / f"{name}.bin"
        path.write_bytes(blob)
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        self._objects[name] = path
        return path

    def get_json(self, name: str) -> Any:
        path = self._objects.get(name) or (self.directory / f"{name}.bin")
        if not path.is_file():
            raise FileNotFoundError(name)
        return json.loads(self._fernet.decrypt(path.read_bytes()).decode("utf-8"))

    def leftover_files(self) -> list[Path]:
        if not self.directory.exists():
            return []
        return [path for path in self.directory.rglob("*") if path.is_file()]

    def exists(self) -> bool:
        return bool(self.leftover_files())

    def wipe(self) -> None:
        errors: list[str] = []
        if self.directory.exists():
            for path in sorted(self.directory.rglob("*"), reverse=True):
                try:
                    if path.is_file() or path.is_symlink():
                        path.unlink()
                    elif path.is_dir():
                        path.rmdir()
                except OSError as exc:
                    errors.append(f"{path}: {exc}")
            try:
                shutil.rmtree(self.directory)
            except OSError as exc:
                errors.append(f"{self.directory}: {exc}")
        self._objects.clear()
        self._fernet = None  # type: ignore[assignment]
        self._key = b""
        leftovers = self.leftover_files()
        if leftovers:
            detail = "; ".join(errors) if errors else "files remain after deletion"
            raise RuntimeError(
                "Encrypted staging wipe failed; residual files: "
                + ", ".join(map(str, leftovers))
                + f" ({detail})"
            )

    def assert_wiped(self) -> None:
        leftovers = self.leftover_files()
        if leftovers:
            raise RuntimeError("Staging files still present: " + ", ".join(map(str, leftovers)))
