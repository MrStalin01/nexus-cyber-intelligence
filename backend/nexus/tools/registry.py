"""Registro de herramientas: carga los manifiestos de `nexus/tools/adapters/*/manifest.yaml`
y, si existe, la clase `Adapter` de `adapter.py` en la misma carpeta."""

from __future__ import annotations

import importlib
import logging
from pathlib import Path

import yaml

from nexus.config import Settings
from nexus.tools.base import ToolAdapter, ToolManifest
from nexus.tools.service import ServiceAdapter

log = logging.getLogger("nexus.tools")

ADAPTERS_DIR = Path(__file__).parent / "adapters"


class ToolRegistry:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._tools: dict[str, ToolAdapter] = {}

    def load(self) -> None:
        self._tools.clear()
        for manifest_path in sorted(ADAPTERS_DIR.glob("*/manifest.yaml")):
            folder = manifest_path.parent.name
            data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            manifest = ToolManifest.model_validate(data)
            if manifest.id != folder.replace("_", "-"):
                raise ValueError(f"{manifest_path}: id «{manifest.id}» no coincide con la carpeta «{folder}»")
            adapter_cls: type[ToolAdapter] = ServiceAdapter if manifest.integration.mode == "service" else ToolAdapter
            if (manifest_path.parent / "adapter.py").is_file():
                module = importlib.import_module(f"nexus.tools.adapters.{folder}.adapter")
                adapter_cls = module.Adapter
            self._tools[manifest.id] = adapter_cls(manifest, self.settings)
        log.info("Herramientas registradas: %d", len(self._tools))

    def all(self) -> list[ToolAdapter]:
        return list(self._tools.values())

    def get(self, tool_id: str) -> ToolAdapter | None:
        return self._tools.get(tool_id)
