"""Adaptador de Sherlock: busca un nombre de usuario en cientos de sitios.

No envía nada a un objetivo concreto (consulta las páginas públicas de perfiles), así que no exige alcance.
Comprobado con Sherlock 0.16.2: `--csv --folderoutput DIR --print-all --timeout N --no-color`.
CSV: username,name,url_main,url_user,exists,http_status,response_time_s (exists: Claimed, Available, Unknown, Illegal, WAF).
Que un perfil «exista» sólo indica que la URL responde como perfil: no confirma que sea la misma persona.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from nexus.tools.base import ActionSpec, JobContext, ToolAdapter

_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SherlockParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., description="Nombre de usuario (sin espacios)")
    timeout: int = Field(10, ge=3, le=60, description="Segundos por sitio")

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip()
        if not _USER.match(v):
            raise ValueError("Nombre de usuario no válido: letras, números, punto, guion o guion bajo (máx. 64).")
        return v


PROFILES = {
    "username": ActionSpec(id="username", name="Buscar nombre de usuario",
                           description="Comprueba en qué sitios existe un perfil con ese nombre.",
                           params_model=SherlockParams, active=False, target_field="username", timeout_s=1800),
}


class Adapter(ToolAdapter):
    actions = PROFILES

    def build_command(self, action: ActionSpec, params: BaseModel, ctx: JobContext) -> list[str]:
        p: Any = params
        return [ctx.executable, "--csv", "--folderoutput", str(ctx.path("sherlock")), "--print-all", "--no-color",
                "--timeout", str(p.timeout), "--", p.username]

    def parse_result(self, action: ActionSpec, params: BaseModel, ctx: JobContext, exit_code: int) -> dict[str, Any]:
        p: Any = params
        f = ctx.path("sherlock") / f"{p.username}.csv"
        if not f.is_file():
            raise RuntimeError("Sherlock no generó el CSV de resultados.")
        return parse_sherlock_csv(f.read_text(encoding="utf-8", errors="replace"), p.username)


def parse_sherlock_csv(text: str, username: str) -> dict[str, Any]:
    found, counts = [], {}
    for row in csv.DictReader(io.StringIO(text)):
        st = (row.get("exists") or "").strip()
        counts[st] = counts.get(st, 0) + 1
        if st == "Claimed":
            found.append({"site": row.get("name"), "url": row.get("url_user"), "http_status": row.get("http_status"),
                          "response_time_s": round(float(row["response_time_s"]), 2) if row.get("response_time_s") else None})
    return {"tool": "sherlock", "username": username, "found": sorted(found, key=lambda x: (x["site"] or "").lower()),
            "checked": sum(counts.values()), "by_status": counts,
            "note": "Un perfil encontrado sólo indica que la URL responde como perfil; no confirma que sea la misma persona."}
