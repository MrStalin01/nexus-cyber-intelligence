"""CLI de NEXUS: `nexus serve`, `nexus migrate`, `nexus reset-password <usuario>`, `nexus tools`."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from nexus import __version__
from nexus.config import get_settings


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    settings = get_settings()
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    settings.check_bind()
    uvicorn.run("nexus.main:create_app", factory=True, host=settings.host, port=settings.port,
                proxy_headers=False, log_level=settings.log_level.lower())


async def _migrate() -> None:
    from nexus.db.session import get_engine, init_engine, run_migrations

    s = get_settings()
    init_engine(s)
    await run_migrations(s)
    await get_engine().dispose()


async def _reset_password(username: str) -> int:
    from sqlalchemy import delete, select

    from nexus.core.security import hash_password, validate_password_policy
    from nexus.db.models import User, UserSession
    from nexus.db.session import get_engine, init_engine, run_migrations, sessionmaker

    s = get_settings()
    init_engine(s)
    await run_migrations(s)
    async with sessionmaker()() as db:
        user = (await db.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if user is None:
            print(f"No existe el usuario {username!r}", file=sys.stderr)
            return 1
        pw = getpass.getpass("Nueva contraseña: ")
        if pw != getpass.getpass("Repita la contraseña: "):
            print("Las contraseñas no coinciden.", file=sys.stderr)
            return 1
        problems = validate_password_policy(pw, username)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            return 1
        user.password_hash, user.failed_logins, user.locked_until = hash_password(pw), 0, None
        await db.execute(delete(UserSession).where(UserSession.user_id == user.id))
        await db.commit()
    await get_engine().dispose()
    print("Contraseña actualizada y sesiones cerradas.")
    return 0


async def _tools() -> None:
    from nexus.tools.registry import ToolRegistry

    reg = ToolRegistry(get_settings())
    reg.load()
    for a in reg.all():
        st = await a.status()
        print(f"{a.manifest.id:16} {st.state:22} {st.version or '-':10} {a.manifest.integration.status:12} {st.path or ''}")


def _pkg_allowlist() -> None:
    from nexus.tools.installer import apt_packages_from_manifests
    from nexus.tools.registry import ToolRegistry

    reg = ToolRegistry(get_settings())
    reg.load()
    print("\n".join(apt_packages_from_manifests(reg.all())))


def main() -> None:
    parser = argparse.ArgumentParser(prog="nexus", description="NEXUS Cyber Intelligence")
    parser.add_argument("-V", "--version", action="version", version=f"nexus {__version__}")
    sub = parser.add_subparsers(dest="cmd")
    sp = sub.add_parser("serve", help="Arranca la API (y la SPA compilada si existe)")
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    sub.add_parser("migrate", help="Aplica las migraciones de base de datos")
    rp = sub.add_parser("reset-password", help="Restablece la contraseña de un usuario")
    rp.add_argument("username")
    sub.add_parser("tools", help="Muestra el estado detectado de las herramientas")
    sub.add_parser("pkg-allowlist", help="Paquetes apt que el helper puede instalar (según los manifiestos)")
    args = parser.parse_args()
    if args.cmd == "serve":
        cmd_serve(args)
    elif args.cmd == "migrate":
        asyncio.run(_migrate())
    elif args.cmd == "reset-password":
        sys.exit(asyncio.run(_reset_password(args.username)))
    elif args.cmd == "tools":
        asyncio.run(_tools())
    elif args.cmd == "pkg-allowlist":
        _pkg_allowlist()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
