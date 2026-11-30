"""Datos volátiles, recogidos ANTES que los ficheros (RFC 3227, orden de volatilidad).

Procesos, conexiones de red, sesiones y configuración de red desaparecen al
apagar el equipo o en minutos. Solo tienen sentido en triage en vivo: en una
imagen montada no existen.

La memoria RAM completa no la vuelca ftriage: para eso, una herramienta
dedicada (AVML en Linux, WinPmem en Windows, una solución de EDR en macOS)
antes de lanzar el triage. Cada salida se guarda en artifacts/volatiles/ y
entra en el manifiesto con su hash, como cualquier otro artefacto.

En un equipo comprometido, "ps" o "netstat" pueden ser los del atacante. Por
eso los comandos no se buscan en el PATH de quien lanza ftriage (que puede
tener delante una carpeta con un "ps" falso): primero en --bin-dir (binarios
de confianza, p. ej. estáticos en el USB del analista) y, si no están, solo
en las carpetas del sistema. El manifiesto guarda la ruta y el SHA-256 del
binario que produjo cada salida, y si venía del kit o del propio equipo.
Contra un rootkit que se carga con /etc/ld.so.preload solo protegen binarios
estáticos: con --bin-dir y binarios dinámicos, el equipo sigue cargando sus
bibliotecas.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path

from . import utils

log = logging.getLogger("ftriage")

# (nombre del fichero, orden). Primero lo más volátil: red y procesos.
COMANDOS = {
    "windows": [
        ("netstat_ano.txt", ["netstat", "-ano"]),
        ("tasklist_v.txt", ["tasklist", "/v"]),
        ("tasklist_svc.txt", ["tasklist", "/svc"]),
        ("arp_a.txt", ["arp", "-a"]),
        ("ipconfig_dns.txt", ["ipconfig", "/displaydns"]),
        ("ipconfig_all.txt", ["ipconfig", "/all"]),
        ("query_user.txt", ["query", "user"]),
        ("net_session.txt", ["net", "session"]),
        ("schtasks.txt", ["schtasks", "/query", "/fo", "csv", "/v"]),
    ],
    "linux": [
        ("ss_tupan.txt", ["ss", "-tupan"]),
        ("ps_auxwwf.txt", ["ps", "auxwwf"]),
        ("ip_neigh.txt", ["ip", "neigh"]),
        ("ip_addr.txt", ["ip", "addr"]),
        ("ip_route.txt", ["ip", "route"]),
        ("who.txt", ["who", "-a"]),
        ("lsmod.txt", ["lsmod"]),
        ("mount.txt", ["mount"]),
    ],
    "macos": [
        ("lsof_i.txt", ["lsof", "-nP", "-i"]),
        ("netstat_an.txt", ["netstat", "-an"]),
        ("ps_axww.txt", ["ps", "axwwo", "pid,ppid,user,lstart,command"]),
        ("arp_a.txt", ["arp", "-a"]),
        ("ifconfig.txt", ["ifconfig", "-a"]),
        ("who.txt", ["who", "-a"]),
        ("kextstat.txt", ["kextstat"]),
    ],
}


# Donde se buscan los comandos si no están en --bin-dir. Nunca el PATH heredado.
CARPETAS_SISTEMA = {
    "windows": [r"%SystemRoot%\System32", r"%SystemRoot%\System32\wbem"],
    "linux": ["/usr/sbin", "/usr/bin", "/sbin", "/bin"],
    "macos": ["/usr/sbin", "/usr/bin", "/sbin", "/bin"],
}


def _buscar(binario: str, carpetas: list[str]) -> str | None:
    """Primera coincidencia del comando en esas carpetas, y en ninguna más.

    A shutil.which se le pasa la ruta completa (carpeta/comando), no
    path=: con un nombre suelto, en Windows which() mira antes la carpeta
    actual aunque se le pase path=, y un tasklist.exe plantado donde se
    lanza ftriage pasaría por el del sistema. Con la ruta completa solo
    mira esa ruta (y en Windows sigue probando las extensiones de PATHEXT)."""
    for carpeta in carpetas:
        ruta = shutil.which(os.path.join(carpeta, binario))
        if ruta:
            return ruta
    return None


def resolver(binario: str, target_os: str, bin_dir: Path | None = None) -> tuple[str | None, str]:
    """(ruta absoluta, origen) del comando: "kit" si está en bin_dir y
    "sistema" si sale de las carpetas del sistema. (None, "") si no está.
    Nunca del PATH heredado ni de la carpeta actual."""
    if bin_dir:
        ruta = _buscar(binario, [str(bin_dir)])
        if ruta:
            return os.path.abspath(ruta), "kit"
    carpetas = [os.path.expandvars(c) for c in CARPETAS_SISTEMA.get(target_os, [])]
    ruta = _buscar(binario, carpetas)
    return (os.path.abspath(ruta), "sistema") if ruta else (None, "")


def _entorno(target_os: str, bin_dir: Path | None) -> dict | None:
    """Entorno mínimo en Linux y macOS: sin LD_PRELOAD, LD_LIBRARY_PATH ni
    DYLD_* heredados del shell del analista, y con salida en inglés estable.
    Windows necesita sus variables (SystemRoot, etc.): se hereda el entorno."""
    if target_os == "windows":
        return None
    carpetas = ([str(bin_dir)] if bin_dir else []) + CARPETAS_SISTEMA.get(target_os, [])
    return {"PATH": os.pathsep.join(carpetas), "LC_ALL": "C", "LANG": "C"}


def recoger(target_os: str, out_dir: Path, manifest: list, timeout: int = 60,
            bin_dir: Path | None = None) -> None:
    """Ejecuta los comandos del SO y añade cada salida al manifiesto, con la
    ruta y el hash del binario que la produjo."""
    destino = out_dir / "artifacts" / "volatiles"
    destino.mkdir(parents=True, exist_ok=True)
    log.info("[volatiles] recogiendo procesos, red y sesiones antes que los ficheros%s",
             f" (binarios de {bin_dir})" if bin_dir else "")
    for nombre, orden in COMANDOS.get(target_os, []):
        entry = {"category": "volatiles", "source": " ".join(orden),
                 "collected_utc": utils.now_utc(), "status": "ok", "method": "comando"}
        ruta, origen = resolver(orden[0], target_os, bin_dir)
        if not ruta:
            entry.update(status="failed", error=f"{orden[0]} no está en este sistema"
                         + (f" ni en {bin_dir}" if bin_dir else ""))
            manifest.append(entry)
            continue
        real = os.path.realpath(ruta)        # /usr/bin/x puede ser un enlace (alternatives, busybox)
        entry.update(binary=ruta, binary_origin=origen)
        if real != ruta:
            entry["binary_real"] = real
        try:
            entry["binary_sha256"] = utils.hash_file(Path(real), ("sha256",))["sha256"]
        except OSError as exc:
            entry.update(binary_sha256="", binary_error=str(exc))
        if bin_dir and origen == "sistema":
            log.warning("[volatiles] %s no está en %s: se usa el del equipo (%s)", orden[0], bin_dir, ruta)
        fichero = destino / nombre
        try:
            r = subprocess.run([ruta, *orden[1:]], capture_output=True, timeout=timeout,
                               env=_entorno(target_os, bin_dir))
            fichero.write_bytes(r.stdout + (b"\n--- stderr ---\n" + r.stderr if r.stderr else b""))
            d = utils.hash_file(fichero, ("md5", "sha256"))
            entry.update(artifact=str(fichero.relative_to(out_dir)), size=fichero.stat().st_size,
                         md5=d["md5"], sha256=d["sha256"], exit_code=r.returncode,
                         note="salida de un comando: no hay original que comparar")
        except (OSError, subprocess.SubprocessError) as exc:
            entry.update(status="error", error=f"{type(exc).__name__}: {exc}")
        manifest.append(entry)
