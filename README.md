# 🔍 ftriage — Plataforma de triage forense y adquisición (DFIR)

Recolector y analizador de artefactos forenses **multiplataforma** (Windows, Linux y macOS) para respuesta a incidentes, con **adquisición de imágenes de disco** para Autopsy/X-Ways/FTK. Para cada caso genera un **informe HTML navegable** con super-timeline unificada, salidas **JSON/NDJSON** para SIEM, **IOCs** extraídos automáticamente y una **cadena de custodia** con MD5 + SHA-256 por artefacto.

> ⚠️ **Uso exclusivamente defensivo** (respuesta a incidentes sobre sistemas propios o autorizados). TLP:CLEAR, IOCs defangueados.

## Capacidades

- **Triage multi-SO** con detección automática del anfitrión o `--target-os` (útil para analizar una imagen montada de otro SO).
- **Imaging forense** de discos/SSD (RAW y E01) con hashes calculados al leer, verificación de la imagen escrita y, con `--reread-source`, relectura completa del origen. Un sector dañado se relee sector a sector: solo los 512 bytes ilegibles van a ceros.
- **Super-timeline unificada**: fusiona todos los artefactos en un único eje temporal.
- **Hallazgos automáticos** por SO (anti-forense, persistencia, cuentas backdoor, malware…).
- **Extracción de IOCs** (IPs, dominios, URLs, hashes) en formato compatible con pipelines de CTI.
- **Cadena de custodia**: SHA-256 del original **y** de la copia (se anota si coinciden), MD5, método y tamaño por fichero; `manifest.json.sha256` y, con `FTRIAGE_MANIFEST_KEY`, un HMAC del manifiesto.
- **Datos volátiles primero** (RFC 3227): en triage en vivo, procesos, conexiones, ARP, DNS y sesiones antes que los ficheros. La memoria RAM completa queda fuera: se vuelca antes con AVML (Linux) o WinPmem (Windows).
- **El equipo del informe es el investigado**: nombre y SO salen de la evidencia (colmenas, `/etc/hostname`, `SystemVersion.plist`), no de la estación del analista, que va aparte.
- **Tolerancia a fallos**: un artefacto ilegible se registra y el análisis continúa.

## Artefactos por sistema operativo

| Windows | Linux | macOS |
|---|---|---|
| Volátiles en vivo (netstat, tasklist, ARP, DNS, sesiones) | Volátiles en vivo (ss, ps, ip, who, lsmod) | Volátiles en vivo (lsof, ps, netstat, ifconfig) |
| Event logs (.evtx) | auth.log / secure / syslog | Unified log (`log show`) + system.log |
| Prefetch | journald (`journalctl`) | LaunchDaemons / LaunchAgents (persistencia) |
| Amcache (SHA-1) | wtmp / btmp (accesos y fallos) | Historial navegador (Safari/Chrome/Firefox) |
| Shimcache (AppCompatCache) | Historial de shell (bash/zsh) | Quarantine (descargas) |
| Historial navegador (Chrome/Edge/Firefox) con `-wal` | Persistencia (cron, systemd, authorized_keys, ld.so.preload) | Historial de shell (zsh/bash) |
| Registro: SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT y UsrClass.dat de cada usuario, con `.LOG1`/`.LOG2` | | |
| | Cuentas (/etc/passwd, sudoers) | Cuentas locales (dslocal) |
| | Historial navegador | cron |

## Estrategia de parseo (híbrida)

Copia cruda **siempre**; parseo con el mejor motor disponible. En Windows, event logs / amcache / shimcache / navegadores se parsean con librerías Python puras (`python-evtx`, `python-registry`, `sqlite3`); el prefetch usa **PECmd** (Eric Zimmerman) si está disponible. En Linux/macOS todo el parseo es nativo en Python (logs de texto, `journalctl`/`log` en JSON, formato binario `utmp`, `plistlib`, SQLite). Si un artefacto está ausente, bloqueado o corrupto, se registra el aviso y se continúa.

## Instalación

```bash
git clone https://github.com/BlueShield-Ch4rl13/ftriage
cd ftriage
pip install -r requirements.txt
```

Opcional: [EZ Tools](https://ericzimmerman.github.io/) (prefetch) y `libewf`/`ewfacquire` (imágenes E01).

## Uso — triage

`--output` es obligatorio y tiene que estar en **otro volumen** que el investigado (un USB de evidencias o un recurso de red): escribir en el propio disco sobrescribe espacio libre y metadatos que son evidencia. Si no, la herramienta se niega (`--allow-same-volume` lo fuerza a sabiendas).

```bash
# Detecta el SO del propio equipo (ejecutar como administrador/root)
python triage.py triage --case IR-2026-014 --examiner "C. Villalba" --output E:\IR-2026-014

# Forzar el SO objetivo (p. ej. imagen Windows montada, analizada desde Linux)
python triage.py triage --target-os windows --root /mnt/imagen --case IR-2026-014 --output /casos/IR-2026-014

# Triage de un equipo Linux o macOS
sudo python triage.py triage --target-os linux --case IR-2026-014 --output /media/usb/IR-2026-014
sudo python triage.py triage --target-os macos --case IR-2026-014 --output /Volumes/USB/IR-2026-014

# Adquisición Windows con instantánea de volumen
python triage.py triage --vss --case IR-2026-014 --output E:\IR-2026-014

# Reanalizar una carpeta ya recolectada, sin volver a copiar
python triage.py triage --parse-only ./triage_HOST_20260714
```

Flags útiles: `--artifacts` (subconjunto de categorías, dependen del SO), `--collect-only`, `--no-iocs`, `--ez-tools RUTA`, `-v`.

**Volátiles con binarios de confianza.** En un equipo comprometido, `ps` o `netstat` pueden ser los del atacante. ftriage no los busca en el `PATH` de quien lo lanza (que puede tener delante una carpeta con un `ps` falso), sino en `--bin-dir` y, lo que no esté ahí, solo en las carpetas del sistema (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`; `%SystemRoot%\System32` en Windows). En Linux y macOS los comandos corren sin el entorno del analista (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`). El manifiesto guarda, para cada salida, la ruta y el SHA-256 del binario y si venía del kit o del equipo:

```bash
sudo python triage.py triage --bin-dir /media/usb/bin-estaticos --case IR-2026-014 --output /media/usb/IR-2026-014
```

Contra un rootkit que se carga con `/etc/ld.so.preload` solo sirven binarios **estáticos**: uno dinámico del kit sigue cargando las bibliotecas del equipo.

## Uso — imaging

```bash
# Imagen RAW de un disco, dividida en segmentos de 2 GB, con verificación
sudo python triage.py image --source /dev/sdb --output ./caso --case IR-2026-014 --split 2G

# Imagen E01 (requiere libewf/ewfacquire); si no está, cae a RAW
sudo python triage.py image --source /dev/sdb --output ./caso --format e01 --case IR-2026-014
```

La imagen se acompaña de un `.info.txt`/`.info.json` estilo dc3dd/Guymager con MD5+SHA256, tamaño, duración y **resultado de verificación**: relee la imagen escrita y la compara con los hashes calculados al leer el origen. Con `--reread-source` además vuelve a leer el origen entero y compara (prueba que no cambió durante la adquisición; tarda el doble). Directamente cargable en Autopsy como "Disk Image". La fuente se abre en solo lectura; **en un caso real, usa siempre un write-blocker hardware**.

## Salida

```
triage_<host>_<fecha>/
├── report.html          # informe navegable (super-timeline, hallazgos, tablas por artefacto)
├── report.json          # informe estructurado completo
├── timeline.ndjson      # una observación por línea → SIEM (Splunk/Elastic/Sentinel)
├── iocs.json / iocs.csv # indicadores extraídos (defangueados) → compatible con News CTI
├── manifest.json        # cadena de custodia: SHA-256 del original y de la copia, método y tamaño
├── manifest.json.sha256 # hash del manifiesto (y .hmac con FTRIAGE_MANIFEST_KEY)
├── target.json          # equipo investigado, leído de la evidencia
├── triage.log
└── artifacts/           # copia cruda de todos los artefactos (evidencia)
```

- **Imagen de disco → Autopsy / X-Ways / FTK.** **Timeline NDJSON → SIEM.** Son destinos distintos y la herramienta produce ambos.

## Cómo está probado

`pytest` en el CI (`.github/workflows/ci.yml`), sobre raíces falsas de Windows, Linux y macOS en un directorio temporal:
los NTUSER.DAT de varios usuarios no se pisan y llevan sus `.LOG1`; los `.plist` con el mismo nombre en LaunchDaemons y LaunchAgents se conservan los dos; el `-wal` de SQLite se copia; `lastlog` disperso se omite; una copia que no coincide con el original queda marcada; el equipo del informe sale de la evidencia; sin `--output` en otro volumen no se recolecta; un sector dañado solo pone a cero sus 512 bytes; la relectura del origen coincide; y en un equipo comprometido un enlace de un usuario (`~/.bash_history → /etc/shadow` o `→ /dev/zero`), un FIFO o un fichero que pasa del tope no se copia ni se lee: queda en la cadena de custodia como `omitido`, con el destino del enlace, y sale como hallazgo crítico (antiforense, T1070.003).

**Recogida en un equipo comprometido.** La herramienta corre como root o administrador en un equipo que se da por comprometido, y muchas rutas (historiales, `authorized_keys`, perfiles de navegador, LaunchAgents) las controla cualquier usuario de ese equipo. Por eso solo se siguen enlaces de root (en Windows, ningún enlace ni unión de directorios), solo se copian ficheros normales, se abre sin seguir el enlace final comprobando que es el mismo fichero que se revisó, y cada artefacto tiene un tope de tamaño (4 GB; `FTRIAGE_MAX_ARTEFACTO_MB` para cambiarlo).

Además, **CodeQL** (`.github/workflows/codeql.yml`) busca fallos de seguridad en el Python, en el JavaScript del panel (`app.js`, que la CSP de dfir. solo deja cargar del propio origen: sin `unsafe-inline`) y en los workflows, en cada PR y una vez por semana.

Lo que **no** cubre el CI: triage en vivo real de Windows o macOS, VSS, PECmd ni `ewfacquire`. Los casos de `casos/` son datos de demostración, no salidas de un equipo real.

## Arquitectura

```
ftriage/
├── triage.py          # CLI (subcomandos triage / image)
├── platforms.py       # despachador por SO (auto-detección o --target-os)
├── windows_adapter.py / linux.py / macos.py   # recolección + parseo por SO
├── collectors.py + parsers.py                  # motor Windows
├── imaging.py         # adquisición de imágenes (RAW/E01, hashes, verificación)
├── iocs.py            # extracción de indicadores
├── reporting.py       # super-timeline + informes HTML/JSON/NDJSON (genérico multi-SO)
└── utils.py           # hashing, timestamps (7 epochs), copia, parsers compartidos
```

## Limitaciones

- **Prefetch** requiere PECmd (o Windows); si no, el `.pf` se adquiere pero no se interpreta.
- **Shimcache** cubre Windows 10/11 y 7.
- La adquisición de ficheros bloqueados / dispositivos requiere **admin/root** (y write-blocker en casos reales).
- **iOS**: un iPhone no ejecuta un colector propio; la vía viable es parsear un backup de Finder/iTunes (previsto como módulo aparte).
- El parseo de imágenes E01 requiere `libewf`; sin él, imaging cae a RAW.

## Cómo está hecho

El código de este proyecto está escrito con ayuda de IA (Claude); desde octubre de 2026 los commits lo indican con `Co-Authored-By`. Las decisiones de diseño y su validación son responsabilidad mía.

## Licencia

MIT.
