from __future__ import annotations

import importlib.util
import platform
import shutil
import sys
from pathlib import Path

from miniav import MASTER_DOCUMENT_VERSION, __version__
from miniav.config import load_config, validate_config

BASE = Path(__file__).resolve().parent
CONFIG = BASE / "monitor_config.json"


def yesno(v: bool) -> str:
    return "OK" if v else "NO"


def main() -> int:
    print(f"MiniAntivirus {__version__} | Documento Maestro {MASTER_DOCUMENT_VERSION}")
    print(f"Python: {sys.version.split()[0]} | {platform.platform()}")
    # YARA es obligatorio y trabaja junto al motor propio: sin motor o sin
    # reglas el análisis falla cerrado y ningún archivo puede salir CLEAN.
    yara_ok = importlib.util.find_spec("yara") is not None
    rules = sorted((BASE / "miniav" / "rules").glob("*.yar"))
    print(f"YARA (yara-python, obligatorio): {yesno(yara_ok)}")
    print(f"Reglas YARA (.yar):              {len(rules)}")
    print(f"7-Zip (py7zr, opcional):         {yesno(importlib.util.find_spec('py7zr') is not None)}")
    print(f"RAR (rarfile, opcional):         {yesno(importlib.util.find_spec('rarfile') is not None)}")
    print(f"7z CLI:                          {shutil.which('7z') or 'no detectado'}")
    if not yara_ok or not rules:
        print("ERROR: falta el motor YARA obligatorio o sus reglas. "
              "Instala las dependencias con install.bat "
              "(pip install -r requirements.txt).")
        return 2
    try:
        cfg = load_config(CONFIG)
        roles = validate_config(cfg, create_outputs=False)
        print("Configuración: OK")
        for k, v in roles.items():
            print(f"  {k:11}: {v}")
    except Exception as exc:
        print(f"Configuración: ERROR - {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
