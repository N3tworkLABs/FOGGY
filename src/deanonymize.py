"""
deanonymize_response.py
=======================
Des-anonimizador de respuestas de IA para FortiGate.

Flujo de carpetas:
  3-output/              -> Lee la(s) respuesta(s) de la IA (con alias)
  reports/               -> Lee el reporte de auditoría más reciente (alias <-> real)
  4-output-deanonymized/ -> Escribe las respuestas restauradas con valores reales

Uso:
  # Procesa TODOS los archivos en 3-output/ automáticamente:
  python deanonymize_response.py

  # Procesa un archivo concreto:
  python deanonymize_response.py 3-output/respuesta_ia.txt

Autor : Agente Autónomo Fortinet
Fecha : 2026-03-25
"""

import sys
import re
import logging
from pathlib import Path
from datetime import datetime

# ──────────────────────────────────────────────
# CONFIGURACIÓN DE LOGGING
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="[FGT_DeAnon] %(levelname)-8s %(message)s"
)
log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# CARPETAS DEL PROYECTO
# ──────────────────────────────────────────────
DIR_AI_RESPONSES  = Path("3-output")             # Respuestas de la IA (con alias)
DIR_REPORTS       = Path("reports")              # Reportes Presidio (alias <-> real)
DIR_DEANONYMIZED  = Path("4-output-deanonymized") # Salida restaurada

# Patrón de alias: <TIPO_NNN>  (ej: <IP_001>, <SECRET_003>)
ALIAS_PATTERN = re.compile(r"<([A-Z_]+_\d{3})>")

# Patrón de línea del reporte:  "  <ALIAS>              <- valor_real"
REPORT_LINE_PATTERN = re.compile(r"^\s+(<[^>]+>)\s+<-\s+(.+)$")


# ──────────────────────────────────────────────
# 1. CARGA DEL MAPA DESDE EL REPORTE MÁS RECIENTE
# ──────────────────────────────────────────────

def find_latest_report() -> Path:
    """
    Busca el reporte presidio más reciente en reports/.
    Devuelve su Path o termina el proceso si no hay ninguno.
    """
    if not DIR_REPORTS.exists():
        log.error(f"Carpeta no encontrada: {DIR_REPORTS}/")
        sys.exit(1)

    reports = sorted(DIR_REPORTS.glob("presidio_report_*.txt"), reverse=True)
    if not reports:
        log.error(f"No se encontró ningún presidio_report_*.txt en '{DIR_REPORTS}/'")
        log.error("Ejecuta primero anonymize_backup.py para generar el reporte.")
        sys.exit(1)

    if len(reports) > 1:
        log.warning(f"Múltiples reportes encontrados, usando el más reciente: {reports[0].name}")

    return reports[0]


def load_alias_map(report_path: Path) -> dict:
    """
    Lee el reporte y construye el diccionario {alias -> valor_original}.
    """
    alias_map: dict = {}
    with report_path.open("r", encoding="utf-8") as f:
        for line in f:
            m = REPORT_LINE_PATTERN.match(line)
            if m:
                alias = m.group(1).strip()   # ej: <IP_002>
                value = m.group(2).strip()   # ej: 192.168.1.176
                alias_map[alias] = value

    log.info(f"Alias map loaded: {len(alias_map)} entries from '{report_path.name}'")
    return alias_map


# ──────────────────────────────────────────────
# 2. DES-ANONIMIZACIÓN
# ──────────────────────────────────────────────

def deanonymize_text(text: str, alias_map: dict) -> tuple:
    """
    Sustituye todos los alias en el texto por sus valores reales.
    Devuelve (texto_restaurado, num_sustituciones, alias_no_encontrados).
    """
    substitutions = 0
    not_found: set = set()

    def replacer(match: re.Match) -> str:
        nonlocal substitutions
        alias = match.group(0)
        if alias in alias_map:
            substitutions += 1
            return alias_map[alias]
        else:
            not_found.add(alias)
            return alias  # Dejamos el alias si no está en el mapa

    restored = ALIAS_PATTERN.sub(replacer, text)
    return restored, substitutions, not_found


# ──────────────────────────────────────────────
# 3. PROCESAMIENTO DE UN ARCHIVO
# ──────────────────────────────────────────────

def process_file(input_path: Path, alias_map: dict) -> None:
    """Lee, des-anonimiza y guarda un archivo de respuesta de la IA."""
    log.info(f"Processing: {input_path.name}")

    text_in = input_path.read_text(encoding="utf-8", errors="replace")
    text_out, n_subs, not_found = deanonymize_text(text_in, alias_map)

    # Construir nombre del archivo de salida
    output_path = DIR_DEANONYMIZED / f"{input_path.stem}_deanonymized{input_path.suffix}"

    header = (
        f"# [FGT DEANONYMIZED] Generated: {datetime.now().isoformat()}\n"
        f"# Source   : {input_path.name}\n"
        f"# Report   : {find_latest_report().name}\n"
        f"# Restored : {n_subs} substitutions\n"
        f"# WARNING  : Contains REAL sensitive data — DO NOT SHARE\n\n"
    )
    output_path.write_text(header + text_out, encoding="utf-8")

    log.info(f"  ✔ Written  : {output_path}")
    log.info(f"  ✔ Restored : {n_subs} substitutions")
    if not_found:
        log.warning(f"  ⚠ Unresolved aliases ({len(not_found)}): {sorted(not_found)}")
    else:
        log.info(f"  ✔ All aliases resolved successfully")


# ──────────────────────────────────────────────
# 4. MAIN
# ──────────────────────────────────────────────

def main():
    log.info("=" * 60)
    log.info("  FGT De-Anonymizer — Restoring AI Responses")
    log.info("=" * 60)

    # — Verificar carpetas
    for folder in [DIR_AI_RESPONSES, DIR_REPORTS, DIR_DEANONYMIZED]:
        if not folder.exists():
            log.error(f"Folder not found: {folder}/  — Create it before running.")
            sys.exit(1)

    # — Cargar el mapa de alias desde el reporte más reciente
    report_path = find_latest_report()
    log.info(f"Using report: {report_path}")
    alias_map = load_alias_map(report_path)

    # — Determinar archivos a procesar
    if len(sys.argv) >= 2:
        # Archivo específico pasado por argumento
        files_to_process = [Path(sys.argv[1])]
        if not files_to_process[0].exists():
            log.error(f"File not found: {files_to_process[0]}")
            sys.exit(1)
    else:
        # Modo automático: todos los archivos en 3-output/
        files_to_process = [
            f for f in DIR_AI_RESPONSES.iterdir()
            if f.is_file() and not f.name.startswith(".")
        ]
        if not files_to_process:
            log.warning(f"No files found in '{DIR_AI_RESPONSES}/'. Add AI responses there and re-run.")
            sys.exit(0)
        log.info(f"Found {len(files_to_process)} file(s) to process in '{DIR_AI_RESPONSES}/'")

    log.info("")

    # — Procesar cada archivo
    for f in sorted(files_to_process):
        process_file(f, alias_map)
        log.info("")

    log.info("=" * 60)
    log.info("✅ Deanonymization complete.")
    log.info(f"   Output saved to: {DIR_DEANONYMIZED}/")
    log.info("=" * 60)


if __name__ == "__main__":
    main()
