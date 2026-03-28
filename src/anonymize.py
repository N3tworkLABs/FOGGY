"""
anonymize_backup.py
===================
Ofuscador de backups FortiGate con Microsoft Presidio + regex personalizados.
Cumplimiento: RGPD / LOPDGDD / ISO 27001

Flujo de carpetas:
  1-Input/               → Lee el primer .conf encontrado
  2-input-anonymized/    → Escribe el backup anonimizado
  reports/               → Escribe el reporte de auditoría (alias ↔ real)

Uso:
  python anonymize_backup.py

Autor : Agente Autónomo Fortinet
Fecha : 2026-03-25
"""

import sys
import re
import logging
from pathlib import Path
from datetime import datetime
from collections import defaultdict

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# ──────────────────────────────────────────────
# 0. CONFIGURACIÓN DE LOGGING
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="[FGT_Presidio] %(levelname)-8s %(message)s"
)
log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# 1. CARPETAS DEL PROYECTO
# ──────────────────────────────────────────────
BASE_DIR       = Path(__file__).resolve().parent.parent
DIR_INPUT      = BASE_DIR / "data" / "input"       # Original backups (SENSITIVE)
DIR_ANONYMIZED = BASE_DIR / "data" / "anonymized"  # Anonymized outputs
DIR_REPORTS    = BASE_DIR / "reports"              # Audit reports (alias <-> real)

# ──────────────────────────────────────────────
# 2. RECONOCEDORES PERSONALIZADOS PARA FORTIGATE
# ──────────────────────────────────────────────

def build_custom_recognizers() -> list:
    """
    Crea PatternRecognizer adicionales para entidades específicas de FortiGate
    que Presidio no detecta por defecto.
    """

    # 2a. Claves API / Contraseñas cifradas FortiGate  (ENC SH2... / ENC PB2...)
    enc_key = PatternRecognizer(
        supported_entity="FGT_ENC_SECRET",
        patterns=[Pattern(
            name="fgt_enc_secret",
            regex=r"\bENC\s+[A-Za-z0-9+/=]{20,}\b",
            score=0.99
        )],
        name="FortiGate ENC Secret Recognizer"
    )

    # 2b. Hostnames de dispositivo (set hostname "xxx")
    hostname = PatternRecognizer(
        supported_entity="FGT_HOSTNAME",
        patterns=[Pattern(
            name="fgt_hostname",
            regex=r'(?<=set\s+hostname\s+")[^"]+(?=")',
            score=0.95
        )],
        name="FortiGate Hostname Recognizer"
    )

    # 2c. DDNS / dominios personalizados (set ddns-domain "xxx.yyy.com")
    ddns = PatternRecognizer(
        supported_entity="FGT_DDNS_DOMAIN",
        patterns=[Pattern(
            name="fgt_ddns",
            regex=r'(set\s+ddns-domain\s+")([^"]+)(")',
            score=0.95
        )],
        name="FortiGate DDNS Recognizer"
    )

    # 2d. Número de serie del FortiManager
    serial = PatternRecognizer(
        supported_entity="FGT_SERIAL",
        patterns=[Pattern(
            name="fgt_serial",
            regex=r'\b(FMG|FGT|FAZ|FAP|FWF)-[A-Z0-9]{8,}\b',
            score=0.97
        )],
        name="FortiGate Serial Number Recognizer"
    )

    # 2e. Usernames de administrador (edit "username" en system admin / api-user)
    admin_user = PatternRecognizer(
        supported_entity="FGT_ADMIN_USER",
        patterns=[Pattern(
            name="fgt_admin_user",
            # Captura el nombre tras "edit" dentro de bloques admin/api-user
            regex=r'(?<=config system (?:admin|api-user)\n    edit ")([^"]+)(?=")',
            score=0.85
        )],
        name="FortiGate Admin User Recognizer"
    )

    # 2f. IP del servidor FMG (set fmg "x.x.x.x" o set fmg x.x.x.x)
    fmg_ip = PatternRecognizer(
        supported_entity="FGT_FMG_IP",
        patterns=[Pattern(
            name="fgt_fmg_ip",
            regex=r'(set\s+fmg\s+"?)(\d{1,3}(?:\.\d{1,3}){3})("?)',
            score=0.98
        )],
        name="FortiGate FMG IP Recognizer"
    )

    # 2g. Máscaras de subred (set ip x.x.x.x 255.255.255.0)
    ip_mask = PatternRecognizer(
        supported_entity="FGT_MASK",
        patterns=[Pattern(
            name="fgt_mask",
            # Lookbehind para asegurar que viene tras 'set ip x.x.x.x '
            # Como Python re no soporta lookbehind de longitud variable, usamos un truco:
            # Capturamos todo pero marcamos el inicio de la máscara.
            # En realidad, Presidio devuelve el start/end del match total.
            regex=r'(?<=set\sip\s\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
            score=0.99
        )],
        name="FortiGate Mask Recognizer"
    )

    return [enc_key, hostname, ddns, serial, admin_user, fmg_ip, ip_mask]


# ──────────────────────────────────────────────
# 3. MOTOR DE PRESIDIO
# ──────────────────────────────────────────────

def build_engines():
    """Inicializa Presidio Analyzer + Anonymizer con modelo spaCy ligero."""
    log.info("Cargando motor NLP (spaCy en_core_web_sm)...")
    nlp_cfg = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=nlp_cfg).create_engine()
    analyzer   = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    anonymizer = AnonymizerEngine()

    # Registrar reconocedores personalizados
    for rec in build_custom_recognizers():
        analyzer.registry.add_recognizer(rec)
        log.info(f"  ✔ Reconocedor registrado: {rec.name}")

    return analyzer, anonymizer


# ──────────────────────────────────────────────
# 4. MAPA DE ALIAS CONSISTENTES
# ──────────────────────────────────────────────

class AliasMap:
    """
    Garantiza que el mismo valor sensible siempre recibe el mismo alias,
    permitiendo reconstrucción coherente si fuera necesario en local.
    """
    def __init__(self):
        self._counters: dict[str, int] = defaultdict(int)
        self._map: dict[str, str] = {}

    def get_alias(self, entity_type: str, original_value: str) -> str:
        if original_value not in self._map:
            self._counters[entity_type] += 1
            alias = f"<{entity_type}_{self._counters[entity_type]:03d}>"
            self._map[original_value] = alias
        return self._map[original_value]

    def summary(self) -> dict[str, int]:
        return dict(self._counters)

    def full_map(self) -> dict[str, str]:
        return dict(self._map)


# ──────────────────────────────────────────────
# 5. PROCESAMIENTO LÍNEA A LÍNEA (seguro en RAM)
# ──────────────────────────────────────────────

# Entidades que queremos detectar
ENTITIES = [
    "FGT_MASK",
    "IP_ADDRESS",
    "FGT_ENC_SECRET",
    "FGT_HOSTNAME",
    "FGT_DDNS_DOMAIN",
    "FGT_SERIAL",
    "FGT_ADMIN_USER",
    "FGT_FMG_IP",
]

# Tokens de entidades -> prefijo de alias legible
ENTITY_PREFIX = {
    "IP_ADDRESS"      : "IP",
    "FGT_ENC_SECRET"  : "SECRET",
    "FGT_HOSTNAME"    : "HOSTNAME",
    "FGT_DDNS_DOMAIN" : "DOMAIN",
    "FGT_SERIAL"      : "SERIAL",
    "FGT_ADMIN_USER"  : "ADMIN",
    "FGT_FMG_IP"      : "FMG_IP",
    "FGT_MASK"        : "MASC",
}


def anonymize_text(text: str, analyzer: AnalyzerEngine,
                   anonymizer: AnonymizerEngine, alias_map: AliasMap) -> str:
    """
    Analiza un texto, detecta entidades y sustituye por alias coherentes.
    """
    results = analyzer.analyze(text=text, entities=ENTITIES, language="en")
    if not results:
        return text

    # Ordenar resultados de mayor a menor offset para no desplazar índices
    results_sorted = sorted(results, key=lambda r: r.start, reverse=True)

    anonymized = text
    for result in results_sorted:
        original = text[result.start:result.end] # Usar texto original para el extracto
        prefix   = ENTITY_PREFIX.get(result.entity_type, result.entity_type)
        alias    = alias_map.get_alias(prefix, original)

        # Reemplazar en la cadena 'anonymized' usando los índices relativos al original
        anonymized = anonymized[:result.start] + alias + anonymized[result.end:]

    return anonymized


# ──────────────────────────────────────────────
# 6. MAIN
# ──────────────────────────────────────────────

def main():
    log.info("=" * 60)
    log.info("  PRESIDIO FortiGate Anonymizer - Inicio")
    log.info("=" * 60)

    # — Verificar carpetas
    for folder in [DIR_INPUT, DIR_ANONYMIZED, DIR_REPORTS]:
        if not folder.exists():
            log.error(f"Carpeta no encontrada: {folder}/  — Créala antes de ejecutar.")
            sys.exit(1)

    # — Auto-descubrir el primer .conf en 1-Input/
    conf_files = list(DIR_INPUT.glob("*.conf"))
    if not conf_files:
        log.error(f"No se encontró ningún archivo .conf en '{DIR_INPUT}/'")
        sys.exit(1)
    INPUT_FILE = conf_files[0]
    if len(conf_files) > 1:
        log.warning(f"Múltiples .conf encontrados, usando el primero: {INPUT_FILE.name}")

    # — Construir rutas de salida
    timestamp  = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem       = INPUT_FILE.stem
    OUTPUT_FILE = DIR_ANONYMIZED / f"{stem}_anonymized.conf"
    REPORT_FILE = DIR_REPORTS    / f"presidio_report_{timestamp}.txt"

    analyzer, anonymizer = build_engines()
    alias_map = AliasMap()

    log.info(f"Input  : {INPUT_FILE}  ({INPUT_FILE.stat().st_size:,} bytes)")
    log.info(f"Output : {OUTPUT_FILE}")
    log.info(f"Report : {REPORT_FILE}")

    lines_total      = 0
    lines_modified   = 0
    lines_out        = []

    with INPUT_FILE.open("r", encoding="utf-8", errors="replace") as f_in:
        for i, line in enumerate(f_in, start=1):
            lines_total += 1
            # Limpiar el salto de línea para procesar solo el contenido
            stripped_line = line.rstrip("\r\n")
            anonymized = anonymize_text(stripped_line, analyzer, anonymizer, alias_map)
            
            if anonymized != stripped_line:
                lines_modified += 1
            
            # Volver a añadir el salto de línea original
            lines_out.append(anonymized + "\n")

            # Progreso cada 500 líneas
            if i % 500 == 0:
                log.info(f"  Procesadas {i:,} líneas ...")

    log.info(f"Procesamiento completado. Total líneas: {lines_total:,}")

    # — Escribir archivo ofuscado en 2-input-anonymized/
    with OUTPUT_FILE.open("w", encoding="utf-8") as f_out:
        f_out.writelines(lines_out)

    log.info(f"✔ Anonymized file written : {OUTPUT_FILE}")

    # — Estadísticas por tipo de entidad
    summary = alias_map.summary()
    total_detections = sum(summary.values())

    log.info("")
    log.info("=" * 60)
    log.info("  📊 RESUMEN DE DETECCIONES")
    log.info("=" * 60)
    for entity, count in sorted(summary.items(), key=lambda x: -x[1]):
        bar = "█" * min(count, 40)
        log.info(f"  {entity:<12}  {count:4d}  {bar}")
    log.info(f"  {'TOTAL':<12}  {total_detections:4d}")
    log.info("")

    # — Generar reporte de auditoría en reports/
    with REPORT_FILE.open("w", encoding="utf-8") as rpt:
        rpt.write(f"PRESIDIO FORTIGATE ANONYMIZATION REPORT\n")
        rpt.write(f"Date         : {datetime.now().isoformat()}\n")
        rpt.write(f"Source file  : {INPUT_FILE}\n")
        rpt.write(f"Output file  : {OUTPUT_FILE}\n")
        rpt.write(f"Lines total  : {lines_total:,}  |  Lines modified: {lines_modified:,}\n")
        rpt.write("=" * 60 + "\n\n")
        rpt.write("ALIAS MAP (CONFIDENTIAL — DO NOT COMMIT TO REPOSITORY)\n")
        rpt.write("-" * 60 + "\n")
        for original, alias in sorted(alias_map.full_map().items(), key=lambda x: x[1]):
            rpt.write(f"  {alias:<25} <- {original}\n")
        rpt.write("\n" + "=" * 60 + "\n")
        rpt.write("Detections by entity type:\n")
        for entity, count in sorted(summary.items(), key=lambda x: -x[1]):
            rpt.write(f"  {entity:<20}: {count}\n")
        rpt.write(f"\n  TOTAL: {total_detections}\n")

    log.info(f"✔ Audit report written    : {REPORT_FILE}")
    log.info("  ⚠  Report contains the real alias<->value map.")
    log.info("  ⚠  DO NOT push reports/ to the repository.")
    log.info("")
    log.info("✅ Proceso completado con éxito.")


if __name__ == "__main__":
    main()
