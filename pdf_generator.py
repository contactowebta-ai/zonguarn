"""
Zonguarn V1.0 - generador de reportes ejecutivos PDF.

Combina el reporte determinista del escaner con las traducciones de negocio y
renderiza una plantilla HTML con Jinja2. WeasyPrint convierte ese HTML en PDF.

La funcion no llama al escaner ni al LLM: recibe datos ya producidos por esas
capas, por lo que generar o regenerar el documento no consume red ni tokens.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

__all__ = ["generate_executive_pdf", "render_executive_html"]

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "report_template.html"

_SCORE_GREEN = "#16805b"
_SCORE_AMBER = "#c47b12"
_SCORE_RED = "#b43a3a"
_SCORE_UNKNOWN = "#64748b"
_DEFAULT_BRAND = "Zonguarn"

def _template_environment() -> Environment:
    """Crea un entorno estricto y con escape HTML habilitado.

    Parte del texto procede de dominios y evidencia controlados por terceros.
    `autoescape` evita que un nombre o una traduccion que contenga HTML pueda
    alterar el documento. `StrictUndefined` convierte una variable faltante en
    un error visible en vez de producir silenciosamente un PDF incompleto.
    """
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(("html", "xml")),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _score_color(score: int | float | None) -> str:
    """Color del semaforo derivado exclusivamente del Security Score."""
    if score is None:
        return _SCORE_UNKNOWN
    if score >= 80:
        return _SCORE_GREEN
    if score >= 60:
        return _SCORE_AMBER
    return _SCORE_RED


def _safe_brand_logo(url: Any) -> str:
    text = str(url or "").strip()
    if text.lower().startswith(("https://", "http://", "data:image/")):
        return text
    return ""


def _format_scanned_at(value: Any) -> str:
    if value is None or value == "":
        return ""
    iso = getattr(value, "isoformat", None)
    if callable(iso):
        try:
            value = iso()
        except TypeError:
            pass
    text = str(value).strip()
    return text.replace("T", " ").replace("+00:00", " UTC").replace("Z", " UTC")


def _coverage_copy(coverage: Any) -> dict[str, Any]:
    data = coverage if isinstance(coverage, dict) else {}
    return {
        "modules_total": data.get("modules_total") or 0,
        "modules_conclusive": data.get("modules_conclusive") or 0,
        "is_complete": bool(data.get("is_complete")),
    }


def _findings_summary(summary: Any) -> dict[str, int]:
    data = summary if isinstance(summary, dict) else {}
    def _int(key: str) -> int:
        try:
            return max(0, int(data.get(key) or 0))
        except (TypeError, ValueError):
            return 0
    return {
        "critical": _int("critical"),
        "high": _int("high"),
        "medium": _int("medium"),
        "low": _int("low"),
        "info": _int("info"),
        "total": _int("total"),
    }


def _validated_score(value: Any) -> int | float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("report_data['security_score'] debe ser un numero o None.")
    if not 0 <= value <= 100:
        raise ValueError("report_data['security_score'] debe estar entre 0 y 100.")
    return value


def render_executive_html(
    report_data: dict[str, Any], translations_data: list[dict[str, Any]]
) -> str:
    """Renderiza el HTML ejecutivo sin escribir archivos.

    Se expone por separado para previsualizaciones y para poder probar la
    combinacion de datos sin ejecutar el motor PDF.
    """
    if not isinstance(report_data, dict):
        raise TypeError("report_data debe ser un dict.")
    if not isinstance(translations_data, list):
        raise TypeError("translations_data debe ser una lista.")

    domain = report_data.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("report_data debe contener un dominio no vacio.")

    score = _validated_score(report_data.get("security_score"))
    brand_name = str(report_data.get("brand_name") or "").strip() or _DEFAULT_BRAND
    template = _template_environment().get_template(TEMPLATE_NAME)
    return template.render(
        domain=domain.strip(),
        score=score,
        color_semaforo=_score_color(score),
        hallazgos_traducidos=translations_data,
        scanned_at=_format_scanned_at(report_data.get("scanned_at")),
        coverage=_coverage_copy(report_data.get("coverage")),
        findings_summary=_findings_summary(report_data.get("findings_summary")),
        brand_name=brand_name,
        brand_logo_url=_safe_brand_logo(report_data.get("brand_logo_url")),
    )


def _export_pdf(rendered_html: str, output: Path) -> None:
    """Carga WeasyPrint solo cuando realmente se solicita la exportacion.

    WeasyPrint depende de Pango/GTK en Windows. El import diferido permite usar
    Jinja2, previsualizar HTML y correr las pruebas aunque esas DLL nativas no
    esten instaladas en la maquina de desarrollo.
    """
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "WeasyPrint no pudo cargar sus dependencias nativas. Instale "
            "WeasyPrint y Pango/GTK siguiendo "
            "https://doc.courtbouillon.org/weasyprint/stable/first_steps.html"
        ) from exc

    # `base_url` permite que futuras imagenes o fuentes relativas a templates/
    # se resuelvan igual sin importar desde que directorio se ejecute el proceso.
    HTML(string=rendered_html, base_url=str(TEMPLATE_DIR)).write_pdf(
        target=str(output)
    )


def generate_executive_pdf(
    report_data: dict,
    translations_data: list,
    output_path: str,
) -> str:
    """Genera un PDF ejecutivo a partir del escaneo y sus traducciones.

    Args:
        report_data: salida de `DomainScanReport.to_dict()`.
        translations_data: lista devuelta por `/api/v1/translate` o lista de
            `TranslatedFinding.to_dict()`.
        output_path: ruta del PDF que se debe crear.

    Returns:
        La ruta absoluta del archivo solicitado.

    Raises:
        ValueError: si faltan dominio, score valido o ruta de salida.
        jinja2.TemplateError: si la plantilla no existe o recibe datos
            incompletos.
        OSError: si WeasyPrint no puede escribir el PDF.
    """
    if not isinstance(output_path, str) or not output_path.strip():
        raise ValueError("output_path debe ser una ruta no vacia.")

    output = Path(output_path).expanduser().resolve()
    if output.suffix.lower() != ".pdf":
        raise ValueError("output_path debe terminar en .pdf.")

    rendered_html = render_executive_html(report_data, translations_data)
    output.parent.mkdir(parents=True, exist_ok=True)
    _export_pdf(rendered_html, output)
    return str(output)
