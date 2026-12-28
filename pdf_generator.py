"""
Zonguarn V1.0 - generador de reportes ejecutivos PDF.

Combina el reporte determinista del escaner con las traducciones de negocio y
renderiza una plantilla HTML con Jinja2. WeasyPrint convierte ese HTML en PDF.

La funcion no llama al escaner ni al LLM: recibe datos ya producidos por esas
capas, por lo que generar o regenerar el documento no consume red ni tokens.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import logging
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from ai_translator import is_actionable_finding

__all__ = [
    "REMOTE_FETCH_TIMEOUT_SECONDS",
    "FetchedResource",
    "assert_public_host",
    "fetch_pdf_resource",
    "generate_executive_pdf",
    "render_executive_html",
]

logger = logging.getLogger("zonguarn.pdf")

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME = "report_template.html"

_SCORE_GREEN = "#16805b"
_SCORE_AMBER = "#c47b12"
_SCORE_RED = "#b43a3a"
_SCORE_UNKNOWN = "#64748b"
_DEFAULT_BRAND = "Zonguarn"

# Recursos externos del PDF (hoy, solo el logo de marca blanca). Los limites
# acotan cuanto puede retener un servidor hostil al render: DNS y cada fase
# HTTP tienen 3 s, y el cuerpo no puede superar 2 MB.
REMOTE_FETCH_TIMEOUT_SECONDS = 3.0
_MAX_RESOURCE_BYTES = 2 * 1024 * 1024
_MAX_REDIRECTS = 3

# `getaddrinfo` no acepta timeout. Resolver en un pool permite abandonar la
# espera a los 3 s; el hilo bloqueado termina por su cuenta sin frenar el render.
_DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="zonguarn-pdf-dns")


@dataclass(frozen=True)
class FetchedResource:
    """Recurso validado, listo para entregarse a WeasyPrint."""

    url: str
    body: bytes
    mime_type: str


def assert_public_host(
    host: str, port: int, *, timeout: float = REMOTE_FETCH_TIMEOUT_SECONDS
) -> None:
    """Exige que `host` resuelva exclusivamente a direcciones públicas.

    Basta una IP privada, loopback, link-local (metadata de nube) o reservada
    entre las resueltas para rechazar: el atacante controla el DNS y podría
    alternar respuestas.

    Raises:
        ValueError: host vacío, DNS fallido o lento, o alguna IP no pública.
    """
    if not host:
        raise ValueError("La URL no contiene un hostname.")
    future = _DNS_POOL.submit(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    try:
        infos = future.result(timeout=timeout)
    except FutureTimeout:
        future.cancel()
        raise ValueError(f"La resolución DNS de {host} superó {timeout:.0f} s.") from None
    except OSError as exc:
        raise ValueError(f"No se pudo resolver {host}.") from exc

    resolved = {str(info[4][0]).split("%", 1)[0] for info in infos}
    if not resolved:
        raise ValueError(f"{host} no devolvió direcciones.")
    for address in resolved:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError(f"{host} resolvió a una dirección no pública.")


def _fetch_data_image(url: str) -> FetchedResource:
    header, separator, payload = url[len("data:"):].partition(",")
    if not separator:
        raise ValueError("URI data: mal formada.")
    params = [part.strip().lower() for part in header.split(";")]
    mime_type = params[0]
    if not mime_type.startswith("image/"):
        raise ValueError("Solo se permiten URIs data:image/.")

    raw = urllib.parse.unquote_to_bytes(payload)
    if "base64" in params[1:]:
        try:
            body = base64.b64decode(raw, validate=False)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("URI data:image/ con base64 inválido.") from exc
    else:
        body = raw
    if len(body) > _MAX_RESOURCE_BYTES:
        raise ValueError("La imagen embebida excede el tamaño máximo.")
    return FetchedResource(url=url, body=body, mime_type=mime_type)


def _public_transport() -> httpx.BaseTransport:
    # Import diferido: headers_core arrastra el resto del motor de escaneo.
    from headers_core import _PublicOnlyHTTPTransport

    return _PublicOnlyHTTPTransport(verify=True)


def _fetch_remote_image(
    url: str, *, transport: httpx.BaseTransport | None = None
) -> FetchedResource:
    """Descarga una imagen HTTP(S) validando cada salto de redirección.

    La validación previa de DNS rechaza pronto; el transporte público vuelve a
    resolver, valida y fija la IP en la conexión TCP, cerrando el hueco de DNS
    rebinding entre la comprobación y el uso.
    """
    current = url
    for _ in range(_MAX_REDIRECTS + 1):
        target = httpx.URL(current)
        if target.scheme not in ("http", "https"):
            raise ValueError("Solo se permiten redirecciones HTTP(S).")
        if target.userinfo:
            raise ValueError("La URL no puede incluir credenciales.")
        port = target.port or (443 if target.scheme == "https" else 80)
        assert_public_host(target.host, port)

        with httpx.Client(
            transport=transport or _public_transport(),
            timeout=httpx.Timeout(REMOTE_FETCH_TIMEOUT_SECONDS),
            follow_redirects=False,
        ) as client:
            with client.stream(
                "GET",
                target,
                headers={"Accept": "image/*"},
                extensions={"sni_hostname": target.host},
            ) as response:
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        raise ValueError("Redirección sin cabecera Location.")
                    current = str(target.join(location))
                    continue
                if response.status_code != 200:
                    raise ValueError(f"El servidor respondió HTTP {response.status_code}.")
                mime_type = response.headers.get("content-type", "").split(";", 1)[0]
                mime_type = mime_type.strip().lower()
                if not mime_type.startswith("image/"):
                    raise ValueError("El recurso remoto no es una imagen.")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > _MAX_RESOURCE_BYTES:
                        raise ValueError("La imagen remota excede el tamaño máximo.")
                return FetchedResource(url=current, body=bytes(body), mime_type=mime_type)
    raise ValueError("Demasiadas redirecciones.")


def fetch_pdf_resource(
    url: str, *, transport: httpx.BaseTransport | None = None
) -> FetchedResource:
    """Única puerta de red del render PDF.

    Acepta `data:image/` y HTTP(S) hacia IPs públicas. Todo lo demás (file:,
    rutas relativas que WeasyPrint convertiría en file://, ftp:, data: no
    imagen) se rechaza para que el logo de marca blanca no sirva de SSRF ni de
    lectura de archivos locales.
    """
    text = str(url or "").strip()
    lowered = text.lower()
    if lowered.startswith("data:"):
        return _fetch_data_image(text)
    if lowered.startswith(("http://", "https://")):
        return _fetch_remote_image(text, transport=transport)
    scheme = lowered.split(":", 1)[0] if ":" in lowered else "relativo"
    raise ValueError(f"Esquema no permitido en el PDF: {scheme}.")


def _safe_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
    """`url_fetcher` de WeasyPrint respaldado por `fetch_pdf_resource`.

    Un error aquí solo omite el recurso (WeasyPrint lo registra como aviso): un
    logo inaccesible no debe impedir entregar el reporte.
    """
    from weasyprint.urls import URLFetcherResponse

    try:
        resource = fetch_pdf_resource(url)
    except Exception as exc:
        logger.warning("Recurso del PDF rechazado: %s", exc)
        raise
    return URLFetcherResponse(
        url=resource.url,
        body=resource.body,
        headers={"Content-Type": resource.mime_type},
    )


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
    total = data.get("modules_total") or 0
    conclusive = data.get("modules_conclusive") or 0
    try:
        # Misma regla que `orchestrator.coverage_status`, tambien para
        # escaneos guardados antes de que existiera `coverage.status`.
        insufficient = int(total) > 0 and int(conclusive) * 2 <= int(total)
    except (TypeError, ValueError):
        insufficient = False
    return {
        "modules_total": total,
        "modules_conclusive": conclusive,
        "is_complete": bool(data.get("is_complete")),
        "insufficient": insufficient,
    }


_MODULE_LABELS = {
    "ssl_tls": "Certificado SSL/TLS",
    "security_headers": "Headers de seguridad",
    "exposed_ports": "Puertos expuestos",
    "subdomains": "Subdominios",
}


def _finding_code(item: dict[str, Any]) -> str:
    return str(item.get("finding_code") or item.get("code") or "").strip()


def _module_label(name: Any) -> str:
    key = str(name or "").strip()
    return _MODULE_LABELS.get(key, key or "General")


def _split_findings(
    report_data: dict[str, Any], translations_data: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Separa prioridades de accion y notas de contexto.

    La severidad del motor (`report_data['findings']`) manda sobre la que traiga
    la traduccion. Las notas usan el titulo tecnico: no pasan por la IA.
    """
    raw = report_data.get("findings")
    stored = [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []

    actionable_codes: set[str] = set()
    context_codes: set[str] = set()
    notes: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add_note(module: Any, text: Any) -> None:
        entry = (_module_label(module), str(text or "").strip())
        if entry[1] and entry not in seen:
            seen.add(entry)
            notes.append({"module": entry[0], "text": entry[1]})

    for item in stored:
        code = _finding_code(item)
        if is_actionable_finding(code, item.get("severity")):
            actionable_codes.add(code)
        else:
            context_codes.add(code)
            add_note(item.get("module"), item.get("title") or code)

    priorities: list[dict[str, Any]] = []
    for item in translations_data:
        if not isinstance(item, dict):
            priorities.append(item)
            continue
        code = _finding_code(item)
        context_only = code in context_codes and code not in actionable_codes
        if context_only or not is_actionable_finding(code, item.get("severity")):
            if not context_only:
                modules = item.get("modules") or [None]
                add_note(modules[0], item.get("titulo_tecnico") or code)
            continue
        priorities.append(item)
    return priorities, notes


def _module_states(report_data: dict[str, Any]) -> list[dict[str, str]]:
    modules = report_data.get("module_status") or report_data.get("modules")
    if not isinstance(modules, dict):
        return []
    return [
        {
            "module": _module_label(name),
            "state": "medido" if outcome.get("is_conclusive") else "no concluyente",
        }
        for name, outcome in modules.items()
        if isinstance(outcome, dict)
    ]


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
    coverage = _coverage_copy(report_data.get("coverage"))
    if coverage["insufficient"]:
        score = None
    priorities, context_notes = _split_findings(report_data, translations_data)
    brand_name = str(report_data.get("brand_name") or "").strip() or _DEFAULT_BRAND
    template = _template_environment().get_template(TEMPLATE_NAME)
    return template.render(
        domain=domain.strip(),
        score=score,
        color_semaforo=_SCORE_AMBER if coverage["insufficient"] else _score_color(score),
        hallazgos_traducidos=priorities,
        context_notes=context_notes,
        module_states=_module_states(report_data),
        scanned_at=_format_scanned_at(report_data.get("scanned_at")),
        coverage=coverage,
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

    HTML(
        string=rendered_html,
        base_url=str(TEMPLATE_DIR),
        url_fetcher=_safe_url_fetcher,
    ).write_pdf(target=str(output))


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
