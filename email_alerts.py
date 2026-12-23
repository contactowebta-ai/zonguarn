"""
Zonguarn V1.0 - email_alerts
============================

Alertas por correo de regresiones de seguridad detectadas por el monitoreo
programado (`scripts/run_weekly_monitoring.py`).

El módulo no decide qué es una regresión: recibe una `RegressionAlert` ya
calculada por reglas deterministas y solo la redacta y la envía. Todo el texto
variable (dominio, títulos de hallazgos) se escapa antes de entrar al HTML.

Configuración SMTP por variables de entorno:

    ZONGUARN_SMTP_SERVER    host del servidor (obligatorio)
    ZONGUARN_SMTP_PORT      465 = TLS implícito; cualquier otro = STARTTLS (587 por defecto)
    ZONGUARN_SMTP_USER      usuario de autenticación (obligatorio)
    ZONGUARN_SMTP_PASSWORD  contraseña (obligatoria)
    ZONGUARN_SMTP_FROM      remitente opcional; por defecto, ZONGUARN_SMTP_USER

La conexión siempre va cifrada: si el servidor no ofrece STARTTLS, el envío
falla antes de mandar la contraseña.
"""

from __future__ import annotations

import html
import os
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Mapping

__all__ = [
    "AlertFinding",
    "EmailConfigError",
    "RegressionAlert",
    "SmtpSettings",
    "build_alert_message",
    "render_alert_html",
    "render_alert_text",
    "send_alert",
]

ENV_SERVER = "ZONGUARN_SMTP_SERVER"
ENV_PORT = "ZONGUARN_SMTP_PORT"
ENV_USER = "ZONGUARN_SMTP_USER"
ENV_PASSWORD = "ZONGUARN_SMTP_PASSWORD"
ENV_FROM = "ZONGUARN_SMTP_FROM"

DEFAULT_SMTP_PORT = 587
IMPLICIT_TLS_PORT = 465
SMTP_TIMEOUT_SECONDS = 15.0

_SEVERITY_LABEL = {"critical": "CRÍTICO", "high": "ALTO"}
_SEVERITY_COLOR = {"critical": "#b43a3a", "high": "#c05621"}


class EmailConfigError(RuntimeError):
    """Falta o es inválida la configuración SMTP."""


@dataclass(frozen=True)
class SmtpSettings:
    server: str
    port: int
    user: str
    password: str = field(repr=False)
    sender: str

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "SmtpSettings":
        source = os.environ if env is None else env
        server = str(source.get(ENV_SERVER, "")).strip()
        user = str(source.get(ENV_USER, "")).strip()
        password = str(source.get(ENV_PASSWORD, ""))
        missing = [
            name
            for name, value in ((ENV_SERVER, server), (ENV_USER, user), (ENV_PASSWORD, password))
            if not value
        ]
        if missing:
            raise EmailConfigError("Faltan variables SMTP: " + ", ".join(missing))

        raw_port = str(source.get(ENV_PORT, "")).strip() or str(DEFAULT_SMTP_PORT)
        try:
            port = int(raw_port)
        except ValueError:
            raise EmailConfigError(f"{ENV_PORT} no es un entero: {raw_port!r}") from None
        if not 0 < port < 65536:
            raise EmailConfigError(f"{ENV_PORT} fuera de rango: {port}")

        sender = str(source.get(ENV_FROM, "")).strip() or user
        return cls(server=server, port=port, user=user, password=password, sender=sender)


@dataclass(frozen=True)
class AlertFinding:
    code: str
    severity: str
    title: str
    module: str = ""


@dataclass(frozen=True)
class RegressionAlert:
    """Regresión confirmada entre dos escaneos de un dominio."""

    domain: str
    previous_score: int | None
    current_score: int | None
    score_dropped: bool
    new_findings: tuple[AlertFinding, ...] = ()
    previous_scanned_at: str = ""
    current_scanned_at: str = ""

    @property
    def score_delta(self) -> int | None:
        if self.previous_score is None or self.current_score is None:
            return None
        return self.current_score - self.previous_score


def _score_text(score: int | None) -> str:
    return "—" if score is None else str(score)


def _delta_text(delta: int | None) -> str:
    if delta is None:
        return "sin comparación"
    if delta == 0:
        return "sin cambios"
    sign = "+" if delta > 0 else "−"
    unidad = "punto" if abs(delta) == 1 else "puntos"
    return f"{sign}{abs(delta)} {unidad}"


def _subject(alert: RegressionAlert) -> str:
    domain = alert.domain.replace("\r", "").replace("\n", "")
    return f"[Zonguarn] Regresión de seguridad en {domain}"


def render_alert_text(alert: RegressionAlert) -> str:
    """Versión en texto plano, para clientes que no muestran HTML."""
    lines = [
        f"Regresión de seguridad detectada en {alert.domain}",
        "",
        f"Security Score: {_score_text(alert.previous_score)} -> "
        f"{_score_text(alert.current_score)} ({_delta_text(alert.score_delta)})",
    ]
    if alert.new_findings:
        lines += ["", "Nuevos hallazgos críticos/altos:"]
        lines += [
            f"  - [{_SEVERITY_LABEL.get(item.severity, item.severity.upper())}] "
            f"{item.title} ({item.code})"
            for item in alert.new_findings
        ]
    lines += [
        "",
        "Revise el detalle y los pasos de remediación en su panel de Zonguarn.",
    ]
    return "\n".join(lines)


def render_alert_html(alert: RegressionAlert) -> str:
    """Cuerpo HTML con estilos en línea (los clientes de correo ignoran <style>)."""
    esc = html.escape
    delta = alert.score_delta
    delta_color = "#b43a3a" if delta is not None and delta < 0 else "#475569"

    if alert.new_findings:
        items = "".join(
            '<li style="margin:0 0 8px;">'
            f'<span style="font:600 11px monospace;color:{_SEVERITY_COLOR.get(item.severity, "#475569")};">'
            f"{esc(_SEVERITY_LABEL.get(item.severity, item.severity.upper()))}</span> "
            f'<span style="color:#0f172a;">{esc(item.title)}</span> '
            f'<span style="font:11px monospace;color:#94a3b8;">{esc(item.code)}</span>'
            "</li>"
            for item in alert.new_findings
        )
        findings_block = (
            '<p style="margin:24px 0 8px;font-weight:600;color:#0f172a;">'
            "Nuevos hallazgos críticos/altos</p>"
            f'<ul style="margin:0;padding-left:20px;font-size:14px;line-height:1.5;">{items}</ul>'
        )
    else:
        findings_block = (
            '<p style="margin:24px 0 0;color:#475569;font-size:14px;">'
            "No aparecieron hallazgos críticos o altos nuevos.</p>"
        )

    return (
        "<!DOCTYPE html>"
        '<html lang="es"><body style="margin:0;padding:24px;background:#f8fafc;'
        'font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;">'
        '<div style="max-width:560px;margin:0 auto;background:#ffffff;'
        'border:1px solid #e2e8f0;border-radius:12px;padding:32px;">'
        '<p style="margin:0;font:11px monospace;letter-spacing:.16em;'
        'text-transform:uppercase;color:#94a3b8;">Zonguarn · Monitoreo semanal</p>'
        '<h1 style="margin:12px 0 4px;font-size:20px;color:#0f172a;">'
        "Regresión de seguridad detectada</h1>"
        f'<p style="margin:0;font:14px monospace;color:#475569;">{esc(alert.domain)}</p>'
        '<table role="presentation" style="margin-top:24px;border-collapse:collapse;"><tr>'
        '<td style="padding-right:24px;">'
        '<p style="margin:0;font:11px monospace;color:#94a3b8;">ANTERIOR</p>'
        f'<p style="margin:4px 0 0;font-size:28px;font-weight:800;color:#0f172a;">'
        f"{esc(_score_text(alert.previous_score))}</p></td>"
        '<td style="padding-right:24px;">'
        '<p style="margin:0;font:11px monospace;color:#94a3b8;">ACTUAL</p>'
        f'<p style="margin:4px 0 0;font-size:28px;font-weight:800;color:#0f172a;">'
        f"{esc(_score_text(alert.current_score))}</p></td>"
        '<td><p style="margin:0;font:11px monospace;color:#94a3b8;">VARIACIÓN</p>'
        f'<p style="margin:4px 0 0;font-size:16px;font-weight:700;color:{delta_color};">'
        f"{esc(_delta_text(delta))}</p></td>"
        "</tr></table>"
        f"{findings_block}"
        '<p style="margin:32px 0 0;font-size:13px;color:#64748b;">'
        "Revise el detalle y los pasos de remediación en su panel de Zonguarn.</p>"
        "</div></body></html>"
    )


def build_alert_message(alert: RegressionAlert, *, recipient: str, sender: str) -> EmailMessage:
    """Mensaje multipart (texto + HTML). El policy por defecto rechaza saltos
    de línea en cabeceras, lo que bloquea la inyección de cabeceras."""
    message = EmailMessage()
    message["Subject"] = _subject(alert)
    message["From"] = sender
    message["To"] = recipient
    message.set_content(render_alert_text(alert))
    message.add_alternative(render_alert_html(alert), subtype="html")
    return message


def send_alert(
    alert: RegressionAlert,
    recipient: str,
    *,
    settings: SmtpSettings | None = None,
) -> None:
    """Envía la alerta a `recipient`.

    Raises:
        EmailConfigError: configuración SMTP ausente o inválida.
        ValueError: destinatario vacío o mal formado.
        smtplib.SMTPException, OSError: fallo de red o del servidor.
    """
    target = str(recipient or "").strip()
    if "@" not in target or any(ch in target for ch in "\r\n"):
        raise ValueError("Destinatario de alerta inválido.")
    config = settings or SmtpSettings.from_env()
    message = build_alert_message(alert, recipient=target, sender=config.sender)
    context = ssl.create_default_context()

    if config.port == IMPLICIT_TLS_PORT:
        with smtplib.SMTP_SSL(
            config.server, config.port, timeout=SMTP_TIMEOUT_SECONDS, context=context
        ) as client:
            client.login(config.user, config.password)
            client.send_message(message)
        return

    with smtplib.SMTP(config.server, config.port, timeout=SMTP_TIMEOUT_SECONDS) as client:
        client.ehlo()
        client.starttls(context=context)
        client.ehlo()
        client.login(config.user, config.password)
        client.send_message(message)
