"""
Pruebas del modulo scanner_core.

Se dividen en dos grupos:

- `TestNormalizeDomain` y `TestHostnameMatching` son unitarias y deterministas:
  no tocan la red y deben pasar siempre.
- `TestNetworkBehaviour` valida el manejo de errores y timeouts contra la red
  real. Se omiten con `-k "not Network"` en entornos aislados.

Ejecutar:  python -m unittest test_scanner_core -v
"""

from __future__ import annotations

import socket
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from scanner_core import (
    CertificateInfo,
    FindingCode,
    ScanStatus,
    Severity,
    SSLScanConfig,
    _evaluate_certificate_rules,
    _hostname_matches,
    normalize_domain,
    scan_ssl_certificate,
    scan_ssl_certificate_batch,
)


class TestNormalizeDomain(unittest.TestCase):
    def test_acepta_lo_que_un_usuario_realmente_escribe(self):
        casos = {
            "ejemplo.com": ("ejemplo.com", None),
            "  Ejemplo.COM  ": ("ejemplo.com", None),
            "https://ejemplo.com": ("ejemplo.com", None),
            "http://ejemplo.com/ruta?x=1": ("ejemplo.com", None),
            "https://www.ejemplo.com/a/b/": ("www.ejemplo.com", None),
            "ejemplo.com:8443": ("ejemplo.com", 8443),
            "https://ejemplo.com:8443/x": ("ejemplo.com", 8443),
            "ejemplo.com.": ("ejemplo.com", None),
        }
        for entrada, esperado in casos.items():
            with self.subTest(entrada=entrada):
                self.assertEqual(normalize_domain(entrada), esperado)

    def test_convierte_dominios_internacionales_a_punycode(self):
        host, _ = normalize_domain("https://mipyme-españa.com")
        self.assertEqual(host, "xn--mipyme-espaa-khb.com")
        self.assertTrue(host.isascii())

    def test_rechaza_entradas_inutilizables(self):
        for entrada in ("", "   ", "https://", "://"):
            with self.subTest(entrada=entrada):
                with self.assertRaises(ValueError):
                    normalize_domain(entrada)


class TestHostnameMatching(unittest.TestCase):
    def test_coincidencia_exacta(self):
        self.assertTrue(_hostname_matches("ejemplo.com", "ejemplo.com"))
        self.assertTrue(_hostname_matches("EJEMPLO.com", "ejemplo.COM"))
        self.assertFalse(_hostname_matches("otro.com", "ejemplo.com"))

    def test_wildcard_cubre_una_sola_etiqueta(self):
        self.assertTrue(_hostname_matches("www.ejemplo.com", "*.ejemplo.com"))
        self.assertFalse(_hostname_matches("a.b.ejemplo.com", "*.ejemplo.com"))
        self.assertFalse(_hostname_matches("ejemplo.com", "*.ejemplo.com"))

    def test_wildcard_no_puede_cubrir_un_tld(self):
        self.assertFalse(_hostname_matches("ejemplo.com", "*.com"))

    def test_wildcard_parcial(self):
        self.assertTrue(_hostname_matches("www1.ejemplo.com", "www*.ejemplo.com"))
        self.assertFalse(_hostname_matches("api.ejemplo.com", "www*.ejemplo.com"))


def _cert(**overrides) -> CertificateInfo:
    """Certificado sintetico sano; los tests sobreescriben solo lo que evaluan."""
    now = datetime.now(timezone.utc)
    base = dict(
        subject_common_name="ejemplo.com",
        subject="CN=ejemplo.com",
        issuer_common_name="CA Confiable",
        issuer="CN=CA Confiable",
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=200),
        days_to_expiry=200,
        is_expired=False,
        is_not_yet_valid=False,
        lifetime_days=210,
        subject_alt_names=["ejemplo.com", "www.ejemplo.com"],
        signature_algorithm="sha256",
        public_key_algorithm="RSA",
        public_key_bits=2048,
        is_self_signed=False,
    )
    base.update(overrides)
    return CertificateInfo(**base)


class TestReglasDeterministas(unittest.TestCase):
    """Las reglas son funciones puras: se validan sin red."""

    def _codigos(self, cert, domain="ejemplo.com", protocol="TLSv1.3"):
        findings = _evaluate_certificate_rules(
            domain=domain, cert_info=cert, tls_protocol=protocol, config=SSLScanConfig()
        )
        return {f.code for f in findings}

    def test_certificado_sano_no_genera_hallazgos(self):
        self.assertEqual(self._codigos(_cert()), set())

    def test_expirado(self):
        cert = _cert(is_expired=True, days_to_expiry=-5)
        self.assertIn(FindingCode.CERT_EXPIRED, self._codigos(cert))

    def test_aun_no_valido(self):
        cert = _cert(is_not_yet_valid=True)
        self.assertIn(FindingCode.CERT_NOT_YET_VALID, self._codigos(cert))

    def test_severidad_escalonada_por_proximidad_de_expiracion(self):
        esperado = {
            3: Severity.CRITICAL,
            12: Severity.HIGH,
            25: Severity.MEDIUM,
        }
        for dias, severidad in esperado.items():
            with self.subTest(dias=dias):
                findings = _evaluate_certificate_rules(
                    domain="ejemplo.com",
                    cert_info=_cert(days_to_expiry=dias),
                    tls_protocol="TLSv1.3",
                    config=SSLScanConfig(),
                )
                proximos = [
                    f for f in findings if f.code == FindingCode.CERT_EXPIRING_SOON
                ]
                self.assertEqual(len(proximos), 1)
                self.assertEqual(proximos[0].severity, severidad)

    def test_no_alerta_por_expiracion_fuera_del_umbral(self):
        self.assertNotIn(
            FindingCode.CERT_EXPIRING_SOON, self._codigos(_cert(days_to_expiry=45))
        )

    def test_hostname_mismatch(self):
        self.assertIn(
            FindingCode.CERT_HOSTNAME_MISMATCH,
            self._codigos(_cert(), domain="otrodominio.com"),
        )

    def test_wildcard_valido_no_genera_mismatch(self):
        cert = _cert(subject_alt_names=["*.ejemplo.com"])
        self.assertNotIn(
            FindingCode.CERT_HOSTNAME_MISMATCH,
            self._codigos(cert, domain="www.ejemplo.com"),
        )

    def test_autofirmado(self):
        self.assertIn(
            FindingCode.CERT_SELF_SIGNED, self._codigos(_cert(is_self_signed=True))
        )

    def test_firma_debil(self):
        for algoritmo in ("sha1", "md5"):
            with self.subTest(algoritmo=algoritmo):
                self.assertIn(
                    FindingCode.CERT_WEAK_SIGNATURE,
                    self._codigos(_cert(signature_algorithm=algoritmo)),
                )

    def test_clave_rsa_insuficiente(self):
        self.assertIn(
            FindingCode.CERT_WEAK_KEY, self._codigos(_cert(public_key_bits=1024))
        )

    def test_clave_ec_de_256_bits_es_aceptable(self):
        cert = _cert(public_key_algorithm="EC (secp256r1)", public_key_bits=256)
        self.assertNotIn(FindingCode.CERT_WEAK_KEY, self._codigos(cert))

    def test_vigencia_excesiva(self):
        self.assertIn(
            FindingCode.CERT_LONG_LIFETIME, self._codigos(_cert(lifetime_days=730))
        )

    def test_protocolo_obsoleto(self):
        self.assertIn(
            FindingCode.PROTOCOL_DEPRECATED,
            self._codigos(_cert(), protocol="TLSv1"),
        )

    def test_las_reglas_son_reproducibles(self):
        cert = _cert(is_expired=True, is_self_signed=True, public_key_bits=1024)
        primera = self._codigos(cert)
        for _ in range(5):
            self.assertEqual(self._codigos(cert), primera)


class TestNetworkBehaviour(unittest.TestCase):
    """Comportamiento frente a la red real. Requiere salida a internet."""

    def test_dominio_valido(self):
        result = scan_ssl_certificate("google.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertTrue(result.is_valid)
        self.assertTrue(result.is_conclusive)
        self.assertIsNotNone(result.certificate)
        self.assertIsNotNone(result.certificate.not_after)
        self.assertGreater(result.certificate.days_to_expiry, 0)
        # not_after debe llegar siempre con tzinfo para poder compararlo.
        self.assertIsNotNone(result.certificate.not_after.tzinfo)

    def test_certificado_expirado_se_lee_pese_a_no_validar(self):
        result = scan_ssl_certificate("expired.badssl.com")
        self.assertEqual(result.status, ScanStatus.COMPLETED)
        self.assertFalse(result.is_valid)
        # El valor central: aun rechazado, tenemos la fecha de expiracion.
        self.assertIsNotNone(result.certificate.not_after)
        self.assertLess(result.certificate.days_to_expiry, 0)
        codigos = {f.code for f in result.findings}
        self.assertIn(FindingCode.CERT_EXPIRED, codigos)

    def test_dns_inexistente_no_lanza_excepcion(self):
        result = scan_ssl_certificate("dominio-que-no-existe-zz9871234.com")
        self.assertEqual(result.status, ScanStatus.DNS_ERROR)
        self.assertFalse(result.is_conclusive)
        self.assertIsNotNone(result.error_detail)

    def test_rechaza_ip_privada_antes_de_conectar(self):
        dns_private = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=dns_private):
            with mock.patch.object(socket, "create_connection") as connector:
                result = scan_ssl_certificate("interno.ejemplo", port=443)

        connector.assert_not_called()
        self.assertEqual(result.status, ScanStatus.UNEXPECTED_ERROR)
        self.assertFalse(result.is_conclusive)

    def test_puerto_sin_tls_no_bloquea(self):
        # Puerto 80: TCP abre pero no hay TLS. Debe fallar el handshake, no colgarse.
        result = scan_ssl_certificate("example.com", port=80)
        self.assertIn(result.status, (ScanStatus.TLS_ERROR, ScanStatus.TIMEOUT))
        self.assertFalse(result.is_valid)

    def test_respeta_el_presupuesto_de_tiempo(self):
        # 10.255.255.1 es no enrutable: los paquetes se descartan en silencio,
        # que es el peor caso para un timeout (ni RST ni respuesta).
        config = SSLScanConfig(total_timeout=3.0, connect_timeout=2.0)
        inicio = time.monotonic()
        result = scan_ssl_certificate("10.255.255.1", config=config)
        transcurrido = time.monotonic() - inicio

        self.assertFalse(result.is_conclusive)
        # Margen generoso sobre el presupuesto para absorber jitter del runner.
        self.assertLess(transcurrido, config.total_timeout + 2.0)

    def test_el_lote_preserva_el_orden_y_aisla_los_fallos(self):
        dominios = ["google.com", "dominio-que-no-existe-zz9871234.com", "cloudflare.com"]
        results = scan_ssl_certificate_batch(dominios, max_workers=3)

        self.assertEqual([r.domain for r in results], dominios)
        self.assertEqual(results[1].status, ScanStatus.DNS_ERROR)
        # Un fallo en medio no contamina a los vecinos.
        self.assertTrue(results[0].is_valid)
        self.assertTrue(results[2].is_valid)

    def test_el_resultado_es_serializable(self):
        import json

        result = scan_ssl_certificate("google.com")
        payload = json.loads(result.to_json())
        self.assertEqual(payload["module"], "ssl_tls")
        self.assertEqual(payload["domain"], "google.com")
        # Si la red falla, `certificate` serializa como None: fallar aqui con un
        # mensaje claro en lugar de un TypeError al indexar.
        self.assertIsNotNone(
            payload["certificate"],
            f"Sin certificado (status={payload['status']}): {payload['error_detail']}",
        )
        self.assertIsInstance(payload["certificate"]["not_after"], str)

    def test_propaga_el_contexto_multi_tenant(self):
        result = scan_ssl_certificate(
            "google.com", tenant_id="agencia-01", domain_id="d-42", scan_id="s-99"
        )
        self.assertEqual(result.tenant_id, "agencia-01")
        self.assertEqual(result.domain_id, "d-42")
        self.assertEqual(result.scan_id, "s-99")


if __name__ == "__main__":
    unittest.main(verbosity=2)
