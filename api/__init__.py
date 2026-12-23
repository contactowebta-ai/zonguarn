"""Routers HTTP del Bloque C (remediación IA, webhooks de Stripe y CRM).

Cada módulo expone un `router` de FastAPI que `main.py` incluye. Ninguno
importa `main`: comparten autenticación a través de `api.deps`.
"""
