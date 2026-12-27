FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Dependencias nativas de WeasyPrint. --no-install-recommends evita arrastrar
# paquetes de escritorio que una API sin interfaz grafica no necesita.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        libcairo2 \
        libffi-dev \
        libgdk-pixbuf-2.0-0 \
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Esta capa cambia solo cuando cambian las dependencias y permite reutilizar el
# cache de Docker durante las iteraciones normales de codigo.
COPY requirements.txt .
RUN python -m pip install --upgrade pip \
    && python -m pip install --requirement requirements.txt

# La API no necesita privilegios de root para escuchar en el puerto 8000.
RUN addgroup --system zonguarn \
    && adduser --system --ingroup zonguarn --no-create-home zonguarn

COPY --chown=zonguarn:zonguarn . .

USER zonguarn

EXPOSE 8000

# Detras del proxy de Render, la IP del visitante llega en X-Forwarded-For. Sin
# estos flags el rate limit de /scan contaria a todos como una sola IP.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
