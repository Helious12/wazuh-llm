FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --create-home appuser

COPY client.py mcp_server.py wazuh_backend.py ./
USER appuser

# Command riêng của từng service được thiết lập trong compose.yaml.
CMD ["python", "client.py"]
