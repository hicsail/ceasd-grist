FROM python:3.12-slim
RUN pip install --no-cache-dir "boto3>=1.34,<2"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY sync.py /app/sync.py
# Runs as "nobody": it only needs to read Grist's home database, which is world-readable.
USER 65534:65534
ENTRYPOINT ["python3", "/app/sync.py"]
