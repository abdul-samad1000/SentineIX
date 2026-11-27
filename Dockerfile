# SentinelX Enterprise SOC Platform Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    net-tools \
    procps \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5000

ENV PYTHONPATH=/app
ENV FLASK_APP=sentinelx_app/app.py

CMD ["python3", "sentinelx_app/app.py"]
