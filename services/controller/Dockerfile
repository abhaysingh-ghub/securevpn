FROM python:3.13-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/zerohackvpn-controller
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
USER 10002:10002
RUN wg genkey | wg pubkey > /dev/null
ENTRYPOINT ["python", "/opt/zerohackvpn-controller/controller.py"]
