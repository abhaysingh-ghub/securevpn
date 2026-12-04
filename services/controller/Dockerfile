FROM python:3.13-slim-bookworm
WORKDIR /opt/zerohackvpn-controller
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
USER 10002:10002
ENTRYPOINT ["python", "/opt/zerohackvpn-controller/controller.py"]
