FROM python:3.12-slim

# Nmap, tcpdump y libpcap son dependencias del sistema (no de pip) que
# necesitan scanner.py, capture.py, live_capture.py y flow_monitor.py.
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    tcpdump \
    iputils-ping \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV FLASK_ENV=production
ENV PYTHONUNBUFFERED=1

EXPOSE 5000

# -w 1: ver la nota en app.py sobre por qué un solo worker.
# El contenedor necesita correr con --cap-add=NET_RAW --cap-add=NET_ADMIN
# (o --privileged) para que nmap/tcpdump/scapy puedan capturar tráfico --
# ver docker-compose.yml y el README para el comando completo.
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:5000", "--timeout", "120", "app:app"]
