# Auditor de Red

> Proyecto de portafolio de seguridad defensiva. Panel web en Python y Flask para observar una red de laboratorio autorizada, investigar alertas y exportar evidencias.

## Resumen técnico

| Área | Implementación |
| --- | --- |
| Inventario | Descubrimiento de dispositivos y registro histórico en SQLite |
| Monitoreo | Metadatos DNS y de flujos, con captura selectiva por dispositivo |
| Detección | Reglas heurísticas para señalar actividad que requiere investigación |
| Trazabilidad | Registro de acciones y exportación de reportes PDF y CSV |
| Calidad | Pruebas con pytest y flujo de GitHub Actions |

## Arquitectura general

```mermaid
flowchart TD
    U["Analista autorizado"] --> W["Panel Flask"]
    W --> D["SQLite y reportes"]
    W --> M["Módulos de monitoreo"]
    M --> N["Red de laboratorio"]
    M --> D
```

## Recorrido recomendado

1. Revisa las capacidades y límites del proyecto.
2. Consulta la sección de instalación para preparar un entorno autorizado.
3. Revisa las pruebas automatizadas y la auditoría de seguridad.
4. Consulta las instrucciones de despliegue antes de exponer el panel.


Herramienta de monitoreo y detección de red al estilo de un SOC ligero:
combina piezas del enfoque de varias herramientas conocidas (inventario
tipo Fing, DNS tipo Pi-hole, NetFlow tipo ntopng/GlassWire, capturas e
IDS tipo Security Onion/Wireshark) en un solo dashboard web, con login,
lista para desplegarse en la red interna de un equipo o empresa —
no solo en tu propia Mac/Windows.

## Capacidades

- **Login obligatorio en producción** — dashboard protegido con usuario y
  contraseña (hash, nunca texto plano); la app se niega a arrancar en
  modo producción si no hay contraseña configurada.
- **Inventario de dispositivos** — descubre equipos activos (Nmap + tabla
  ARP como respaldo) y guarda historial por MAC. *(estilo Fing)*
- **Alertas de dispositivos nuevos** — con notificación opcional a Telegram.
- **Visibilidad DNS de toda la red** — qué dominio consulta cada IP, en
  tiempo real (metadatos, no contenido). *(estilo Pi-hole)*
- **NetFlow / tráfico por dispositivo** — quién habla con quién, cuántos
  datos mueve cada equipo, desglose por protocolo, y el dominio (SNI) de
  cada conexión HTTPS sin descifrar nada. *(estilo ntopng / GlassWire)*
- **Detección de amenazas** — heurísticas sobre los metadatos ya
  recolectados: escaneo de puertos, beaconing (patrones de C2), volumen
  de datos inusual, y coincidencia con listas de bloqueo. *(estilo
  Security Onion / Suricata, simplificado)*
- **Captura de paquetes por dispositivo** — inicia/detiene una captura
  tcpdump filtrada a un solo equipo, genera un `.pcap` descargable y
  abrible directamente en Wireshark.
- **Wireshark en vivo (live capture)** — conecta Wireshark en tiempo real
  al tráfico de un dispositivo específico, sin archivo intermedio, vía
  una tubería del sistema (FIFO). *(estilo remote capture de Wireshark)*
- **Log de auditoría** — registra qué acción se hizo, con qué detalle, desde
  qué IP y cuándo (escaneos, capturas, descargas de reportes, intentos de
  login) — trazabilidad aunque la cuenta admin se comparta entre el equipo.
- **Dockerizada** — se levanta en cualquier servidor con `docker compose up`.
- **Reportes descargables** — PDF ejecutivo (resumen + inventario +
  amenazas + alertas + tráfico) y exportes CSV por dataset, listos para
  compartir con el equipo o guardar como evidencia.

## Cómo se compara con las herramientas en las que se inspira

| Herramienta real   | Qué aporta a este proyecto                          | Alcance aquí |
|---------------------|------------------------------------------------------|--------------|
| Fing                | Inventario + alertas de dispositivo nuevo             | Implementado |
| Pi-hole             | Visibilidad de consultas DNS por dispositivo           | Implementado |
| ntopng / GlassWire  | NetFlow: volumen, protocolos, top talkers, dominios     | Implementado (simplificado) |
| Wireshark           | Captura profunda por dispositivo, en vivo o a archivo    | Implementado |
| Security Onion / Suricata | IDS: firmas + heurísticas de comportamiento         | Heurísticas básicas; sin motor de firmas completo |
| Arkime              | Indexado y búsqueda histórica a gran escala de capturas   | No implementado (fuera de alcance de un proyecto de portafolio) |

No sustituye una suite empresarial completa (eso requiere ingeniería de
detección, feeds de threat intel mantenidos, y HA/escalado que van más
allá de un proyecto individual) — pero cubre, con código propio y
auditable, el mismo flujo de trabajo básico que un analista junior usaría
día a día: inventario → visibilidad → detección → investigación profunda.

## ⚠️ Uso ético

Esta herramienta está diseñada para auditar **redes de las que el usuario
es dueño o administrador** (por ejemplo, tu propia red doméstica, o una
red corporativa donde trabajas en el equipo de seguridad con autorización).
Úsala únicamente en redes que te pertenecen o para las que tienes
autorización explícita. Escanear redes ajenas sin permiso puede ser
ilegal según la legislación de tu país.

La herramienta detecta la **presencia** de dispositivos en la red
(IP, MAC, fabricante), **metadatos DNS** (qué dominio consulta cada IP),
y **metadatos de flujo** (volumen, protocolo, dominio SNI de cada
conexión) — nunca lee ni descifra el contenido de las comunicaciones de
nadie. Todo esto se recolecta de forma continua y para toda la red,
porque son metadatos de red, igual que ve cualquier router, firewall o
proveedor de internet por diseño.

La **captura de paquetes** (.pcap y en vivo) es la única función que ve
contenido de tráfico, y por diseño está limitada a **un dispositivo a la
vez**, elegido explícitamente desde el dashboard cada vez que se activa
— nunca captura de forma pasiva o automática el tráfico de todos los
dispositivos. Cada sesión (archivo o en vivo) queda registrada con hora
de inicio (y fin, cuando aplica) para dejar rastro auditable de cuándo y
sobre qué equipo se usó.

## ✅ Tests automatizados

```bash
pip install -r requirements-dev.txt
pytest
```

94 tests, corren en unos segundos, cubren:
- `validators.py` — todos los payloads de inyección de la auditoría de
  seguridad (contra nmap, contra rutas de archivo), más los casos
  legítimos que deben seguir funcionando.
- `auth.py` — verificación de credenciales y rate limiting (bloqueo tras
  5 intentos, por IP, con desbloqueo).
- `scanner.py` — parseo de la salida real de Nmap y la lógica de
  detección de dispositivo nuevo (sin duplicar alertas).
- `flow_monitor.py` — el parser de SNI (con ClientHello TLS construidos
  byte a byte) y las consultas de NetFlow.
- `threat_intel.py` — las 4 heurísticas de detección, cada una con su
  caso de control de tráfico normal que NO debe generar alerta.
- `reports.py` — generación de PDF/CSV con base de datos vacía y con
  datos reales (verificando que el contenido del PDF sea correcto).
- `app.py` — extremo a extremo contra Flask: los mismos payloads
  maliciosos de la auditoría rechazados con 400, y el flujo completo de
  login/logout/rate-limit en modo producción.

Corre automáticamente en cada push/PR vía GitHub Actions
(`.github/workflows/tests.yml`).

## 🔒 Auditoría de seguridad realizada

Antes de considerar esto listo para un despliegue real, se corrió una
auditoría de código y se corrigieron los siguientes hallazgos (todos
probados con payloads reales, no solo revisados a ojo):

| Severidad | Hallazgo | Corrección |
|-----------|----------|------------|
| 🔴 Crítico | `network` (POST /api/scan) llegaba sin validar hasta `sudo nmap`, permitiendo inyección de flags como `--script` (ejecución de código vía NSE, como root) | `validators.py` valida IP/CIDR antes de tocar el subprocess; aplicado en el endpoint y de nuevo dentro de `scanner.py` |
| 🟠 Alto | `ip` en captura/live-capture no se validaba; `.replace(".", "-")` no sanitiza `/` ni `..` → path traversal en el nombre del archivo/FIFO | Validación de IP real (`ipaddress` de Python) antes de construir cualquier ruta |
| 🟠 Alto | XSS almacenado: dominios DNS, mensajes de alerta y detalles de amenazas se insertaban con `innerHTML` sin escapar — cualquier dispositivo de la red podía inyectar HTML/JS vía una consulta DNS maliciosa | Función `esc()` en el dashboard, aplicada en todas las funciones `render*()` |
| 🟡 Medio | Sin límite de intentos en `/login` | Bloqueo de 5 intentos fallidos por IP durante 5 minutos |
| 🟡 Medio | `HOST=0.0.0.0` + debugger de Werkzeug activo en modo development | Default cambiado a `127.0.0.1`; hay que exponerlo a la LAN explícitamente |
| 🟢 Bajo | Cookies de sesión sin flags explícitos | `HttpOnly`, `SameSite=Lax`, `Secure` configurable por entorno |
| 🟢 Bajo | `nmap` ausente mataba el proceso completo (`sys.exit()` dentro de un request) | Ahora devuelve error controlado, no tumba el servidor |

Esto no reemplaza una auditoría profesional externa (pentest, SAST/DAST
automatizado, revisión por un segundo ingeniero) antes de un despliegue
en producción real — es la limpieza que un ingeniero haría en una
primera pasada de code review propio.

## 🚀 Despliegue en producción (para un equipo/empresa)

### Dónde debe vivir esta herramienta — y dónde NO

**Despliégala en la red interna de la empresa (LAN, VPN, o una VLAN de
gestión), nunca expuesta directamente a internet público.** Esta
herramienta puede escanear redes y capturar tráfico con privilegios
elevados — exactamente el motivo por el que es valiosa para un SOC, y
exactamente el motivo por el que, si se compromete estando expuesta al
público, se convierte en una herramienta lista para atacar la red donde
vive. Ningún sensor de Security Onion, Zeek o Suricata real se expone
al público — corren en la red interna, con acceso restringido por
firewall/VPN. Sigue el mismo patrón aquí.

### 1. Configura las variables de entorno

```bash
cp .env.example .env
```

Edita `.env` y completa, como mínimo:

```bash
FLASK_ENV=production
FLASK_SECRET_KEY=<genera una cadena aleatoria larga>
AUTH_PASSWORD_HASH=<hash de tu contraseña, ver abajo>
```

Genera el hash de la contraseña (nunca se guarda en texto plano):

```bash
python3 -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('tu_contraseña'))"
```

### 2. Despliegue con Docker (recomendado — "cualquier empresa" lo levanta igual)

```bash
docker compose up -d --build
```

Esto construye la imagen (incluye Nmap y tcpdump), levanta el contenedor
con Gunicorn como servidor de producción, y deja el dashboard escuchando
en el puerto 5000 de la máquina host.

> El contenedor corre con `network_mode: host` y capabilities
> `NET_RAW`/`NET_ADMIN` — es lo que necesita para poder escanear y
> capturar tráfico de la LAN real, no de una red virtual de Docker
> aislada. Revisa `docker-compose.yml` y ajusta según la política de
> seguridad de tu organización.

### 3. Despliegue sin Docker (Gunicorn directo)

```bash
source venv/bin/activate
pip install -r requirements.txt
export $(cat .env | xargs)   # carga las variables del .env
sudo gunicorn -w 1 -b 0.0.0.0:5000 --timeout 120 app:app
```

### 4. Pon HTTPS delante (obligatorio para producción real)

Gunicorn no maneja TLS por sí mismo — pon un proxy reverso delante,
por ejemplo con [Caddy](https://caddyserver.com/) (el más simple, TLS
automático):

```
# Caddyfile
auditor.tuempresa.internal {
    reverse_proxy localhost:5000
}
```

O con nginx + certificado interno/Let's Encrypt si el dominio es
resoluble. El punto clave: **el tráfico entre el analista y el
dashboard debe ir cifrado**, especialmente porque ahí viaja la sesión
de login.

### 5. Restringe el acceso a nivel de red

Aunque ya hay login, agrega una capa más — es defensa en profundidad,
no redundancia inútil:
- Firewall que solo permita el puerto 5000 (o 443 si usas el proxy)
  desde la VPN corporativa o la VLAN de gestión.
- Si tu empresa ya tiene SSO/IdP, considera poner el proxy reverso
  detrás de él (oauth2-proxy, Authelia) en vez de solo el login propio
  de la app, para centralizar autenticación.

### Nota sobre escalar más allá de una sola instancia

Varios módulos (`flow_monitor.py`, `dns_logger.py`, `capture.py`,
`live_capture.py`) mantienen estado de sesiones activas en memoria del
proceso. Por eso Gunicorn corre con `-w 1` (un solo worker) — con más
de un worker, cada uno vería un estado distinto y el dashboard se vería
inconsistente entre requests. Para escalar horizontalmente de verdad
(varios workers o varias instancias), ese estado tendría que moverse a
algo compartido (Redis, o directamente la tabla SQLite con locking
apropiado) — es la mejora arquitectónica más importante si esta
herramienta creciera más allá de un solo servidor.

## Cómo funciona

- `config.py` — configuración centralizada por variables de entorno
  (patrón 12-factor: nada de secretos hardcodeados).
- `auth.py` — login de un solo usuario admin (Flask-Login), contraseña
  guardada como hash, nunca en texto plano.
- `validators.py` — valida cualquier IP/rango de red/interfaz antes de
  que llegue a un subprocess o a una ruta de archivo (ver auditoría de
  seguridad más abajo).
- `audit.py` — log de auditoría: qué acción, qué detalle, desde qué IP,
  cuándo.
- `reports.py` — genera el reporte PDF ejecutivo (reportlab) y los
  exportes CSV por dataset, a partir de los mismos datos que ya muestra
  el dashboard.
- `scanner.py` — motor de escaneo: combina `nmap -sn` (detección + fabricante)
  con la tabla ARP del sistema (respaldo para dispositivos que no responden
  al ping, como celulares con pantalla bloqueada). Guarda cada dispositivo
  por MAC en SQLite y genera una alerta la primera vez que ve una MAC nueva.
- `monitor.py` — corre el escaneo en un bucle, cada N segundos, para
  monitoreo continuo en segundo plano, con notificación a Telegram.
- `dns_logger.py` — sniff pasivo de tráfico DNS (puerto 53) con scapy;
  registra IP origen + dominio consultado + hora. Corre en un hilo aparte,
  se activa/desactiva desde el dashboard.
- `capture.py` — controla sesiones de captura `tcpdump` por dispositivo,
  con registro de inicio/fin en SQLite y generación de archivos `.pcap`.
- `live_capture.py` — conecta Wireshark EN VIVO al tráfico de un
  dispositivo específico, vía una tubería FIFO (sin archivo intermedio).
- `flow_monitor.py` — NetFlow: sniff pasivo con scapy de toda la red,
  agrega metadatos por flujo (IP/puerto/protocolo/bytes) y extrae el
  dominio SNI de conexiones HTTPS sin descifrar nada. Volcado periódico
  a SQLite cada 10s.
- `threat_intel.py` — corre heurísticas de detección (escaneo de puertos,
  beaconing, volumen alto, listas de bloqueo) sobre los datos ya
  recolectados por scanner/dns_logger/flow_monitor, y guarda hallazgos
  en la tabla `threat_alerts`.
- `notifier.py` — envía notificaciones a Telegram cuando aparece un
  dispositivo nuevo.
- `app.py` — dashboard web (Flask): inventario de dispositivos, alertas,
  panel de actividad DNS, y control de capturas de paquetes.

## Instalación

```bash
cd network-auditor
python3 -m venv venv
source venv/bin/activate      # en Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Requiere tener **Nmap** y **tcpdump** instalados en el sistema:

```bash
# macOS
brew install nmap
# tcpdump normalmente ya viene preinstalado en macOS

# Debian/Kali/Ubuntu
sudo apt install nmap tcpdump
```

## Uso

### 1. Levantar el dashboard

El sniff de DNS y las capturas de paquetes requieren permisos elevados,
así que se recomienda correr la app con `sudo`:

```bash
sudo python3 app.py
```

Abre en el navegador: **http://127.0.0.1:5000**

### 2. Escanear manualmente desde el dashboard

Escribe el rango de tu red (ej. `192.168.0.0/24`) y tu interfaz de red
(ej. `en0` en Mac, `eth0` en Linux) en los campos de arriba, y presiona
**"Escanear ahora"**.

### 3. Monitoreo DNS de la red

En el panel "Actividad DNS", presiona **"Iniciar monitoreo"**. A partir de
ahí se registrará cada dominio consultado por cada dispositivo de la red
en tiempo real. Puedes filtrar por un dispositivo específico tocando el
botón "DNS" en su fila de la tabla.

### 4. Captura de paquetes de un dispositivo

En la tabla de dispositivos, presiona **"● Capturar"** en la fila del
equipo que quieras analizar. Eso inicia una captura tcpdump filtrada
solo a ese dispositivo. Presiona **"■ Detener"** cuando termines — el
archivo `.pcap` queda disponible para descargar en el panel "Capturas
de paquetes", listo para abrir en Wireshark.

### 5. Wireshark en vivo (sin esperar a que termine la captura)

Presiona **"🦈 Live"** en la fila del dispositivo. El dashboard te da un
comando para copiar, por ejemplo:

```bash
wireshark -k -i "/ruta/a/network-auditor/live_captures/192-168-0-102.fifo"
```

Pégalo en una terminal (en la misma Mac donde corre el dashboard) y
Wireshark se abrirá mostrando el tráfico de ese dispositivo **en tiempo
real**, con toda la interfaz normal de Wireshark (filtros, streams TCP,
seguimiento de conversaciones, etc.) — sin tener que esperar a detener
la captura ni descargar ningún archivo. Presiona **"■ Detener"** en el
dashboard para terminar la sesión.

> **Wireshark en otra máquina distinta al servidor:** en vez de abrir la
> FIFO localmente, usa SSH para traer el stream:
> `ssh usuario@ip_del_servidor "sudo tcpdump -i en0 -U -w - host <ip>" | wireshark -k -i -`

### 6. NetFlow — tráfico por dispositivo

Presiona **"Iniciar monitoreo"** en el panel "Tráfico de red · NetFlow".
Verás, actualizado cada ~10s: cuánto dato mueve cada dispositivo, cuántos
destinos distintos contacta, el desglose por protocolo (TCP/UDP), y —
para conexiones HTTPS — el dominio exacto (visto en el SNI del handshake
TLS, sin descifrar nada). Es la vista tipo "quién está usando mi
ancho de banda" de GlassWire/ntopng.

### 7. Detección de amenazas

Presiona **"Ejecutar análisis"** en el panel "Detección de amenazas".
Corre cuatro heurísticas sobre los datos ya recolectados:

- **Escaneo de puertos** — un dispositivo tocando muchos puertos
  distintos de otro equipo en poco tiempo.
- **Beaconing** — un dispositivo contactando la misma IP externa a
  intervalos muy regulares (patrón típico de malware con C2).
- **Volumen inusual** — un dispositivo moviendo mucho más dato de lo
  normal en la ventana analizada.
- **Listas de bloqueo** — coincidencias contra una lista de dominios/IPs
  conocidos como maliciosos.

> **Conectar un feed de threat intel real:** el archivo `threat_intel.py`
> trae una lista de EJEMPLO muy pequeña (`BLOCKLIST_DOMAINS`,
> `BLOCKLIST_IPS`) solo para que la detección tenga algo con qué
> funcionar de inmediato. Para producción, reemplázala por un feed real
> como [URLhaus de abuse.ch](https://urlhaus.abuse.ch/downloads/text/)
> (gratuito), descargándolo periódicamente y cargándolo en esas mismas
> variables (o adaptando la función a leer desde archivo/DB).

Para que el análisis corra solo, agrégalo al loop de `monitor.py` (por
ejemplo, llamando a `threat_intel.run_all_detections()` en cada
iteración) en vez de tener que presionar el botón cada vez.

### 8. Reportes descargables

En el panel "Reportes descargables" (arriba del todo del dashboard):

- **"📄 Reporte PDF (24h)"** — descarga un PDF con resumen ejecutivo,
  inventario completo, hallazgos de amenazas, alertas y top talkers de
  tráfico. Pensado para compartir con el equipo, guardar como evidencia,
  o adjuntar a un ticket.
- **Botones CSV** (Dispositivos, Alertas, Amenazas, DNS, Tráfico) —
  exportan cada dataset por separado, útil para abrir en Excel/Sheets o
  cargar en otra herramienta.

También se puede pedir directamente por URL (útil para automatizar,
ej. un cron que lo mande por correo cada semana):

```
GET /api/reports/pdf?hours=168        # reporte de la última semana
GET /api/reports/csv/threats
```

### 3. (Opcional) Monitoreo continuo en segundo plano

En otra terminal, deja corriendo:

```bash
python monitor.py 192.168.0.0/24 --interval 60
```

Esto escaneará la red cada 60 segundos y guardará alertas automáticamente,
que aparecerán en el dashboard sin que tengas que hacer nada más.

> Nota: Nmap necesita permisos elevados para leer direcciones MAC, así que
> el escaneo interno usa `sudo nmap -sn`. La primera vez te pedirá tu
> contraseña en la terminal.

## Cómo saber tu rango de red

```bash
ifconfig | grep "inet "     # macOS/Linux
```

Si tu IP es `192.168.0.107` con máscara `255.255.255.0`, tu rango es
`192.168.0.0/24`.

## Estructura del proyecto

```
network-auditor/
├── app.py              # Servidor Flask / dashboard
├── scanner.py           # Escaneo con Nmap + ARP + base de datos
├── monitor.py            # Loop de monitoreo continuo
├── dns_logger.py          # Sniff de DNS (scapy)
├── capture.py              # Captura de paquetes por dispositivo (tcpdump)
├── notifier.py              # Notificaciones a Telegram
├── requirements.txt
├── templates/
│   └── dashboard.html        # Interfaz web
├── devices.db                 # Se crea automáticamente (SQLite)
└── captures/                   # Archivos .pcap generados
```

## Posibles mejoras futuras

- Etiquetar dispositivos conocidos con nombres personalizados
- Exportar reportes en PDF/CSV
- Gráfico de dispositivos conectados a lo largo del tiempo
- Reglas de alerta configurables (ej. dominio en lista negra)
- Autenticación en el dashboard si se expone más allá de localhost
