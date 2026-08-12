"""
notifier.py
-----------
Envía notificaciones a Telegram cuando el auditor detecta un dispositivo
nuevo en la red.

CONFIGURACIÓN (una sola vez):

1. Abre Telegram y busca el bot "BotFather".
2. Envíale el comando /newbot y sigue las instrucciones (nombre del bot,
   username). Al final te da un TOKEN, algo como:
   123456789:ABCdefGhIJKlmNoPQRstuVwxYZ

3. Busca tu propio bot recién creado (por el username que le pusiste) y
   envíale cualquier mensaje, ej. "hola". Esto es necesario para que el
   bot pueda escribirte de vuelta.

4. Obtén tu chat_id visitando esta URL en el navegador (reemplaza TOKEN):
   https://api.telegram.org/botTOKEN/getUpdates
   Busca en la respuesta JSON el campo "chat":{"id": ...} — ese número es
   tu chat_id.

5. Guarda ambos valores como variables de entorno antes de correr la app:

   export TELEGRAM_BOT_TOKEN="123456789:ABCdefGhIJKlmNoPQRstuVwxYZ"
   export TELEGRAM_CHAT_ID="987654321"

Si no configuras estas variables, el auditor sigue funcionando normal,
simplemente no envía notificaciones (se imprime un aviso una sola vez).
"""

import os
import urllib.request
import urllib.parse
import json

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

_warned = False


def is_configured():
    return bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)


def send_telegram_message(text):
    """
    Envía un mensaje de texto al chat configurado. No lanza excepción si
    falla (una notificación caída no debe tumbar el escaneo) — solo
    imprime el error en consola.
    """
    global _warned

    if not is_configured():
        if not _warned:
            print("[notifier] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID no configurados. "
                  "Notificaciones desactivadas (ver notifier.py para instrucciones).")
            _warned = True
        return False

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML"
    }).encode()

    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode())
            return result.get("ok", False)
    except Exception as e:
        print(f"[notifier] Error enviando notificación a Telegram: {e}")
        return False


def notify_new_devices(new_devices):
    """Formatea y envía una notificación por cada dispositivo nuevo detectado."""
    for d in new_devices:
        msg = (
            f"🔔 <b>Nuevo dispositivo en la red</b>\n"
            f"IP: <code>{d['ip']}</code>\n"
            f"MAC: <code>{d['mac']}</code>\n"
            f"Fabricante: {d.get('vendor', 'Desconocido')}"
        )
        send_telegram_message(msg)
