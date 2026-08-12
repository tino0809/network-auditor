"""
monitor.py
----------
Ejecuta escaneos periódicos de la red y registra alertas cuando
aparece un dispositivo nuevo. Pensado para correr en segundo plano
mientras el dashboard (app.py) muestra los resultados en el navegador.

USO:
    python monitor.py 192.168.0.0/24 --interval 60
"""

import argparse
import time
import datetime
from scanner import init_db, scan_network, update_database
from notifier import notify_new_devices


def main():
    parser = argparse.ArgumentParser(description="Monitor continuo de red doméstica.")
    parser.add_argument("network", help="Rango de red a escanear, ej: 192.168.0.0/24")
    parser.add_argument("--interval", type=int, default=60,
                         help="Segundos entre cada escaneo (default: 60)")
    args = parser.parse_args()

    init_db()
    print(f"Monitoreando {args.network} cada {args.interval}s. Ctrl+C para detener.\n")

    try:
        while True:
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] Escaneando...")

            devices = scan_network(args.network)
            nuevos = update_database(devices)

            print(f"[{timestamp}] {len(devices)} dispositivo(s) activo(s).")
            if nuevos:
                print(f"[{timestamp}] ⚠ ALERTA: {len(nuevos)} dispositivo(s) nuevo(s) detectado(s):")
                for d in nuevos:
                    print(f"    -> {d['ip']}  {d['mac']}  ({d['vendor']})")
                notify_new_devices(nuevos)

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\nMonitoreo detenido por el usuario.")


if __name__ == "__main__":
    main()
