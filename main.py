
import threading
import asyncio
import time

from config import APP_NAME
from core.storage import initialize_database

from honeypots.ssh.server import start_ssh_server
from honeypots.http.server import start_http_server
from honeypots.database.server import start_database_server
from honeypots.network.monitor import start_network_monitor


def run_database():
    asyncio.run(start_database_server())


def main():

    print("=" * 45)
    print(f"       {APP_NAME} Security Platform")
    print("=" * 45)

    initialize_database()
    print("[+] Database initialized")

    services = [
        ("SSH", start_ssh_server),
        ("HTTP", start_http_server),
        ("DATABASE", run_database)
    ]

    for name, service in services:

        threading.Thread(
            target=service,
            name=f"{name}-honeypot",
            daemon=True
        ).start()

        print(f"[+] {name} service started")

    start_network_monitor()

    print("[+] Network monitoring started")
    print("\n[+] HoneyTrace is running")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[!] HoneyTrace shutting down")


if __name__ == "__main__":
    main()
