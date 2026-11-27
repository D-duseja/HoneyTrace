
import psutil
import time
import threading

from core.event_manager import log_event


def monitor_connections(interval=5):

    print("[+] Network monitoring started")

    previous_connections = set()

    while True:

        try:
            connections = psutil.net_connections(
                kind="inet"
            )

            current_connections = set()

            for conn in connections:

                if not conn.raddr:
                    continue

                if conn.status != psutil.CONN_ESTABLISHED:
                    continue

                local_ip = conn.laddr.ip
                local_port = conn.laddr.port

                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port

                connection_id = (
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port
                )

                current_connections.add(connection_id)

                if connection_id not in previous_connections:

                    log_event(
                        "NETWORK_CONNECTION",
                        service="network",
                        source_ip=remote_ip,
                        source_port=remote_port,
                        destination_ip=local_ip,
                        destination_port=local_port,
                        protocol="TCP"
                    )

            previous_connections = current_connections

        except psutil.AccessDenied:
            print("[!] Network monitoring requires elevated permissions")

        except Exception as error:
            log_event(
                "NETWORK_MONITOR_ERROR",
                service="network",
                error=str(error)
            )

        time.sleep(interval)


def start_network_monitor():

    monitor_thread = threading.Thread(
        target=monitor_connections,
        daemon=True
    )

    monitor_thread.start()

    return monitor_thread
