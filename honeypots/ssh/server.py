
import socket
import threading
import paramiko

from config import SSH_HOST, SSH_PORT, MAX_CONNECTIONS
from core.session_manager import SessionManager
from core.event_manager import log_event
from honeypots.ssh.auth import HoneyTraceAuth
from honeypots.ssh.shell import HoneyTraceShell


HOST_KEY_PATH = "honeytrace_host_key"

active_connections = 0
connection_lock = threading.Lock()


def handle_client(client, address):
    global active_connections

    session = SessionManager(
        source_ip=address[0],
        source_port=address[1],
        service="ssh"
    )

    transport = None
    channel = None

    try:
        log_event(
            "CONNECTION",
            session_id=session.session_id,
            source_ip=address[0],
            service="ssh"
        )

        transport = paramiko.Transport(client)

        host_key = paramiko.RSAKey.from_private_key_file(
            HOST_KEY_PATH
        )

        transport.add_server_key(host_key)

        transport.start_server(
            server=HoneyTraceAuth(session)
        )

        channel = transport.accept(20)

        if channel is None:
            return

        shell = HoneyTraceShell()

        channel.send(b"Welcome to HoneyTrace Linux\r\n")

        while not channel.closed:

            channel.send(b"root@honeytrace:~# ")

            command_bytes = b""

            while True:
                char = channel.recv(1)

                if not char:
                    return

                if char in (b"\r", b"\n"):
                    channel.send(b"\r\n")
                    break

                elif char in (b"\x7f", b"\x08"):
                    if command_bytes:
                        command_bytes = command_bytes[:-1]
                        channel.send(b"\b \b")

                elif char == b"\x03":
                    command_bytes = b""
                    channel.send(b"^C\r\n")
                    break

                elif len(command_bytes) < 4096:
                    command_bytes += char
                    channel.send(char)

            command = command_bytes.decode(
                "utf-8", errors="replace"
            ).strip()

            if not command:
                continue

            session.record_command(command)

            if command == "exit":
                channel.send(b"Goodbye!\r\n")
                break

            output = shell.execute(command)

            if output:
                channel.send(
                    (output + "\r\n").encode("utf-8")
                )

    except Exception as error:
        log_event(
            "SSH_ERROR",
            session_id=session.session_id,
            source_ip=address[0],
            error=str(error)
        )

    finally:
        session.end_session()

        if channel:
            channel.close()

        if transport:
            transport.close()

        client.close()

        with connection_lock:
            active_connections -= 1


def start_ssh_server():

    global active_connections

    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind((SSH_HOST, SSH_PORT))
    server.listen(MAX_CONNECTIONS)

    print(
        f"[+] HoneyTrace SSH listening on "
        f"{SSH_HOST}:{SSH_PORT}"
    )

    try:
        while True:
            client, address = server.accept()

            with connection_lock:
                if active_connections >= MAX_CONNECTIONS:
                    client.close()
                    continue

                active_connections += 1

            thread = threading.Thread(
                target=handle_client,
                args=(client, address),
                daemon=True
            )

            thread.start()

    except KeyboardInterrupt:
        print("\n[!] SSH honeypot shutting down")

    finally:
        server.close()


if __name__ == "__main__":
    start_ssh_server()
