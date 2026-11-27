
import asyncio
import json
import time
import uuid

from core.event_manager import log_event

HOST = "127.0.0.1"
PORT = 3307


async def handle_client(reader, writer):

    address = writer.get_extra_info("peername")
    source_ip = address[0] if address else "unknown"

    session_id = str(uuid.uuid4())
    start_time = time.time()

    log_event(
        "DB_CONNECTION",
        session_id=session_id,
        source_ip=source_ip,
        service="database"
    )

    try:
        writer.write(
            b"HoneyTrace Database Service\r\n"
        )
        writer.write(b"Username: ")
        await writer.drain()

        username = await asyncio.wait_for(
            reader.readline(), timeout=30
        )

        writer.write(b"Password: ")
        await writer.drain()

        password = await asyncio.wait_for(
            reader.readline(), timeout=30
        )

        # Never store submitted passwords.
        log_event(
            "DB_AUTH_ATTEMPT",
            session_id=session_id,
            source_ip=source_ip,
            username=username.decode(
                "utf-8", errors="replace"
            ).strip(),
            accepted=False
        )

        writer.write(b"Access denied.\r\n")
        await writer.drain()

    except asyncio.TimeoutError:
        log_event(
            "DB_TIMEOUT",
            session_id=session_id,
            source_ip=source_ip
        )

    except Exception as error:
        log_event(
            "DB_ERROR",
            session_id=session_id,
            error=str(error)
        )

    finally:
        log_event(
            "DB_SESSION_ENDED",
            session_id=session_id,
            duration_seconds=round(
                time.time() - start_time, 2
            )
        )

        writer.close()
        await writer.wait_closed()


async def start_database_server():

    server = await asyncio.start_server(
        handle_client,
        HOST,
        PORT
    )

    print(
        f"[+] Database decoy listening on {HOST}:{PORT}"
    )

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(start_database_server())
    except KeyboardInterrupt:
        print("\n[!] Database decoy stopped")
