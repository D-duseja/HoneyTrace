
import asyncio
import time
import uuid

from core.event_manager import log_event

HOST = "127.0.0.1"
PORT = 3307


def fake_database_response(query):

    query_upper = query.strip().upper()

    if query_upper in ("EXIT", "QUIT"):
        return "Goodbye!\r\n", True

    if query_upper.startswith("SHOW DATABASES"):
        return (
            "+--------------------+\r\n"
            "| Database           |\r\n"
            "+--------------------+\r\n"
            "| honeytrace          |\r\n"
            "| users               |\r\n"
            "| admin               |\r\n"
            "+--------------------+\r\n"
            "3 rows in set\r\n"
        ), False

    if query_upper.startswith("SHOW TABLES"):
        return (
            "+--------------------+\r\n"
            "| Tables_in_honeytrace|\r\n"
            "+--------------------+\r\n"
            "| users               |\r\n"
            "| credentials          |\r\n"
            "| transactions         |\r\n"
            "+--------------------+\r\n"
            "3 rows in set\r\n"
        ), False

    if query_upper.startswith("SELECT"):
        return (
            "+----+----------+--------------------+\r\n"
            "| id | username | email              |\r\n"
            "+----+----------+--------------------+\r\n"
            "| 1  | admin    | admin@example.com  |\r\n"
            "| 2  | root     | root@example.com   |\r\n"
            "+----+----------+--------------------+\r\n"
            "2 rows in set\r\n"
        ), False

    if query_upper.startswith("USE "):
        return "Database changed\r\n", False

    if query_upper.startswith("INSERT"):
        return "Query OK, 1 row affected\r\n", False

    if query_upper.startswith(("UPDATE", "DELETE")):
        return "Query OK, 1 row affected\r\n", False

    if query_upper.startswith("CREATE"):
        return "Query OK\r\n", False

    return "Query OK\r\n", False


async def handle_client(reader, writer):

    address = writer.get_extra_info("peername")
    source_ip = address[0] if address else "unknown"

    session_id = str(uuid.uuid4())
    start_time = time.time()
    query_count = 0

    try:

        log_event(
            "DB_CONNECTION",
            session_id=session_id,
            source_ip=source_ip,
            service="database"
        )

        writer.write(
            b"Welcome to HoneyTrace MySQL Server\r\n"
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

        username = username.decode(
            "utf-8", errors="replace"
        ).strip()

        # Never store submitted password
        log_event(
            "DB_AUTH_ATTEMPT",
            session_id=session_id,
            source_ip=source_ip,
            service="database",
            username=username,
            accepted=True
        )

        writer.write(
            b"\r\nLogin successful!\r\n"
            b"Welcome to HoneyTrace Database.\r\n"
            b"Type EXIT to disconnect.\r\n"
            b"mysql> "
        )
        await writer.drain()

        # Interactive fake SQL environment
        while True:

            try:
                data = await asyncio.wait_for(
                    reader.readline(),
                    timeout=120
                )

            except asyncio.TimeoutError:
                log_event(
                    "DB_TIMEOUT",
                    session_id=session_id,
                    source_ip=source_ip,
                    service="database"
                )
                break

            if not data:
                break

            query = data.decode(
                "utf-8", errors="replace"
            ).strip()

            if not query:
                writer.write(b"mysql> ")
                await writer.drain()
                continue

            query_count += 1

            # Record every submitted query
            log_event(
                "DB_QUERY",
                session_id=session_id,
                source_ip=source_ip,
                service="database",
                username=username,
                query=query,
                query_number=query_count
            )

            response, should_exit = fake_database_response(
                query
            )

            writer.write(response.encode("utf-8"))

            if should_exit:
                await writer.drain()
                break

            writer.write(b"mysql> ")
            await writer.drain()

    except asyncio.TimeoutError:

        log_event(
            "DB_TIMEOUT",
            session_id=session_id,
            source_ip=source_ip,
            service="database"
        )

    except Exception as error:

        log_event(
            "DB_ERROR",
            session_id=session_id,
            source_ip=source_ip,
            service="database",
            error=str(error)
        )

    finally:

        log_event(
            "DB_SESSION_ENDED",
            session_id=session_id,
            source_ip=source_ip,
            service="database",
            query_count=query_count,
            duration_seconds=round(
                time.time() - start_time, 2
            )
        )

        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass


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
