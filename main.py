import socket
import threading
import paramiko
import logging
from datetime import datetime, timezone

from server import HoneypotServer
from fake_shell import get_response, extract_payload_info
from logger import log_command, log_payload_attempt

logging.getLogger("paramiko").setLevel(logging.CRITICAL)

HOST = "0.0.0.0"
PORT = 2222
HOST_KEY_PATH = "keys/host_key"


def load_host_key():
    try:
        return paramiko.RSAKey.from_private_key_file(HOST_KEY_PATH)
    except FileNotFoundError:
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(HOST_KEY_PATH)
        return key


HOST_KEY = load_host_key()


def handle_shell(channel, session_id, ip, port):
    """Fake interactive shell loop -- reads commands, logs them, fakes output."""
    channel.send(b"Welcome to Ubuntu 22.04.3 LTS\r\n")
    channel.send(b"$ ")

    command_buffer = ""
    while True:
        data = channel.recv(1024)
        if not data:
            break  # client disconnected

        text = data.decode("utf-8", errors="ignore")

        for char in text:
            if char in ("\r", "\n"):
                channel.send(b"\r\n")
                command = command_buffer.strip()
                if command:
                    log_command(session_id=session_id, ip=ip,
                                port=port, command=command)

                    payload_info = extract_payload_info(command)
                    if payload_info:
                        log_payload_attempt(
                            session_id=session_id, ip=ip, port=port,
                            tool=payload_info["tool"], url=payload_info["url"],
                            destination=payload_info["destination"],
                            raw_command=command,
                        )

                    if command in ("exit", "logout"):
                        channel.send(b"logout\r\n")
                        channel.close()
                        return
                    response = get_response(command)
                    if response:
                        channel.send(response.replace(
                            "\n", "\r\n").encode() + b"\r\n")
                channel.send(b"$ ")
                command_buffer = ""
            elif char == "\x7f":  # backspace
                if command_buffer:
                    command_buffer = command_buffer[:-1]
                    channel.send(b"\x08 \x08")  # erase char visually
            else:
                command_buffer += char
                channel.send(char.encode())  # echo the typed character back


def handle_client(client_socket, address):
    ip, port = address
    timestamp = datetime.now(timezone.utc).isoformat()
    print(f"[{timestamp}] Connection from {ip}:{port}")

    transport = None
    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = "SSH-2.0-OpenSSH_9.6"
        transport.add_server_key(HOST_KEY)

        server = HoneypotServer(client_ip=ip, client_port=port)
        transport.start_server(server=server)

        channel = transport.accept(timeout=20)
        if channel is None:
            print(f"[{timestamp}] {ip}:{port} - no channel opened")
            return

        server.event.wait(timeout=10)  # wait until client requests a shell
        handle_shell(channel, server.session_id, ip, port)

    except Exception as e:
        print(f"[{timestamp}] Error with {ip}:{port} -> {e}")
    finally:
        if transport:
            transport.close()


def start_listener():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((HOST, PORT))
    server_socket.listen(100)
    print(f"Listening on {HOST}:{PORT}")

    while True:
        client_socket, address = server_socket.accept()
        thread = threading.Thread(
            target=handle_client, args=(client_socket, address))
        thread.daemon = True
        thread.start()


if __name__ == "__main__":
    start_listener()
