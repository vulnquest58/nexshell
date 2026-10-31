import base64
import os
import shutil
import socket
import socketserver
import subprocess
import threading
import unittest

import nexshell


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class _EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TunnelSession(nexshell.Session):
    def __init__(self):
        self.OS = "Linux"
        self.forwards = {}
        self.ip = "10.0.0.5"
        self.id = 1
        self.sent = []

    def send(self, data, stdin=False):
        self.sent.append(data)
        command = data.decode(errors="replace")
        if "base64 -d" not in command:
            return
        encoded = command.split("echo ", 1)[1].split(" |", 1)[0]
        code = base64.b64decode(encoded).decode()
        threading.Thread(target=lambda: exec(code, {}), daemon=True).start()


class WindowsTunnelSession(TunnelSession):
    def __init__(self):
        super().__init__()
        self.OS = "Windows"

    def send(self, data, stdin=False):
        command = data.decode(errors="replace").strip()
        self.sent.append(data)
        if command:
            subprocess.run(
                command,
                shell=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )


class PortForwardTests(unittest.TestCase):
    def setUp(self):
        self.echo = _EchoServer(("127.0.0.1", 0), _EchoHandler)
        self.addCleanup(self.echo.server_close)
        self.addCleanup(self.echo.shutdown)
        threading.Thread(target=self.echo.serve_forever, daemon=True).start()

    def test_forward_bridges_client_to_remote_service(self):
        session = TunnelSession()
        forward = session.portfwd(
            "127.0.0.1", 0, "127.0.0.1", self.echo.server_address[1],
            relay_host="127.0.0.1",
        )
        self.assertIsNotNone(forward)
        self.addCleanup(session.stop_portfwd, "all")

        client = socket.create_connection(
            ("127.0.0.1", forward.bind_port), timeout=5
        )
        self.addCleanup(client.close)
        client.sendall(b"tunnel-data")
        self.assertEqual(client.recv(65536), b"tunnel-data")
        self.assertTrue(session.sent)

    @unittest.skipUnless(
        os.name == "nt" and shutil.which("python"),
        "requires a Windows target with python on PATH",
    )
    def test_windows_target_payload(self):
        session = WindowsTunnelSession()
        forward = session.portfwd(
            "127.0.0.1", 0, "127.0.0.1", self.echo.server_address[1],
            relay_host="127.0.0.1",
        )
        self.assertIsNotNone(forward)
        self.addCleanup(session.stop_portfwd, "all")

        client = socket.create_connection(
            ("127.0.0.1", forward.bind_port), timeout=25
        )
        self.addCleanup(client.close)
        client.sendall(b"windows-tunnel")
        self.assertEqual(client.recv(65536), b"windows-tunnel")

    def test_stop_removes_forward(self):
        session = TunnelSession()
        forward = session.portfwd(
            "127.0.0.1", 0, "127.0.0.1", self.echo.server_address[1],
            relay_host="127.0.0.1",
        )
        self.assertIn(str(forward.bind_port), session.forwards)
        self.assertEqual(session.stop_portfwd(forward.bind_port), 1)
        self.assertNotIn(str(forward.bind_port), session.forwards)

    def test_cli_add_list_and_stop(self):
        session = TunnelSession()
        nexshell.core.sessions[session.id] = session
        self.addCleanup(nexshell.core.sessions.pop, session.id, None)
        self.addCleanup(session.stop_portfwd, "all")

        menu = object.__new__(nexshell.MainMenu)
        menu.sid = session.id
        menu.do_portfwd(
            f"add -l 0 -r 127.0.0.1 -p {self.echo.server_address[1]} "
            f"--relay-host 127.0.0.1"
        )
        self.assertEqual(len(session.forwards), 1)
        forward = next(iter(session.forwards.values()))

        client = socket.create_connection(
            ("127.0.0.1", forward.bind_port), timeout=5
        )
        self.addCleanup(client.close)
        client.sendall(b"cli-forward")
        self.assertEqual(client.recv(65536), b"cli-forward")

        menu.do_portfwd("list")
        menu.do_portfwd("stop all")
        self.assertEqual(session.forwards, {})

    def test_duplicate_forward_reuses_listener(self):
        session = TunnelSession()
        first = session.portfwd(
            "127.0.0.1", 0, "127.0.0.1", 1, relay_host="127.0.0.1"
        )
        self.addCleanup(session.stop_portfwd, "all")
        second = session.portfwd(
            "127.0.0.1", first.bind_port, "127.0.0.1", 1,
            relay_host="127.0.0.1",
        )
        self.assertIs(first, second)


if __name__ == "__main__":
    unittest.main()
