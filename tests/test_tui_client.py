import json
import unittest

import httpx

from c2.tui_client import NexShellAPIError, NexShellClient


class TuiClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_login_and_authenticated_request(self):
        requests = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path == "/api/v1/auth/login":
                payload = json.loads(request.content)
                self.assertEqual(payload["username"], "admin")
                return httpx.Response(
                    200,
                    json={
                        "access_token": "token-123",
                        "token_type": "bearer",
                        "username": "admin",
                    },
                )
            self.assertEqual(
                request.headers.get("Authorization"), "Bearer token-123"
            )
            return httpx.Response(
                200,
                json={"total": 1, "targets": [{"id": "agent-1"}]},
            )

        client = NexShellClient(
            "http://127.0.0.1:8899",
            transport=httpx.MockTransport(handler),
        )
        self.addAsyncCleanup(client.close)

        login = await client.login("admin", "secret")
        self.assertEqual(login["access_token"], "token-123")
        self.assertEqual(client.token, "token-123")

        targets = await client.targets()
        self.assertEqual(targets["targets"][0]["id"], "agent-1")
        self.assertEqual(len(requests), 2)

    async def test_queue_task_payload(self):
        received = {}

        def handler(request: httpx.Request) -> httpx.Response:
            received["path"] = request.url.path
            received["payload"] = json.loads(request.content)
            received["auth"] = request.headers.get("Authorization")
            return httpx.Response(
                200,
                json={"task": {"id": "task-1", "status": "queued"}},
            )

        client = NexShellClient(
            "http://localhost:8000",
            token="operator-token",
            transport=httpx.MockTransport(handler),
        )
        self.addAsyncCleanup(client.close)

        result = await client.queue("agent-9", "whoami", priority=7)
        self.assertEqual(result["task"]["id"], "task-1")
        self.assertEqual(received["path"], "/api/v1/agents/agent-9/task")
        self.assertEqual(received["payload"]["command"], "whoami")
        self.assertEqual(received["payload"]["priority"], 7)
        self.assertEqual(received["auth"], "Bearer operator-token")

    async def test_api_error_surfaces_detail(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"detail": "Invalid credentials"})

        client = NexShellClient(
            "http://127.0.0.1:8000",
            transport=httpx.MockTransport(handler),
        )
        self.addAsyncCleanup(client.close)

        with self.assertRaises(NexShellAPIError) as raised:
            await client.login("admin", "wrong")
        self.assertEqual(raised.exception.status_code, 401)
        self.assertIn("Invalid credentials", str(raised.exception))

    async def test_configure_switches_server(self):
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={"status": "ok"})

        client = NexShellClient(
            "http://127.0.0.1:8000",
            transport=httpx.MockTransport(handler),
        )
        self.addAsyncCleanup(client.close)

        await client.configure("127.0.0.1:8899")
        self.assertEqual(client.base_url, "http://127.0.0.1:8899")
        await client.health()
        self.assertTrue(seen[-1].startswith("http://127.0.0.1:8899/"))


if __name__ == "__main__":
    unittest.main()
