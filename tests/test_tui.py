import json
import unittest

import httpx
from textual.widgets import ListView

from c2.tui import LoginScreen, NexShellTUI, OperatorScreen, TargetCard
from c2.tui_client import NexShellClient


TARGET = {
    "id": "agent-dc01",
    "hostname": "dc01",
    "ip": "10.10.10.7",
    "username": "svc_backup",
    "os_type": "windows",
    "os_version": "Server 2022",
    "arch": "x64",
    "integrity": "system",
    "status": "active",
    "first_seen": "2026-10-22T20:00:00",
    "last_seen": "2026-10-22T21:00:00",
    "beacon_count": 4,
    "tags": ["tier0"],
    "metadata": {"role": "domain controller"},
    "target_type": "domain controller",
    "services": [
        {
            "port": 445,
            "protocol": "tcp",
            "service": "smb",
            "version": "3.1.1",
        }
    ],
    "findings": [],
    "credential_count": 1,
    "task_counts": {"done": 1},
    "task_total": 1,
}

SUMMARY = {
    "generated_at": "2026-10-22T21:00:00Z",
    "version": "3.0.0",
    "targets": {
        "total": 1,
        "active": 1,
        "sleeping": 0,
        "dead": 0,
        "by_os": {"windows": 1},
    },
    "tasks": {"total": 1, "by_status": {"done": 1}},
    "credentials": {"total": 1, "by_type": {"password": 1}},
    "findings": {"total": 0, "by_severity": {}},
    "services": {"total": 1, "open": 1},
    "hosts": {"total": 1, "in_scope": 1},
    "events": {"recent": [], "total_recent": 0},
    "activity": [],
    "operation": {"name": "Lab", "client": "Internal", "status": "active"},
}


class TuiAppTests(unittest.IsolatedAsyncioTestCase):
    def build_app(self, authenticated: bool = True) -> NexShellTUI:
        tasks = [
            {
                "id": "task-1",
                "agent_id": TARGET["id"],
                "task_type": "shell",
                "command": "hostname",
                "status": "done",
                "output": "dc01\n",
                "created_at": "2026-10-22T21:00:00",
                "finished_at": "2026-10-22T21:00:01",
            }
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/api/v1/auth/login":
                return httpx.Response(
                    200,
                    json={
                        "access_token": "test-token",
                        "username": "admin",
                        "role": "admin",
                    },
                )
            if path == "/api/v1/auth/me":
                return httpx.Response(
                    200, json={"username": "admin", "role": "admin"}
                )
            if path == "/api/v1/dashboard/summary":
                return httpx.Response(200, json=SUMMARY)
            if path == "/api/v1/dashboard/targets":
                return httpx.Response(
                    200, json={"total": 1, "targets": [TARGET]}
                )
            if path == "/api/v1/dashboard/events":
                return httpx.Response(200, json={"total": 0, "events": []})
            if path == "/api/v1/credentials/":
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "credentials": [
                            {
                                "id": "cred-1",
                                "cred_type": "password",
                                "username": "svc_backup",
                                "domain": "LAB",
                                "source": "dc01",
                                "verified": True,
                            }
                        ],
                    },
                )
            if path == "/api/v1/decisions/":
                return httpx.Response(
                    200,
                    json={
                        "decisions": [
                            {
                                "title": "Enumerate domain trusts",
                                "plugin": "enum_trusts",
                                "risk": "low",
                                "score": 9.4,
                            }
                        ]
                    },
                )
            if path == f"/api/v1/agents/{TARGET['id']}/tasks":
                return httpx.Response(200, json={"tasks": tasks})
            if path == f"/api/v1/agents/{TARGET['id']}/task":
                payload = json.loads(request.content)
                task = {
                    "id": "task-2",
                    "agent_id": TARGET["id"],
                    "task_type": payload.get("task_type", "shell"),
                    "command": payload.get("command"),
                    "status": "pending",
                    "output": "",
                    "created_at": "2026-10-22T21:01:00",
                    "finished_at": None,
                }
                tasks.insert(0, task)
                return httpx.Response(
                    200,
                    json={
                        "task_id": task["id"],
                        "status": "queued",
                        "agent_id": TARGET["id"],
                    },
                )
            return httpx.Response(404, json={"detail": path})

        client = NexShellClient(
            "http://tui.test",
            token="test-token" if authenticated else None,
            transport=httpx.MockTransport(handler),
        )
        return NexShellTUI(client=client)

    async def test_login_switches_to_operator(self):
        app = self.build_app(authenticated=False)
        async with app.run_test(size=(150, 50)) as pilot:
            await pilot.pause(0.2)
            self.assertIsInstance(app.screen, LoginScreen)
            app.screen.query_one("#login-password").value = "secret"
            await pilot.click("#login-button")
            await pilot.pause(1.0)
            self.assertIsInstance(app.screen, OperatorScreen)
            self.assertEqual(app.username, "admin")

    async def test_operator_views_and_command_queue(self):
        app = self.build_app()
        async with app.run_test(size=(160, 52)) as pilot:
            await pilot.pause(1.0)
            self.assertIsInstance(app.screen, OperatorScreen)
            screen = app.screen
            self.assertEqual(len(screen.targets), 1)
            overview = screen.query_one("#overview-targets", ListView)
            targets = screen.query_one("#targets-list", ListView)
            self.assertEqual(len(overview.children), 1)
            self.assertEqual(len(targets.children), 1)
            self.assertIsInstance(overview.children[0], TargetCard)
            self.assertIsInstance(targets.children[0], TargetCard)
            badge = overview.children[0].query_one(".device-badge")
            self.assertIn("WIN", str(badge.content))
            self.assertEqual(overview.index, 0)
            self.assertEqual(targets.index, 0)
            tabs = screen.query_one("#tabs")
            tabs.active = "tab-targets"
            await pilot.pause(0.3)
            search = screen.query_one("#target-search")
            search.value = "no-such-host"
            await pilot.pause(0.4)
            self.assertEqual(len(targets.children), 1)
            self.assertEqual(
                getattr(targets.children[0], "target_id", ""), ""
            )
            self.assertIn(
                "0 of 1", str(screen.query_one("#targets-count").content)
            )
            search.value = "dc01"
            await pilot.pause(0.4)
            self.assertIsInstance(targets.children[0], TargetCard)
            tabs.active = "tab-events"
            await pilot.pause(0.3)
            summary = screen.query_one("#events-summary")
            self.assertGreater(summary.size.height, 0)
            self.assertIn("0 recent events", str(summary.content))
            self.assertEqual(
                screen.query_one("#events-table").row_count, 1
            )
            tabs.active = "tab-command"
            await pilot.pause(0.5)
            self.assertEqual(
                str(screen.query_one("#quick-0").label), "whoami /all"
            )
            self.assertEqual(
                str(screen.query_one("#console-target").value), TARGET["id"]
            )
            field = screen.query_one("#console-input")
            field.value = "whoami"
            field.focus()
            await pilot.press("enter")
            await pilot.pause(1.0)
            commands = [task["command"] for task in screen.console_tasks]
            self.assertIn("whoami", commands)
            self.assertEqual(screen.console_target_id, TARGET["id"])


if __name__ == "__main__":
    unittest.main()

