from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import httpx


class NexShellAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message

    def __str__(self) -> str:
        if self.status_code:
            return f"{self.message} (HTTP {self.status_code})"
        return self.message


class NexShellClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = 12.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.base_url = (
            base_url
            or os.environ.get("NEXSHELL_TUI_URL")
            or "http://127.0.0.1:8000"
        ).rstrip("/")
        self._token = token or os.environ.get("NEXSHELL_TUI_TOKEN", "")
        self._timeout = timeout
        self._transport = transport
        self._client = self._build_client()

    def _build_client(self) -> httpx.AsyncClient:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers,
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        )

    @property
    def token(self) -> str:
        return self._token

    def set_token(self, token: Optional[str]) -> None:
        self._token = token or ""
        if self._token:
            self._client.headers["Authorization"] = f"Bearer {self._token}"
        else:
            self._client.headers.pop("Authorization", None)

    async def configure(self, base_url: str) -> None:
        normalized = base_url.strip().rstrip("/")
        if not normalized:
            raise ValueError("Server URL is required")
        if not normalized.startswith(("http://", "https://")):
            normalized = f"http://{normalized}"
        if normalized == self.base_url:
            return
        await self._client.aclose()
        self.base_url = normalized
        self._client = self._build_client()

    async def close(self) -> None:
        await self._client.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        auth: bool = True,
        **kwargs: Any,
    ) -> Any:
        headers = kwargs.pop("headers", None)
        if auth and self._token:
            headers = dict(headers or {})
            headers["Authorization"] = f"Bearer {self._token}"
        try:
            response = await self._client.request(
                method, path, headers=headers, **kwargs
            )
        except httpx.HTTPError as exc:
            raise NexShellAPIError(0, f"Connection failed: {exc}") from exc

        if response.status_code >= 400:
            detail: Any = response.text
            try:
                payload = response.json()
                if isinstance(payload, dict):
                    detail = payload.get("detail", detail)
            except ValueError:
                pass
            raise NexShellAPIError(response.status_code, str(detail))

        if response.status_code == 204:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise NexShellAPIError(
                response.status_code, "Server returned invalid JSON"
            ) from exc

    async def health(self) -> Dict[str, Any]:
        return await self._request("GET", "/api/v1/health", auth=False)

    async def me(self) -> Dict[str, Any]:
        return await self._request("GET", "/api/v1/auth/me")

    async def login(self, username: str, password: str) -> Dict[str, Any]:
        payload = await self._request(
            "POST",
            "/api/v1/auth/login",
            auth=False,
            json={"username": username, "password": password},
        )
        token = payload.get("access_token", "")
        if not token:
            raise NexShellAPIError(0, "Server did not return an access token")
        self.set_token(token)
        return payload

    async def summary(self) -> Dict[str, Any]:
        return await self._request("GET", "/api/v1/dashboard/summary")

    async def targets(self, limit: int = 250) -> Dict[str, Any]:
        return await self._request(
            "GET", "/api/v1/dashboard/targets", params={"limit": limit}
        )

    async def target(self, agent_id: str) -> Dict[str, Any]:
        return await self._request(
            "GET", f"/api/v1/dashboard/targets/{agent_id}"
        )

    async def events(self, limit: int = 200) -> Dict[str, Any]:
        return await self._request(
            "GET", "/api/v1/dashboard/events", params={"limit": limit}
        )

    async def tasks(self, agent_id: str, limit: int = 100) -> Dict[str, Any]:
        return await self._request(
            "GET",
            f"/api/v1/agents/{agent_id}/tasks",
            params={"limit": limit},
        )

    async def queue(
        self,
        agent_id: str,
        command: str,
        task_type: str = "shell",
        priority: int = 5,
    ) -> Dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/agents/{agent_id}/task",
            json={
                "command": command,
                "task_type": task_type,
                "priority": priority,
            },
        )

    async def credentials(self, limit: int = 500) -> Dict[str, Any]:
        return await self._request(
            "GET", "/api/v1/credentials/", params={"limit": limit}
        )

    async def decisions(self, limit: int = 8) -> List[Dict[str, Any]]:
        payload = await self._request(
            "GET", "/api/v1/decisions/", params={"limit": limit}
        )
        if isinstance(payload, dict):
            actions = payload.get("decisions", [])
            return actions if isinstance(actions, list) else []
        return payload if isinstance(payload, list) else []
