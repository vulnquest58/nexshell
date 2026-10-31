from __future__ import annotations

import asyncio
import os
from argparse import ArgumentParser
from datetime import datetime
from typing import Any, Dict, List, Optional

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    RichLog,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from c2.tui_client import NexShellAPIError, NexShellClient


STATUS_STYLES = {
    "active": "bold #4de4a4",
    "sleeping": "bold #ffc557",
    "dead": "bold #ff6683",
    "pending": "bold #ffc557",
    "queued": "bold #ffc557",
    "running": "bold #45e3ff",
    "done": "bold #4de4a4",
    "completed": "bold #4de4a4",
    "failed": "bold #ff6683",
    "error": "bold #ff6683",
    "critical": "bold #ff6683",
    "high": "bold #ff9e73",
    "medium": "bold #ffc557",
    "low": "bold #4de4a4",
    "info": "#5b9dff",
}

DEVICE_PROFILES = {
    "windows": ("\U0001f5a5\ufe0e", "WIN", "#45e3ff"),
    "linux": ("\U0001f5c4\ufe0e", "LNX", "#4de4a4"),
    "darwin": ("\U0001f4bb\ufe0e", "MAC", "#d7e3f4"),
    "macos": ("\U0001f4bb\ufe0e", "MAC", "#d7e3f4"),
    "osx": ("\U0001f4bb\ufe0e", "MAC", "#d7e3f4"),
    "freebsd": ("\u25a5", "BSD", "#ff9e73"),
    "openbsd": ("\u25a5", "BSD", "#ff9e73"),
    "netbsd": ("\u25a5", "BSD", "#ff9e73"),
    "unknown": ("\u25c7", "UNK", "#6f829b"),
}

QUICK_COMMANDS = {
    "windows": (
        "whoami /all",
        "hostname",
        "ipconfig /all",
        "net user",
        "tasklist",
    ),
    "linux": (
        "id",
        "hostname",
        "ip addr",
        "uname -a",
        "ps aux",
    ),
    "darwin": (
        "id",
        "hostname",
        "ifconfig",
        "sw_vers",
        "ps aux",
    ),
    "freebsd": (
        "id",
        "hostname",
        "ifconfig",
        "uname -a",
        "ps aux",
    ),
    "unknown": (
        "whoami",
        "hostname",
        "pwd",
        "uname -a",
        "ps aux",
    ),
}

CSS = """
Screen {
    background: #05080e;
    color: #c6d4e7;
}

Header {
    background: #07101a;
    color: #dce9f8;
}

Footer {
    background: #07101a;
    color: #7e90a8;
}

Footer > .footer--key {
    background: #102033;
    color: #6ee7ff;
}

Footer > .footer--description {
    color: #7e90a8;
}

#login-wrap {
    height: 1fr;
    align: center middle;
}

#login-card {
    width: 68;
    height: auto;
    padding: 2 4;
    background: #08111c;
    border: round #1e3b57;
}

#login-brand {
    color: #6ee7ff;
    text-style: bold;
    text-align: center;
}

#login-subtitle {
    color: #71849d;
    text-align: center;
    margin-bottom: 2;
}

.field-label {
    color: #7e90a8;
    margin-top: 1;
}

#login-error {
    color: #ff6683;
    min-height: 2;
    margin-top: 1;
}

#login-button {
    width: 100%;
    margin-top: 1;
}

#login-foot {
    color: #50647d;
    text-align: center;
    margin-top: 2;
}

#operator {
    height: 1fr;
}

#rail {
    width: 25;
    height: 1fr;
    padding: 1;
    background: #07101a;
    border-right: solid #14283e;
}

#brand {
    color: #6ee7ff;
    text-style: bold;
}

#brand-sub {
    color: #546981;
    margin-bottom: 1;
}

#connection {
    height: 5;
    padding: 1;
    margin-bottom: 1;
    border: round #17314a;
    border-left: thick #4de4a4;
    background: #081420;
}

#rail-summary {
    height: auto;
    min-height: 10;
    padding: 1;
    margin-bottom: 1;
    border: round #14283e;
}

.rail-button {
    width: 100%;
    margin-top: 1;
}

#workspace {
    width: 1fr;
    height: 1fr;
    padding: 0 1;
}

TabbedContent {
    height: 1fr;
}

TabPane {
    height: 1fr;
    padding: 1;
}

#overview {
    height: 1fr;
}

#overview-hero {
    height: 6;
    padding: 1 2;
    margin-bottom: 1;
    background: #081420;
    border: round #17314a;
    border-left: thick #45e3ff;
}

#stats-grid {
    grid-size: 3 2;
    grid-gutter: 1;
    height: 15;
    margin-bottom: 1;
}

.stat {
    height: 7;
    padding: 1;
    background: #08131f;
    border: round #17314a;
}

#overview-body {
    height: 1fr;
}

#overview-left {
    width: 2fr;
    height: 1fr;
}

#overview-right {
    width: 1fr;
    min-width: 46;
    height: 1fr;
    margin-left: 2;
}

.panel-head {
    width: 1fr;
    height: 2;
    margin-bottom: 1;
}

.panel-title {
    width: auto;
    color: #6ee7ff;
    text-style: bold;
    height: 1;
}

.panel-meta {
    width: 1fr;
    height: 1;
    padding-right: 1;
    color: #50647d;
    text-align: right;
}

#overview-targets,
#targets-list {
    height: 1fr;
    min-height: 8;
    background: transparent;
    border: none;
    padding: 0;
    scrollbar-size-vertical: 1;
}

#overview-targets > ListItem,
#targets-list > ListItem {
    height: 5;
    padding: 0 1;
    margin-bottom: 1;
    background: #08131f;
    border: round #1a3049;
    color: #c6d4e7;
}

#overview-targets > ListItem.-hovered,
#targets-list > ListItem.-hovered {
    background: #0a1826;
    border: round #24506d;
}

#overview-targets > ListItem.-highlight,
#targets-list > ListItem.-highlight {
    background: #0b1d2c;
    border: round #45e3ff;
    color: #dce9f8;
}

#overview-targets > ListItem.empty-target-card,
#targets-list > ListItem.empty-target-card {
    height: 3;
    background: #07111b;
    border: dashed #1a3049;
}

.empty-target-text {
    width: 1fr;
    height: 1;
    padding: 0 1;
    color: #50647d;
}

.target-card-body {
    height: 3;
}

.device-badge {
    width: 5;
    height: 3;
    content-align: center middle;
}

.target-main {
    width: 1fr;
    height: 3;
    padding: 0 1;
}

.target-title,
.target-subtitle,
.target-context {
    height: 1;
    width: 1fr;
    text-overflow: ellipsis;
}

.target-title {
    color: #e3edf9;
}

.target-subtitle {
    color: #b7c6da;
}

.target-context {
    color: #dce9f8;
}

.target-side {
    width: 14;
    height: 3;
    text-align: right;
    padding-right: 1;
}

#overview-decisions,
#credentials-table,
#events-table {
    height: 1fr;
    min-height: 10;
    background: #07121d;
    border: round #17314a;
}

#overview-decisions > .datatable--header,
#credentials-table > .datatable--header,
#events-table > .datatable--header {
    background: #0b1b2b;
    color: #6ee7ff;
    text-style: bold;
}

#overview-decisions > .datatable--cursor,
#credentials-table > .datatable--cursor,
#events-table > .datatable--cursor {
    background: #12324a;
}

#overview-decisions > .datatable--hover,
#credentials-table > .datatable--hover,
#events-table > .datatable--hover {
    background: #0d2236;
}

#overview-decisions > .datatable--odd-row,
#credentials-table > .datatable--odd-row,
#events-table > .datatable--odd-row {
    background: #081520;
}

#targets-layout {
    height: 1fr;
}

#targets-left {
    width: 1fr;
    height: 1fr;
}

#targets-head {
    height: 2;
    margin-bottom: 1;
}

#target-search {
    height: 3;
    margin-bottom: 1;
    padding: 0 1;
    background: #07111c;
    border: round #1a3049;
}

#target-search:focus {
    border: round #45e3ff;
}

#target-detail {
    width: 46;
    height: 1fr;
    margin-left: 1;
    padding: 1 2;
    background: #08131f;
    border: round #17314a;
    overflow: hidden;
}

#target-detail > .panel-title {
    margin-bottom: 1;
}

#target-detail-scroll {
    height: 1fr;
    overflow-y: auto;
}

#target-actions {
    height: 3;
    margin-top: 1;
}

#target-actions Button {
    width: 1fr;
    margin: 0 1 0 0;
}

#console-layout {
    height: 1fr;
}

#console-main {
    width: 1fr;
    height: 1fr;
}

#console-toolbar {
    height: 3;
    margin-bottom: 1;
}

#console-target {
    width: 52;
}

#console-status {
    width: 1fr;
    padding: 1;
    color: #7e90a8;
}

#console-log {
    height: 1fr;
    min-height: 10;
    background: #040a11;
    border: round #1b3b55;
    padding: 0 1;
}

#console-input-row {
    height: 3;
    margin-top: 1;
}

#console-input {
    width: 1fr;
}

#console-send {
    width: 14;
    margin-left: 1;
}

#console-quick {
    height: 3;
    margin-top: 1;
}

.quick-command {
    width: 1fr;
    margin-right: 1;
    min-width: 8;
}

#console-side {
    width: 43;
    height: 1fr;
    margin-left: 1;
}

#console-context {
    width: 1fr;
    height: 1fr;
    padding: 1 2;
    background: #07121d;
    border: round #17314a;
    overflow-y: auto;
}

#credentials-layout {
    height: 1fr;
}

#credentials-table,
#events-table {
    height: 1fr;
}

#events-layout {
    height: 1fr;
}

#events-summary {
    height: auto;
    min-height: 5;
    padding: 1;
    margin-bottom: 1;
    background: #081420;
    border: round #17314a;
}

.section-eyebrow {
    color: #6e8198;
}

#error-line {
    color: #ff6683;
}
"""


def _text(value: Any, limit: int = 500) -> str:
    raw = "" if value is None else str(value)
    raw = " ".join(raw.replace("\r", " ").replace("\n", " ").split())
    return raw if len(raw) <= limit else raw[: limit - 1] + "\u2026"


def _stamp(value: Any) -> str:
    raw = str(value or "")
    if "T" in raw and len(raw) >= 19:
        return raw[11:19]
    if len(raw) >= 8:
        return raw[-8:]
    return raw or "--:--:--"


def _short_ts(value: Any) -> str:
    raw = str(value or "")
    if "T" in raw:
        return raw[:19].replace("T", " ")
    return _text(raw, 24)


def _severity_style(value: str) -> str:
    return STATUS_STYLES.get(value.lower(), "#9fb1c7")


def _os_key(target: Dict[str, Any]) -> str:
    os_type = str(target.get("os_type") or "").lower()
    # `icon_file` carries the OS icon (win11-icon.png, linux-icon.png, …);
    # `icon_state` is the logical operator state and says nothing about the OS.
    haystack = " ".join(
        str(target.get(key) or "")
        for key in ("os_type", "os_version", "icon_file")
    ).lower()
    if any(token in haystack for token in ("darwin", "macos", "osx")):
        return "darwin"
    if "windows" in haystack or os_type.startswith("win"):
        return "windows"
    if any(
        token in haystack
        for token in ("linux", "ubuntu", "debian", "centos", "fedora")
    ):
        return "linux"
    if "bsd" in haystack:
        return "freebsd"
    return "unknown"


def _device_profile(target: Dict[str, Any]) -> tuple[str, str, str]:
    return DEVICE_PROFILES[_os_key(target)]


def _device_badge(target: Dict[str, Any]) -> Text:
    symbol, code, color = _device_profile(target)
    text = Text(justify="center")
    text.append(symbol + "\n", style=f"bold {color}")
    text.append(code, style="bold #6f829b")
    return text


def _device_title(target: Dict[str, Any]) -> Text:
    symbol, _, color = _device_profile(target)
    text = Text()
    text.append(symbol + "  ", style=f"bold {color}")
    text.append(target.get("hostname") or "unknown", style="bold #e3edf9")
    return text


def _status_chip(value: Any) -> Text:
    status = str(value or "unknown").lower()
    style = STATUS_STYLES.get(status, "#9fb1c7")
    text = Text()
    text.append("\u25cf ", style=style)
    text.append(status.upper(), style=style)
    return text


def _target_haystack(target: Dict[str, Any]) -> str:
    return " ".join(
        str(target.get(key, ""))
        for key in (
            "hostname",
            "ip",
            "username",
            "os_type",
            "os_version",
            "target_type",
            "integrity",
            "status",
            "tags",
        )
    ).lower()


class TargetCard(ListItem):
    def __init__(self, target: Dict[str, Any]) -> None:
        self.target = target
        self.target_id = str(target.get("id") or "")
        hostname = _text(target.get("hostname") or "unknown", 48)
        target_type = _text(
            target.get("target_type") or target.get("os_type"), 28
        )
        title = Text()
        title.append(hostname, style="bold #e3edf9")
        title.append("  /  ", style="#33475f")
        title.append(target_type, style="#6f829b")

        address = Text()
        address.append(_text(target.get("ip") or "--", 20), style="#45e3ff")
        address.append("  |  ", style="#33475f")
        os_version = " ".join(
            item
            for item in (
                str(target.get("os_type") or "unknown"),
                str(target.get("os_version") or ""),
                str(target.get("arch") or ""),
            )
            if item
        )
        address.append(_text(os_version, 52), style="#b7c6da")

        context = Text()
        context.append(
            _text(target.get("username") or "no identity", 28),
            style="#dce9f8",
        )
        services = len(target.get("services") or [])
        metrics = (
            (services, "svc"),
            (int(target.get("task_total") or 0), "tasks"),
            (int(target.get("credential_count") or 0), "creds"),
        )
        for value, label in metrics:
            context.append("  |  ", style="#33475f")
            style = "#7e90a8" if value else "#3e526a"
            context.append(f"{value} {label}", style=style)

        side = Text()
        side.append_text(_status_chip(target.get("status")))
        side.append("\n")
        integrity = str(target.get("integrity") or "unknown").upper()
        side.append(
            _text(integrity, 16), style=_severity_style(integrity.lower())
        )
        side.append("\n")
        side.append("seen ", style="#33475f")
        side.append(_stamp(target.get("last_seen")), style="#50647d")

        body = Horizontal(
            Static(
                _device_badge(target),
                classes="device-badge",
            ),
            Vertical(
                Static(title, classes="target-title"),
                Static(address, classes="target-subtitle"),
                Static(context, classes="target-context"),
                classes="target-main",
            ),
            Static(side, classes="target-side"),
            classes="target-card-body",
        )
        super().__init__(body)


class EmptyCard(ListItem):
    target_id = ""

    def __init__(self, message: str) -> None:
        super().__init__(Static(message, classes="empty-target-text"))
        self.disabled = True
        self.add_class("empty-target-card")


class LoginScreen(Screen):
    BINDINGS = [Binding("ctrl+q", "app.quit", "Quit", show=True)]

    def compose(self) -> ComposeResult:
        with Container(id="login-wrap"):
            with Container(id="login-card"):
                yield Static("NEXSHELL", id="login-brand")
                yield Static("OPERATOR TERMINAL", id="login-subtitle")
                yield Label("Control server", classes="field-label")
                yield Input(
                    value=os.environ.get(
                        "NEXSHELL_TUI_URL", self.app.api.base_url
                    ),
                    id="login-server",
                    placeholder="http://127.0.0.1:8000",
                )
                yield Label("Username", classes="field-label")
                yield Input(
                    value=os.environ.get("NEXSHELL_TUI_USERNAME", "admin"),
                    id="login-username",
                    placeholder="operator",
                )
                yield Label("Password", classes="field-label")
                yield Input(
                    value=os.environ.get("NEXSHELL_TUI_PASSWORD", ""),
                    id="login-password",
                    password=True,
                    placeholder="password",
                )
                yield Static("", id="login-error")
                yield Button(
                    "Authenticate", id="login-button", variant="primary"
                )
                yield Static(
                    "Encrypted local session | Ctrl+Q to quit",
                    id="login-foot",
                )
        yield Footer()

    def on_mount(self) -> None:
        if os.environ.get("NEXSHELL_TUI_PASSWORD"):
            self.query_one("#login-button", Button).focus()
        else:
            self.query_one("#login-username", Input).focus()

    @on(Input.Submitted, "#login-password")
    def submit_login(self) -> None:
        self.authenticate()

    @on(Button.Pressed, "#login-button")
    def login_pressed(self) -> None:
        self.authenticate()

    def authenticate(self) -> None:
        username = self.query_one("#login-username", Input).value.strip()
        password = self.query_one("#login-password", Input).value
        server = self.query_one("#login-server", Input).value.strip()
        error = self.query_one("#login-error", Static)
        if not username or not password:
            error.update("Username and password are required.")
            return
        error.update("")
        button = self.query_one("#login-button", Button)
        button.disabled = True
        button.label = "Connecting..."
        self._authenticate(username, password, server)

    @work(exclusive=True)
    async def _authenticate(
        self, username: str, password: str, server: str
    ) -> None:
        button = self.query_one("#login-button", Button)
        try:
            await self.app.api.configure(server)
            result = await self.app.api.login(username, password)
            await self.app.finish_login(
                result.get("username", username),
                result.get("role", "operator"),
            )
        except Exception as exc:
            self.query_one("#login-error", Static).update(_text(exc, 240))
            button.disabled = False
            button.label = "Authenticate"

class OperatorScreen(Screen):
    BINDINGS = [
        Binding("ctrl+r", "refresh_all", "Refresh", show=True),
        Binding("ctrl+l", "logout", "Logout", show=True),
        Binding("ctrl+q", "app.quit", "Quit", show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.targets: List[Dict[str, Any]] = []
        self.events: List[Dict[str, Any]] = []
        self.credentials: List[Dict[str, Any]] = []
        self.decisions: List[Dict[str, Any]] = []
        self.summary: Dict[str, Any] = {}
        self.target_map: Dict[str, Dict[str, Any]] = {}
        self.console_target_id = ""
        self.console_tasks: List[Dict[str, Any]] = []
        self.console_signature: Optional[tuple] = None
        self.select_signature: Optional[tuple] = None
        self.overview_signature: Optional[tuple] = None
        self.targets_signature: Optional[tuple] = None
        self.decisions_signature: Optional[tuple] = None
        self.events_signature: Optional[tuple] = None
        self.credentials_signature: Optional[tuple] = None
        self.sync_label = "waiting for first sync"

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="operator"):
            with Vertical(id="rail"):
                yield Static("NEXSHELL", id="brand")
                yield Static("OPERATOR TERMINAL", id="brand-sub")
                yield Static("", id="connection")
                yield Static("", id="rail-summary")
                yield Button(
                    "Refresh data", id="refresh-all", classes="rail-button"
                )
                yield Button(
                    "Disconnect", id="logout", classes="rail-button"
                )
            with Vertical(id="workspace"):
                with TabbedContent(initial="tab-overview", id="tabs"):
                    with TabPane("Overview", id="tab-overview"):
                        with VerticalScroll(id="overview"):
                            yield Static("", id="overview-hero")
                            with Grid(id="stats-grid"):
                                yield Static("", id="stat-targets", classes="stat")
                                yield Static("", id="stat-tasks", classes="stat")
                                yield Static("", id="stat-services", classes="stat")
                                yield Static("", id="stat-creds", classes="stat")
                                yield Static("", id="stat-findings", classes="stat")
                                yield Static("", id="stat-hosts", classes="stat")
                            with Horizontal(id="overview-body"):
                                with Vertical(id="overview-left"):
                                    with Horizontal(classes="panel-head"):
                                        yield Static(
                                            "TARGET FABRIC",
                                            classes="panel-title",
                                        )
                                        yield Static(
                                            "",
                                            id="overview-target-count",
                                            classes="panel-meta",
                                        )
                                    yield ListView(id="overview-targets")
                                with Vertical(id="overview-right"):
                                    with Horizontal(classes="panel-head"):
                                        yield Static(
                                            "NEXT BEST ACTIONS",
                                            classes="panel-title",
                                        )
                                        yield Static(
                                            "",
                                            id="decisions-count",
                                            classes="panel-meta",
                                        )
                                    yield DataTable(id="overview-decisions")
                    with TabPane("Command", id="tab-command"):
                        with Horizontal(id="console-layout"):
                            with Vertical(id="console-main"):
                                with Horizontal(id="console-toolbar"):
                                    yield Select(
                                        [],
                                        id="console-target",
                                        prompt="Select target",
                                    )
                                    yield Static(
                                        "No target selected",
                                        id="console-status",
                                    )
                                yield RichLog(
                                    id="console-log",
                                    wrap=True,
                                    highlight=True,
                                    markup=False,
                                )
                                with Horizontal(id="console-input-row"):
                                    yield Input(
                                        placeholder=(
                                            "Queue a shell command and press Enter"
                                        ),
                                        id="console-input",
                                    )
                                    yield Button(
                                        "Queue",
                                        id="console-send",
                                        variant="primary",
                                    )
                                with Horizontal(id="console-quick"):
                                    for index, command in enumerate(
                                        (
                                            "whoami",
                                            "hostname",
                                            "id",
                                            "ip addr",
                                            "uname -a",
                                        )
                                    ):
                                        yield Button(
                                            command,
                                            id=f"quick-{index}",
                                            classes="quick-command",
                                        )
                            with Vertical(id="console-side"):
                                with Horizontal(classes="panel-head"):
                                    yield Static(
                                        "TARGET CONTEXT",
                                        classes="panel-title",
                                    )
                                    yield Static(
                                        "",
                                        id="context-meta",
                                        classes="panel-meta",
                                    )
                                with VerticalScroll(id="console-context"):
                                    yield Static(
                                        "Select a target to view its "
                                        "operational context.",
                                        id="context-body",
                                    )
                    with TabPane("Targets", id="tab-targets"):
                        with Horizontal(id="targets-layout"):
                            with Vertical(id="targets-left"):
                                with Horizontal(id="targets-head"):
                                    yield Static(
                                        "TARGET INVENTORY",
                                        classes="panel-title",
                                    )
                                    yield Static(
                                        "",
                                        id="targets-count",
                                        classes="panel-meta",
                                    )
                                yield Input(
                                    placeholder=(
                                        "Search host, address, identity, "
                                        "platform, tag, or status"
                                    ),
                                    id="target-search",
                                )
                                yield ListView(id="targets-list")
                            with Vertical(id="target-detail"):
                                yield Static(
                                    "TARGET DOSSIER",
                                    classes="panel-title",
                                )
                                with VerticalScroll(id="target-detail-scroll"):
                                    yield Static(
                                        "Select a target to inspect it.",
                                        id="target-detail-body",
                                    )
                                with Horizontal(id="target-actions"):
                                    yield Button(
                                        "Open command center",
                                        id="open-console",
                                        variant="primary",
                                    )
                                    yield Button(
                                        "Refresh",
                                        id="refresh-targets",
                                    )
                    with TabPane("Credentials", id="tab-credentials"):
                        with Vertical(id="credentials-layout"):
                            with Horizontal(classes="panel-head"):
                                yield Static(
                                    "CREDENTIAL VAULT",
                                    classes="panel-title",
                                )
                                yield Static(
                                    "",
                                    id="credentials-count",
                                    classes="panel-meta",
                                )
                            yield DataTable(id="credentials-table")
                    with TabPane("Activity", id="tab-events"):
                        with Vertical(id="events-layout"):
                            yield Static("", id="events-summary")
                            yield DataTable(id="events-table")
        yield Footer()

    def on_mount(self) -> None:
        for table_id, columns in (
            (
                "overview-decisions",
                (("Action", 29), ("Risk", 8), ("Score", 6)),
            ),
            (
                "credentials-table",
                (
                    ("Type", 14), ("Username", 24), ("Domain", 16),
                    ("Source", 28), ("Verified", 9),
                ),
            ),
            (
                "events-table",
                (
                    ("Time", 10), ("Severity", 10), ("Type", 22),
                    ("Source", 16), ("Message", 60),
                ),
            ),
        ):
            table = self.query_one(f"#{table_id}", DataTable)
            table.cursor_type = "row"
            table.zebra_stripes = True
            if table_id == "overview-decisions":
                table.cell_padding = 0
            for column, width in columns:
                table.add_column(
                    column, key=column.lower(), width=width
                )
        self.query_one("#connection", Static).update(self._connection_text())
        self.query_one("#rail-summary", Static).update(
            Text("Awaiting telemetry...", style="#6f829b")
        )
        self.refresh_all()
        self.set_interval(8.0, self.refresh_all)
        self.set_interval(2.5, self.poll_console)

    @property
    def api(self) -> NexShellClient:
        return self.app.api

    def _connection_text(self) -> Text:
        color = "#4de4a4" if self.app.api.token else "#ff6683"
        text = Text()
        text.append("* ", style=color)
        text.append("CONNECTED\n", style=f"bold {color}")
        text.append(f"{self.app.username or 'operator'}\n", style="#dce9f8")
        text.append(self.app.api.base_url, style="#6f829b")
        return text

    @work(exclusive=True, group="refresh")
    async def refresh_all(self) -> None:
        results = await asyncio.gather(
            self.api.summary(),
            self.api.targets(),
            self.api.events(),
            self.api.credentials(),
            self.api.decisions(),
            return_exceptions=True,
        )
        for result in results:
            if (
                isinstance(result, NexShellAPIError)
                and result.status_code in (401, 403)
            ):
                self._expire_session()
                return
        summary, target_payload, event_payload, cred_payload, decisions = results
        errors = [item for item in results if isinstance(item, Exception)]
        if isinstance(summary, dict):
            self.summary = summary
        if isinstance(target_payload, dict):
            self.targets = target_payload.get("targets", []) or []
        if isinstance(event_payload, dict):
            self.events = event_payload.get("events", []) or []
        if isinstance(cred_payload, dict):
            self.credentials = cred_payload.get("credentials", []) or []
        if isinstance(decisions, list):
            self.decisions = decisions
        self.target_map = {
            str(target.get("id")): target for target in self.targets
        }
        self.sync_label = datetime.now().strftime("synced %H:%M:%S")
        await self._render_overview()
        await self._render_targets()
        self._render_credentials()
        self._render_events()
        self._populate_console_targets()
        self._update_rail()
        self.query_one("#connection", Static).update(self._connection_text())
        if errors:
            self.app.notify(_text(errors[0], 220), title="Sync warning", severity="warning")

    def _expire_session(self) -> None:
        self.api.set_token(None)
        self.app.notify(
            "Session expired. Authenticate again.",
            title="Authentication",
            severity="error",
        )
        self.app.switch_screen(LoginScreen())

    def _update_rail(self) -> None:
        targets = self.summary.get("targets", {}) if self.summary else {}
        tasks = self.summary.get("tasks", {}) if self.summary else {}
        text = Text()
        text.append("OPERATIONAL POSTURE\n", style="bold #6f829b")
        text.append(str(targets.get("total", 0)), style="bold #4de4a4")
        text.append(" targets\n", style="#8ca0b8")
        text.append(str(targets.get("active", 0)), style="bold #4de4a4")
        text.append(" active  ", style="#8ca0b8")
        text.append(str(targets.get("dead", 0)), style="bold #ff6683")
        text.append(" dead\n", style="#8ca0b8")
        text.append(str(tasks.get("total", 0)), style="bold #6ee7ff")
        text.append(" tasks recorded\n\n", style="#8ca0b8")
        text.append("DEVICE MIX\n", style="bold #6f829b")
        by_os = targets.get("by_os", {})
        for key, label in (
            ("windows", "WINDOWS"),
            ("linux", "LINUX"),
            ("darwin", "MACOS"),
        ):
            symbol, code, color = DEVICE_PROFILES[key]
            count = int(by_os.get(key, 0) or 0)
            if key == "darwin":
                count += int(by_os.get("macos", 0) or 0)
                count += int(by_os.get("osx", 0) or 0)
            text.append(f"{symbol} ", style=f"bold {color}")
            text.append(f"{label:<9}", style="#6f829b")
            text.append(str(count), style="bold #dce9f8")
            text.append("\n")
        text.append(self.sync_label + "\n", style="#50647d")
        self.query_one("#rail-summary", Static).update(text)

    async def _render_overview(self) -> None:
        if not self.summary:
            return
        targets = self.summary.get("targets", {})
        tasks = self.summary.get("tasks", {})
        services = self.summary.get("services", {})
        creds = self.summary.get("credentials", {})
        findings = self.summary.get("findings", {})
        hosts = self.summary.get("hosts", {})
        operation = self.summary.get("operation", {})
        hero = Text()
        hero.append(
            operation.get("name") or "NO ACTIVE OPERATION",
            style="bold #dce9f8",
        )
        hero.append("  |  ", style="#33475f")
        hero.append(
            operation.get("client") or "internal engagement", style="#7e90a8"
        )
        hero.append("\n")
        hero.append(
            f"NexShell {self.summary.get('version', '3.0.0')}",
            style="#6ee7ff",
        )
        hero.append(
            f"  |  {self.sync_label}  |  {operation.get('status', 'idle')}",
            style="#50647d",
        )
        self.query_one("#overview-hero", Static).update(hero)
        self._stat(
            "#stat-targets",
            "TARGETS",
            targets.get("total", 0),
            f"{targets.get('active', 0)} active",
        )
        self._stat(
            "#stat-tasks",
            "TASKS",
            tasks.get("total", 0),
            f"{tasks.get('by_status', {}).get('pending', 0)} pending",
        )
        self._stat(
            "#stat-services",
            "SERVICES",
            services.get("total", 0),
            f"{services.get('open', 0)} open",
        )
        self._stat(
            "#stat-creds",
            "CREDENTIALS",
            creds.get("total", 0),
            f"{len(creds.get('by_type', {}))} types",
        )
        self._stat(
            "#stat-findings",
            "FINDINGS",
            findings.get("total", 0),
            f"{findings.get('by_severity', {}).get('critical', 0)} critical",
        )
        self._stat(
            "#stat-hosts",
            "HOSTS",
            hosts.get("total", 0),
            f"{hosts.get('in_scope', 0)} in scope",
        )
        count_text = Text()
        count_text.append(str(len(self.targets)), style="bold #dce9f8")
        count_text.append(" devices", style="#6f829b")
        count_text.append("  |  ", style="#33475f")
        count_text.append(
            f"{targets.get('active', 0)} online", style="#4de4a4"
        )
        self.query_one("#overview-target-count", Static).update(count_text)
        signature = self._target_signature(self.targets[:30])
        if signature != self.overview_signature:
            await self._replace_target_cards(
                "overview-targets",
                self.targets[:30],
                "No agents have beaconed yet.",
                preserve=True,
            )
            self.overview_signature = signature
        self._render_decisions()

    @staticmethod
    def _target_signature(
        targets: List[Dict[str, Any]]
    ) -> tuple[Any, ...]:
        return tuple(
            (
                target.get("id"),
                target.get("hostname"),
                target.get("ip"),
                target.get("username"),
                target.get("os_type"),
                target.get("os_version"),
                target.get("arch"),
                target.get("status"),
                target.get("integrity"),
                target.get("target_type"),
                target.get("last_seen"),
                target.get("task_total"),
                target.get("credential_count"),
                len(target.get("services") or []),
                tuple(target.get("tags") or []),
            )
            for target in targets
        )

    @staticmethod
    def _highlighted_target_id(list_view: ListView) -> str:
        item = list_view.highlighted_child
        if item is None:
            return ""
        return str(getattr(item, "target_id", "") or "")

    async def _replace_target_cards(
        self,
        list_id: str,
        targets: List[Dict[str, Any]],
        empty_message: str,
        *,
        preserve: bool = False,
    ) -> None:
        list_view = self.query_one(f"#{list_id}", ListView)
        previous = (
            self._highlighted_target_id(list_view) if preserve else ""
        )
        await list_view.remove_children()
        list_view.index = None
        cards: List[ListItem] = [TargetCard(target) for target in targets]
        if not cards:
            cards = [EmptyCard(empty_message)]
        await list_view.extend(cards)
        if cards and targets:
            target_ids = [str(target.get("id")) for target in targets]
            index = 0
            if previous in target_ids:
                index = target_ids.index(previous)
            list_view.index = index
        else:
            list_view.index = None

    def _stat(self, selector: str, label: str, value: Any, detail: str) -> None:
        text = Text()
        text.append(str(value), style="bold #6ee7ff")
        text.append("\n")
        text.append(label, style="bold #6f829b")
        text.append("\n")
        text.append(detail, style="#50647d")
        self.query_one(selector, Static).update(text)

    def _render_decisions(self) -> None:
        self.query_one("#decisions-count", Static).update(
            Text(
                (
                    f"{len(self.decisions)} ranked"
                    if self.decisions
                    else "awaiting telemetry"
                ),
                style="#6f829b",
            )
        )
        signature = tuple(
            (
                action.get("plugin"),
                action.get("title"),
                action.get("risk"),
                action.get("score"),
            )
            for action in self.decisions[:8]
        )
        if signature == self.decisions_signature:
            return
        self.decisions_signature = signature
        table = self.query_one("#overview-decisions", DataTable)
        table.clear(columns=False)
        table.show_cursor = bool(self.decisions)
        if not self.decisions:
            table.add_row(
                Text("No ranked actions yet", style="#50647d"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                key="decision-empty",
            )
            return
        for index, action in enumerate(self.decisions[:8]):
            risk = str(action.get("risk", "unknown")).lower()
            table.add_row(
                _text(action.get("title") or action.get("plugin"), 28),
                Text(risk.upper(), style=_severity_style(risk)),
                str(action.get("score", "--")),
                key=f"decision-{index}",
            )

    async def _render_targets(self) -> None:
        query = self.query_one("#target-search", Input).value.strip().lower()
        visible = [
            target
            for target in self.targets
            if not query or query in _target_haystack(target)
        ]
        signature = self._target_signature(self.targets) + (query,)
        if signature != self.targets_signature:
            await self._replace_target_cards(
                "targets-list",
                visible,
                "No targets match this search."
                if self.targets
                else "No agents have beaconed yet.",
                preserve=True,
            )
            self.targets_signature = signature
            count_text = Text()
            count_text.append(str(len(visible)), style="bold #dce9f8")
            count_text.append(" of ", style="#50647d")
            count_text.append(str(len(self.targets)), style="bold #8ca0b8")
            count_text.append(" devices", style="#6f829b")
            self.query_one("#targets-count", Static).update(count_text)
        selected = self.selected_target_id()
        if selected:
            self._render_target_detail(selected)
        else:
            self.query_one("#target-detail-body", Static).update(
                Text("Select a target to inspect it.", style="#50647d")
            )

    def selected_target_id(self) -> str:
        return self._highlighted_target_id(
            self.query_one("#targets-list", ListView)
        )

    def _render_target_detail(self, target_id: str) -> None:
        target = self.target_map.get(target_id)
        detail = self.query_one("#target-detail-body", Static)
        if not target:
            detail.update(
                Text("Select a target to inspect it.", style="#50647d")
            )
            return
        detail.update(self._target_text(target))

    def _target_text(self, target: Dict[str, Any]) -> Text:
        text = Text()
        text.append_text(_device_title(target))
        text.append("\n")
        text.append(
            _text(target.get("target_type") or "unclassified asset", 44),
            style="bold #6f829b",
        )
        text.append("\n")
        text.append(_text(target.get("ip") or "--", 24), style="#45e3ff")
        text.append("  |  ", style="#33475f")
        text.append(
            _text(
                " ".join(
                    item
                    for item in (
                        str(target.get("os_type") or "unknown"),
                        str(target.get("os_version") or ""),
                        str(target.get("arch") or ""),
                    )
                    if item
                ),
                24,
            ),
            style="#8ca0b8",
        )
        text.append("\n\n")
        text.append_text(_status_chip(target.get("status")))
        text.append("  |  ", style="#33475f")
        integrity = str(target.get("integrity") or "medium").lower()
        text.append(
            f"{integrity.upper()} INTEGRITY",
            style=_severity_style(integrity),
        )
        text.append("\n\n")
        for label, value in (
            ("User", target.get("username")),
            ("Type", target.get("target_type")),
            ("Arch", target.get("arch")),
            ("Last seen", _short_ts(target.get("last_seen"))),
            ("First seen", _short_ts(target.get("first_seen"))),
            ("Beacons", target.get("beacon_count")),
            ("Tasks", target.get("task_total")),
            ("Credentials", target.get("credential_count")),
            ("Findings", len(target.get("findings") or [])),
        ):
            text.append(f"{label:<13}", style="#50647d")
            text.append(f"{_text(value, 80) or '--'}\n", style="#b8c8dc")
        tags = target.get("tags") or []
        if tags:
            text.append("\nTAGS\n", style="bold #6f829b")
            text.append(", ".join(_text(tag, 30) for tag in tags) + "\n", style="#6ee7ff")
        services = target.get("services") or []
        if services:
            text.append("\nSERVICES\n", style="bold #6f829b")
            for service in services[:14]:
                port = service.get("port", "")
                protocol = service.get("protocol", "tcp")
                name = service.get("service") or "unknown"
                version = service.get("version") or ""
                text.append(f"{port}/{protocol:<4} ", style="#45e3ff")
                text.append(f"{_text(name, 20):<20} ", style="#b8c8dc")
                text.append(_text(version, 28) + "\n", style="#50647d")
        metadata = target.get("metadata") or {}
        shown = {
            "agent_id", "hostname", "ip", "user", "username", "os",
            "os_version", "arch", "integrity", "target_type",
            "connection_port", "tags", "services", "sleep", "jitter",
        }
        extras = [
            (key, value)
            for key, value in metadata.items()
            if key not in shown
            and isinstance(value, (str, int, float, bool))
            and str(value)
        ]
        if extras:
            text.append("\nMETADATA\n", style="bold #6f829b")
            for key, value in extras[:10]:
                text.append(f"{_text(key, 24):<25}", style="#50647d")
                text.append(f"{_text(value, 60)}\n", style="#8ca0b8")
        return text

    def _populate_console_targets(self) -> None:
        select = self.query_one("#console-target", Select)
        if not self.targets:
            select.set_options([])
            self.select_signature = ()
            self.console_target_id = ""
            self.query_one("#console-status", Static).update(
                Text("No agents have beaconed yet.", style="#ffc557")
            )
            self.query_one("#context-meta", Static).update(
                Text("--", style="#33475f")
            )
            self._sync_quick_commands(None)
            return
        options = []
        for target in self.targets:
            symbol, _, _ = _device_profile(target)
            hostname = target.get("hostname") or "unknown"
            address = target.get("ip") or "--"
            options.append(
                (f"{symbol} {hostname} | {address}", str(target.get("id")))
            )
        signature = tuple(value for _, value in options)
        if signature != self.select_signature:
            current = self.console_target_id
            select.set_options(options)
            valid = {value for _, value in options}
            if current not in valid:
                current = options[0][1]
                self.console_target_id = current
            select.value = current
            self.select_signature = signature
        target = self.target_map.get(self.console_target_id)
        if target:
            self._sync_console_target(target)

    def _sync_console_target(self, target: Dict[str, Any]) -> None:
        symbol, code, color = _device_profile(target)
        status = Text()
        status.append(symbol + "  ", style=f"bold {color}")
        status.append(_text(target.get("hostname") or "unknown", 30), style="bold #e3edf9")
        status.append(f"  /  {code}", style=f"bold {color}")
        status.append("  |  ", style="#33475f")
        status.append_text(_status_chip(target.get("status")))
        self.query_one("#console-status", Static).update(status)
        meta = Text()
        meta.append(code, style=f"bold {color}")
        meta.append(" / ", style="#33475f")
        meta.append(
            _text(target.get("arch") or "unknown", 12).upper(),
            style="#50647d",
        )
        self.query_one("#context-meta", Static).update(meta)
        self._sync_quick_commands(target)

    def _sync_quick_commands(
        self, target: Optional[Dict[str, Any]]
    ) -> None:
        key = _os_key(target) if target else "unknown"
        commands = QUICK_COMMANDS.get(key, QUICK_COMMANDS["unknown"])
        for index, command in enumerate(commands):
            try:
                button = self.query_one(f"#quick-{index}", Button)
            except Exception:
                continue
            button.label = command

    @on(Select.Changed, "#console-target")
    def console_target_changed(self, event: Select.Changed) -> None:
        if event.value is Select.BLANK:
            return
        self.console_target_id = str(event.value)
        self.console_signature = None
        self.console_tasks = []
        self._render_console_context()
        self.load_console()

    def load_console(self) -> None:
        if not self.console_target_id:
            return
        self._fetch_console(self.console_target_id)

    @work(exclusive=True, group="console")
    async def _fetch_console(self, target_id: str) -> None:
        try:
            payload = await self.api.tasks(target_id)
        except Exception as exc:
            self._handle_error(exc)
            return
        if target_id != self.console_target_id:
            return
        self.console_tasks = payload.get("tasks", []) or []
        self._render_console()
        self._render_console_context()

    def poll_console(self) -> None:
        try:
            if self.query_one("#tabs", TabbedContent).active != "tab-command":
                return
        except Exception:
            return
        self.load_console()

    def _render_console(self) -> None:
        log = self.query_one("#console-log", RichLog)
        signature = tuple(
            (
                task.get("id"),
                task.get("status"),
                len(str(task.get("output") or "")),
                task.get("finished_at"),
            )
            for task in self.console_tasks
        )
        if signature == self.console_signature:
            return
        self.console_signature = signature
        log.clear()
        if not self.console_tasks:
            log.write(
                Text(
                    "No tasks for this target. Type a command below to begin.",
                    style="#50647d",
                )
            )
            return
        for task in reversed(self.console_tasks):
            header = Text()
            header.append(
                f"[{_stamp(task.get('created_at'))}] ", style="#50647d"
            )
            header.append(
                str(task.get("task_type") or "shell").upper(),
                style="bold #8d6bff",
            )
            status = str(task.get("status") or "unknown").lower()
            header.append(f"  {status.upper()}", style=_severity_style(status))
            header.append(
                f"  {task.get('id') or ''}", style="#50647d"
            )
            log.write(header)
            command = Text()
            command.append("> ", style="bold #4de4a4")
            command.append(
                _text(task.get("command"), 2000), style="bold #dce9f8"
            )
            log.write(command)
            output = str(task.get("output") or "")
            if output:
                log.write(Text.from_ansi(output[:12000]))
            elif status in {"pending", "queued", "running"}:
                log.write(
                    Text(
                        "  awaiting agent result...", style="#ffc557"
                    )
                )
            log.write(Text(""))

    def _render_console_context(self) -> None:
        target = self.target_map.get(self.console_target_id)
        body = self.query_one("#context-body", Static)
        if not target:
            body.update(
                Text(
                    "Select a target to view its operational context.",
                    style="#50647d",
                )
            )
            self.query_one("#context-meta", Static).update(
                Text("--", style="#33475f")
            )
            self._sync_quick_commands(None)
            return
        body.update(self._target_text(target))
        self._sync_console_target(target)

    def queue_current(self) -> None:
        if not self.console_target_id:
            self.app.notify(
                "Select a target before queueing a command.",
                title="No target",
                severity="warning",
            )
            return
        field = self.query_one("#console-input", Input)
        command = field.value.strip()
        if not command:
            return
        field.value = ""
        field.focus()
        self._queue_command(self.console_target_id, command)

    @work(exclusive=True, group="queue")
    async def _queue_command(self, target_id: str, command: str) -> None:
        try:
            result = await self.api.queue(target_id, command)
        except Exception as exc:
            self._handle_error(exc)
            return
        task_id = result.get("task_id", "")
        self.app.notify(
            f"Queued {command} ({task_id})",
            title="Command queued",
            severity="information",
        )
        self.console_signature = None
        self._fetch_console(target_id)

    def _render_credentials(self) -> None:
        verified = sum(
            1 for credential in self.credentials if credential.get("verified")
        )
        count_text = Text()
        count_text.append(str(len(self.credentials)), style="bold #dce9f8")
        count_text.append(" stored", style="#6f829b")
        count_text.append("  |  ", style="#33475f")
        count_text.append(f"{verified} verified", style="#4de4a4")
        self.query_one("#credentials-count", Static).update(count_text)
        signature = tuple(
            (
                credential.get("id"),
                credential.get("username"),
                credential.get("cred_type"),
                credential.get("verified"),
            )
            for credential in self.credentials
        )
        if signature == self.credentials_signature:
            return
        self.credentials_signature = signature
        table = self.query_one("#credentials-table", DataTable)
        table.clear(columns=False)
        table.show_cursor = bool(self.credentials)
        if not self.credentials:
            table.add_row(
                Text("No credentials captured yet", style="#50647d"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                key="credential-empty",
            )
            return
        for index, credential in enumerate(self.credentials):
            verified = bool(credential.get("verified"))
            table.add_row(
                _text(credential.get("cred_type"), 18),
                _text(credential.get("username"), 32),
                _text(credential.get("domain"), 24),
                _text(credential.get("source"), 36),
                Text(
                    "YES" if verified else "NO",
                    style="#4de4a4" if verified else "#ffc557",
                ),
                key=str(credential.get("id") or f"cred-{index}"),
            )

    def _render_events(self) -> None:
        signature = tuple(
            (event.get("id"), event.get("severity"), event.get("ts"))
            for event in self.events[:200]
        )
        self.query_one("#events-summary", Static).update(
            Text.assemble(
                (f"{len(self.events)} recent events", "bold #dce9f8"),
                ("  |  ", "#33475f"),
                (self.sync_label, "#50647d"),
            )
        )
        if signature == self.events_signature:
            return
        self.events_signature = signature
        table = self.query_one("#events-table", DataTable)
        table.clear(columns=False)
        table.show_cursor = bool(self.events)
        if not self.events:
            table.add_row(
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                Text("--", style="#33475f"),
                Text("No activity recorded yet", style="#50647d"),
                key="event-empty",
            )
            return
        for event in self.events:
            severity = str(event.get("severity", "info")).lower()
            table.add_row(
                _stamp(event.get("ts")),
                Text(severity.upper(), style=_severity_style(severity)),
                _text(event.get("type"), 28),
                _text(event.get("source") or event.get("operator"), 20),
                _text(event.get("message"), 120),
                key=f"{event.get('id')}:{event.get('ts')}",
            )

    def _handle_error(self, exc: Exception) -> None:
        if (
            isinstance(exc, NexShellAPIError)
            and exc.status_code in (401, 403)
        ):
            self._expire_session()
            return
        self.app.notify(_text(exc, 240), title="API error", severity="error")

    def open_console(self, target_id: str) -> None:
        if target_id not in self.target_map:
            return
        self.console_target_id = target_id
        select = self.query_one("#console-target", Select)
        select.value = target_id
        self.query_one("#tabs", TabbedContent).active = "tab-command"
        self._render_console_context()
        self.load_console()
        self.query_one("#console-input", Input).focus()

    @on(ListView.Selected, "#overview-targets")
    def overview_target_selected(self, event: ListView.Selected) -> None:
        target_id = str(getattr(event.item, "target_id", "") or "")
        if target_id:
            self.open_console(target_id)

    @on(ListView.Highlighted, "#targets-list")
    def target_selected(self, event: ListView.Highlighted) -> None:
        target_id = str(getattr(event.item, "target_id", "") or "")
        if target_id:
            self._render_target_detail(target_id)

    @on(Input.Changed, "#target-search")
    async def filter_targets(self) -> None:
        self.targets_signature = None
        await self._render_targets()

    @on(Input.Submitted, "#console-input")
    def console_submitted(self) -> None:
        self.queue_current()

    @on(Button.Pressed, "#console-send")
    def console_send(self) -> None:
        self.queue_current()

    @on(Button.Pressed, ".quick-command")
    def quick_command(self, event: Button.Pressed) -> None:
        self.query_one("#console-input", Input).value = str(event.button.label)
        self.queue_current()

    @on(Button.Pressed, "#open-console")
    def open_selected_console(self) -> None:
        target_id = self.selected_target_id()
        if target_id:
            self.open_console(target_id)

    @on(Button.Pressed, "#refresh-all")
    def refresh_pressed(self) -> None:
        self.refresh_all()

    @on(Button.Pressed, "#refresh-targets")
    def refresh_targets_pressed(self) -> None:
        self.refresh_all()

    @on(Button.Pressed, "#logout")
    def logout_pressed(self) -> None:
        self.action_logout()

    @on(TabbedContent.TabActivated)
    def tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if event.pane is not None and event.pane.id == "tab-command":
            self.load_console()
            self.query_one("#console-input", Input).focus()

    def action_refresh_all(self) -> None:
        self.refresh_all()

    def action_logout(self) -> None:
        self.app.logout()


class NexShellTUI(App):
    TITLE = "NexShell"
    SUB_TITLE = "Operator Terminal"
    CSS = CSS
    BINDINGS = [Binding("ctrl+q", "quit", "Quit", show=True)]

    def __init__(self, client: Optional[NexShellClient] = None):
        super().__init__()
        self.api = client or NexShellClient()
        self.username = ""

    async def on_mount(self) -> None:
        if self.api.token:
            try:
                profile = await asyncio.wait_for(self.api.me(), 2.0)
                self.username = profile.get("username", "")
                self.sub_title = f"{self.username} | C2 operator"
            except Exception:
                pass
            self.push_screen(OperatorScreen())
        else:
            self.push_screen(LoginScreen())

    async def finish_login(self, username: str, role: str) -> None:
        self.username = username
        self.sub_title = f"{username} | C2 operator"
        self.switch_screen(OperatorScreen())
        self.notify(
            f"Connected as {username}",
            title="Operator authenticated",
            severity="information",
        )

    def logout(self) -> None:
        self.api.set_token(None)
        self.username = ""
        self.sub_title = "Operator Terminal"
        self.switch_screen(LoginScreen())

    async def on_unmount(self) -> None:
        await self.api.close()


def main(argv: Optional[List[str]] = None) -> None:
    parser = ArgumentParser(
        prog="nexshell-tui",
        description="NexShell C2 interactive operator terminal",
    )
    parser.add_argument(
        "--url",
        default=None,
        help="C2 server URL (default: NEXSHELL_TUI_URL or http://127.0.0.1:8000)",
    )
    args = parser.parse_args(argv)
    client = NexShellClient(base_url=args.url) if args.url else NexShellClient()
    NexShellTUI(client=client).run()


if __name__ == "__main__":
    main()

