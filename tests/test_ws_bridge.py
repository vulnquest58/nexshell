"""Event-loop bridge: worker threads must be able to reach the WebSockets.

``EventBus`` handlers and ``AgentManager`` broadcasts run on worker threads.
They used to call ``asyncio.get_event_loop()`` there, which raises and was
swallowed — so no live event ever reached a dashboard client.
"""

import asyncio
import threading
import time
import unittest

from c2 import loop as c2loop


class _FakeSocket:
    def __init__(self):
        self.sent = []

    async def accept(self):
        return None

    async def send_text(self, payload):
        self.sent.append(payload)


class LoopBridgeTests(unittest.TestCase):
    def setUp(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        c2loop.set_loop(self.loop)
        self.addCleanup(self._stop_loop)

    def _stop_loop(self):
        c2loop.reset_loop()
        # Let any scheduled callback finish before stopping the loop.
        pending = asyncio.run_coroutine_threadsafe(asyncio.sleep(0.05), self.loop)
        try:
            pending.result(timeout=5)
        except Exception:
            pass
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        if not self.loop.is_closed():
            self.loop.close()

    def _wait_for(self, predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def test_submit_runs_coroutine_from_worker_thread(self):
        fake = _FakeSocket()
        self.assertTrue(c2loop.submit(fake.send_text("hello")))
        self.assertTrue(self._wait_for(lambda: fake.sent == ["hello"]))

    def test_call_soon_threadsafe_invokes_callback(self):
        seen = []
        self.assertTrue(c2loop.call_soon_threadsafe(seen.append, "value"))
        self.assertTrue(self._wait_for(lambda: seen == ["value"]))

    def test_submit_without_loop_is_refused_not_raised(self):
        c2loop.reset_loop()
        fake = _FakeSocket()
        self.assertFalse(c2loop.submit(fake.send_text("dropped")))
        self.assertEqual(fake.sent, [])

    def test_event_bus_reaches_gui_client(self):
        from c2.api import ws as ws_module
        from core.event_bus import EventBus

        fake = _FakeSocket()

        async def _connect():
            await ws_module.ws_manager.connect_gui(fake, "client-1")

        asyncio.run_coroutine_threadsafe(_connect(), self.loop).result(timeout=5)
        self.addCleanup(ws_module.ws_manager.gui_clients.pop, "client-1", None)

        # Use an isolated bus so the global handler list is not polluted by
        # other tests, then verify the bridge schedules correctly.
        bus = EventBus()
        from core import event_bus as bus_module
        original = bus_module.bus
        bus_module.bus = bus
        self.addCleanup(setattr, bus_module, "bus", original)

        ws_module.wire_event_bus_to_ws()
        self.addCleanup(bus.shutdown, True)

        bus.emit("probe.event", severity="info", message="hello")
        self.assertTrue(
            self._wait_for(lambda: any("probe.event" in item for item in fake.sent)),
            fake.sent,
        )

    def test_agent_manager_broadcast_from_worker_thread(self):
        from c2.agents.manager import AgentManager

        fake = _FakeSocket()
        manager = AgentManager(db=None)
        manager.add_gui_client("gui-1", fake)

        worker = threading.Thread(target=manager._broadcast,
                                  args=({'type': 'probe'},))
        worker.start()
        worker.join()
        self.assertTrue(self._wait_for(lambda: len(fake.sent) == 1), fake.sent)
        self.assertIn("probe", fake.sent[0])


if __name__ == "__main__":
    unittest.main()
