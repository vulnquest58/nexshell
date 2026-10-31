import unittest

from core.event_bus import EventBus


class EventBusTests(unittest.TestCase):
    def setUp(self):
        self.bus = EventBus()

    def test_sync_dispatch(self):
        received = []
        self.bus.on("session.connected", lambda event: received.append(event.data))
        self.bus.emit("session.connected", sync=True, host="10.0.0.1")
        self.assertEqual(received, [{"host": "10.0.0.1"}])

    def test_wildcard_handler(self):
        names = []
        self.bus.on_any(lambda event: names.append(event.name))
        self.bus.emit("loot.found", sync=True, category="credentials")
        self.assertEqual(names, ["loot.found"])

    def test_stop_propagation(self):
        calls = []

        def first(event):
            calls.append("first")
            event.stop()

        def second(event):
            calls.append("second")

        self.bus.on("test.event", first)
        self.bus.on("test.event", second)
        self.bus.emit("test.event", sync=True)
        self.assertEqual(calls, ["first"])

    def test_history_and_clear(self):
        self.bus.emit("one", sync=True)
        self.bus.emit("two", sync=True)
        self.assertEqual(len(self.bus.history()), 2)
        self.assertEqual(len(self.bus.history("one")), 1)
        self.bus.clear_history()
        self.assertEqual(self.bus.history(), [])


if __name__ == "__main__":
    unittest.main()
