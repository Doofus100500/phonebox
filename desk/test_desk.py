import tempfile
import threading
import unittest
from pathlib import Path


class DeskTests(unittest.TestCase):
    def test_paired_snapshot(self):
        import desk

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "desk"
            desk.init(state)
            server, ticket = desk.server(state, "127.0.0.1", 0, lambda: {"cpu": 2})
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                self.assertEqual(desk.fetch(ticket), {"cpu": 2})
                for update in [{"pin": "0" * 64}, {"key": "wrong"}]:
                    with self.assertRaises((ValueError, PermissionError)):
                        desk.fetch(dict(ticket, **update))
                for method, path in [
                    ("POST", "/v1/status"),
                    ("GET", "/api/settings"),
                    ("GET", "/api/shortcuts"),
                ]:
                    with self.assertRaises(PermissionError):
                        desk.fetch(ticket, method, path)
            finally:
                server.shutdown()
                worker.join()
                server.server_close()

    def test_wall_deadline_closes_socket(self):
        import socket

        import desk

        left, right = socket.socketpair()
        with left, right, desk.wall_deadline(left, 0.05):
            right.settimeout(1)
            self.assertEqual(right.recv(1), b"")

    def test_attention_requires_fresh_known_event(self):
        import desk

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lumi.json"
            self.assertIsNone(desk.attention(path, 1000))
            path.write_text('{"state":"waiting","at":990,"prompt":"private"}')
            self.assertEqual(desk.attention(path, 1000), "waiting")
            self.assertIsNone(desk.attention(path, 1200))
            self.assertIsNone(desk.attention(path, 900))
            path.write_text('{"state":"secret","at":990}')
            self.assertIsNone(desk.attention(path, 1000))

    def test_quota_projection(self):
        import desk

        window = {
            "usedPercent": 30,
            "windowDurationMins": 10080,
            "resetsAt": 1980000000,
            "secret": "private",
        }
        self.assertEqual(
            desk.windows({"rateLimits": {"secondary": window}}),
            [{"minutes": 10080, "remaining": 70, "reset": 1980000000}],
        )
        self.assertEqual(
            desk.windows({"rateLimits": {"primary": {"usedPercent": False}}}), []
        )
