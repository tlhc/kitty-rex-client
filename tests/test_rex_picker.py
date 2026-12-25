import json
import unittest
from unittest.mock import patch

import rex_list as picker


class PickerTest(unittest.TestCase):
    def test_resume_column_does_not_expose_commands(self):
        block = {"block_id": "b", "creator_name": picker.TERMINAL}
        entry = {"session": {"session_id": "s"}, "view": {"ok": {}},
                 "inventory": {"ok": {"blocks": [block]}}}
        for flags, label in (({"chosen": True, "trusted": True}, "ready"), ({"chosen": True}, "check"),
                             ({"trusted": True}, "none"), (None, "none")):
            with self.subTest(label=label):
                records = [] if flags is None else [dict(flags, command=["private"], env=["KEY=private"])]
                reply = {"ok": {"records": records}}
                entry["blocks"] = {"b": {"size": {"ok": {}}, "status": {"ok": {"records": []}},
                                          "process": {"ok": {}}, "resume": reply}}
                snapshot = picker.FromEnvelopes({"sessions": [entry]})
                self.assertNotIn("private", json.dumps(snapshot))
                row, = picker.Rows(snapshot)
                self.assertEqual(row["resume"], label)
                line = picker.RowLine(row, "1", "test", True, picker.ColumnWidths([row], 90), 90, False)
                self.assertIn("resume:" + label, line)
                self.assertEqual(picker.ColumnWidths([row], 12)[-1], 0)

    def test_unavailable_resume(self):
        for payload in (None, {}, {"records": [None]}):
            self.assertEqual(picker.ResumeState(payload), "?")

    def test_legacy_create_uses_cli_once(self):
        with patch.object(picker, "Control") as constructor, patch.object(picker, "RunJson") as cli:
            constructor.return_value.revision = 25
            cli.return_value = {"session_id": "s", "initial_windows": [{"block_ids": ["b"]}]}
            picker.NewTerminal("rex", {}, "session")
            cli.assert_called_once()
            constructor.return_value.Call.assert_not_called()

    def test_server_error_is_not_retried(self):
        with patch.object(picker, "Control") as constructor, patch.object(picker, "RunJson") as cli:
            control = constructor.return_value
            control.revision = 31
            control.Call.side_effect = [[{"ok": {"instance_id": "same"}}], [{"err": "limit reached"}]]
            with self.assertRaisesRegex(picker.RexError, "limit reached"):
                picker.NewTerminal("rex", {}, "session")
            self.assertEqual(control.Call.call_count, 2)
            cli.assert_not_called()

    def test_create_retry(self):
        for place in ("session", "window", "right", "below"):
            with self.subTest(place=place):
                self.create(place, "same", 31)

    def test_no_replay_after_restart(self):
        self.create("session", "different", 31)

    def test_no_replay_after_downgrade(self):
        self.create("session", "same", 25)

    def create(self, place, instance, revision):
        requests = []
        connection = 0

        def call(batch):
            nonlocal connection
            (method, payload), = batch
            if method == "server.status":
                connection += 1
                return [{"ok": {"instance_id": "same" if connection == 1 else instance}}]
            if method == "session.attach":
                return [{"ok": {}}]
            requests.append((method, payload.copy()))
            if len(requests) == 1:
                control.revision = revision
                raise ConnectionResetError()
            window = {"block_ids": ["b2"]}
            return [{"ok": {"session_id": "s2", "initial_windows": [window]} if place == "session" else window}]

        row = {"session_id": "s", "block": {"block_id": "b"}}
        with patch.object(picker, "Control") as constructor, patch.object(picker, "RunJson") as cli:
            cli.return_value = {"session_id": "s2", "initial_windows": [{"block_ids": ["b2"]}], "block_ids": ["b2"]}
            control = constructor.return_value
            control.revision = 31
            control.Call.side_effect = call
            if instance == "same" and revision == 31:
                made = picker.NewTerminal("rex", row, place)
                self.assertEqual(made["block"]["block_id"], "b2")
                self.assertEqual(len(requests), 2)
                self.assertTrue(requests[0][1]["idempotency_key"])
                self.assertEqual(requests[0], requests[1])
            else:
                with self.assertRaises(picker.RexError):
                    picker.NewTerminal("rex", row, place)
                self.assertEqual(len(requests), 1)
            cli.assert_not_called()

    def test_resume_beside_preview_with_owner(self):
        row = {"label": "development", "session_id": "s", "block": {"id": "abcdef"},
               "owner": {"name": "iPhone", "label": "Rex Remote", "client_id": "client:123456"},
               "agent": {"app": "codex"}, "resume": "ready"}
        preview = picker.PreviewFor(row, {"lines": ["preview text"]})
        frame = picker.Render([row], 0, (120, 12), "", preview)
        for text in ("resume:ready", "iPhone", "preview text"):
            self.assertIn(text, frame)

    def test_resume_at_preview_threshold(self):
        row = {"label": "development-01", "session_id": "s", "block": {"id": "abcdef"},
               "owner": {"name": "iPhone", "label": "Remote Rex App", "client_id": "client:123456"},
               "agent": {"app": "zsh"}, "resume": "ready"}
        preview = picker.PreviewFor(row, {"lines": ["preview text"]})
        frame = picker.Render([row], 0, (100, 12), "", preview)
        for text in ("resume:ready", "iPhone Remote Rex App (123456)", "preview text"):
            self.assertIn(text, frame)
        self.assertLessEqual(picker.PreviewLayout([row], (100, 12)), 75)
