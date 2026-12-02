import struct
import unittest

from rex_protocol import DisplayReplies, ProtocolError, TerminalDemux


def Snapshot():
    body = b"snapshot\x1b[31mGHOSTSNP"
    return (
        b"GHOSTSNP\x01\x00"
        + struct.pack("<HII", 1, len(body), 0)
        + body
        + struct.pack("<HII", 6, 0, 0x3e53eb3e)
    )


class TerminalDemuxTest(unittest.TestCase):
    def test_snapshot_stays_off_stdout_even_at_byte_boundaries(self):
        demux = TerminalDemux(42)
        for byte in Snapshot():
            self.assertEqual(demux.Feed(bytes([byte])), b"")
        self.assertTrue(demux.live)
        self.assertEqual(demux.Feed(b"\x1b[31mlive"), b"\x1b[31mlive")

    def test_snapshot_tail_and_matching_apc_share_a_message(self):
        demux = TerminalDemux(42)
        self.assertEqual(demux.Feed(Snapshot() + b"one\x1b_rex"), b"one")
        self.assertEqual(demux.Feed(b'1;42;{"type":"resize"}\x1b'), b"")
        self.assertEqual(demux.Feed(b"\\two"), b"two")

    def test_other_apc_and_vt_pass_byte_for_byte(self):
        demux = TerminalDemux(42)
        demux.Feed(Snapshot())
        original = b"\x1b_rex1;43;{}\x1b\\\x1b_Gpayload\x1b\\\x1b[2;3H\x1b[6n"
        actual = b"".join(demux.Feed(bytes([byte])) for byte in original)
        self.assertEqual(actual, original)

    def test_unknown_snapshot_version_fails_closed(self):
        with self.assertRaises(ProtocolError):
            TerminalDemux(42).Feed(b"GHOSTSNP\x02\x00live")

    def test_nonempty_finish_fails_closed(self):
        with self.assertRaises(ProtocolError):
            TerminalDemux(42).Feed(b"GHOSTSNP\x01\x00" + struct.pack("<HII", 6, 1, 0x3e53eb3e) + b"x")


class DisplayRepliesTest(unittest.TestCase):
    def test_fragmented_kitty_graphics_ack_is_dropped_and_other_apc_passes(self):
        replies = DisplayReplies()
        self.assertEqual(replies.Feed(b"A\x1b_"), b"A")
        self.assertEqual(replies.Feed(b"Gi=734;O"), b"")
        self.assertEqual(replies.Feed(b"K\x1b"), b"")
        self.assertEqual(replies.Feed(b"\\B\x1b_Gi=9,p=3;ENOENT:image\x1b\\C\x1b_other\x1b\\"),
                         b"BC\x1b_other\x1b\\")

    def test_fragmented_dsr_and_status_replies_are_dropped(self):
        replies = DisplayReplies()
        self.assertEqual(replies.Feed(b"first\x1b[2;"), b"first")
        self.assertEqual(replies.Feed(b"3R\x1b[?9;"), b"")
        self.assertEqual(replies.Feed(b"12R\x1b[0n\x1b[?27;1nlast"), b"last")

    def test_da_replies_are_dropped_and_keys_are_retained(self):
        replies = DisplayReplies()
        self.assertEqual(replies.Feed(b"\x1b[>1;2;3c\x1b[?1;2c\x1b[A\x1bOR\r"), b"\x1b[A\x1bOR\r")
        self.assertEqual(replies.Feed(b"\x1b[?62;52;c"), b"")

    def test_kitty_keyboard_and_version_replies_are_dropped_but_osc11_passes(self):
        replies = DisplayReplies()
        self.assertEqual(replies.Feed(b"\x1b[?0u\x1bP>|kitty(0.51.1)\x1b"), b"")
        self.assertEqual(replies.Feed(b"\\\x1b]11;rgb:0000/0000/0000\x1b\\"), b"\x1b]11;rgb:0000/0000/0000\x1b\\")

    def test_rex_answered_queries_are_filtered_at_every_split(self):
        for reply in (
            b"\x1b[?2026;2$y", b"\x1b[4;2$y",
            b"\x1b[4;1134;1920t", b"\x1b[6;27;10t", b"\x1b[8;42;192t",
            b"\x1bP1$r2 q\x1b\\", b"\x1bP0$r\x1b\\",
            b"\x1bP1+r544e=787465726d2d6b69747479\x1b\\",
            b"\x1bP0+r" + b"A" * 350 + b"\x1b\\",
            b"\x1b]4;1;rgb:ffff/7f7f/7f7f\x1b\\", b"\x1b]4;1;rgb:ffff/7f7f/7f7f\x07",
        ):
            with self.subTest(reply=reply[:48], length=len(reply)):
                filter = DisplayReplies()
                actual = b"".join(filter.Feed(bytes([byte])) for byte in b"a" + reply + b"b")
                self.assertEqual(actual + filter.Flush(), b"ab")

    def test_color_theme_replies_and_unrelated_input_pass_unchanged(self):
        original = (b"\x1b]10;rgb:ffff/ffff/ffff\x1b\\\x1b]11;rgb:0/0/0\x07"
                    b"\x1b[4;2$px\x1bP1+uother\x1b\\\x1b]4;1;?\x1b\\")
        filter = DisplayReplies()
        actual = b"".join(filter.Feed(bytes([byte])) for byte in original)
        self.assertEqual(actual + filter.Flush(), original)

    def test_apc_lifecycle_event_is_available_without_leaking_to_vt(self):
        demux = TerminalDemux(42)
        self.assertEqual(demux.Feed(Snapshot() + b'live\x1b_rex1;42;{"type":"child_exited","exit_code":7}\x1b\\'), b"live")
        self.assertEqual(demux.events, [{"type": "child_exited", "exit_code": 7}])

    def test_escape_can_be_flushed_and_utf8_is_untouched(self):
        replies = DisplayReplies()
        self.assertEqual(replies.Feed(b"\xe4\xbd\xa0\x1b"), b"\xe4\xbd\xa0")
        self.assertEqual(replies.Flush(), b"\x1b")
