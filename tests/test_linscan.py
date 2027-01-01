"""Automated headless unit test suite for LinScan-536."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import queue
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import linscan_536
import linscan_pro


class FakeTree:
    """Minimal in-memory ttk.Treeview double for headless filter/clear tests."""

    def __init__(self):
        self._items: dict[str, tuple] = {}
        self._order: list[str] = []

    def insert(self, parent: str, index: int, iid: str, values=(), tags=()):
        self._items[iid] = tuple(values)
        if iid in self._order:
            self._order.remove(iid)
        self._order.insert(index, iid)

    def item(self, iid: str, option: str | None = None, values=None, tags=None):
        if values is not None:
            self._items[iid] = tuple(values)
        if option == "values":
            return self._items[iid]
        return {"values": self._items[iid]}

    def exists(self, iid: str) -> bool:
        return iid in self._items

    def get_children(self, parent: str = "") -> tuple[str, ...]:
        return tuple(self._order)

    def detach(self, iid: str):
        if iid in self._order:
            self._order.remove(iid)

    def reattach(self, iid: str, parent: str, index):
        if iid not in self._items:
            raise KeyError(iid)
        if iid in self._order:
            self._order.remove(iid)
        if index == "end":
            self._order.append(iid)
        else:
            self._order.insert(int(index), iid)

    def move(self, iid: str, parent: str, index: int):
        self.reattach(iid, parent, index)

    def delete(self, *iids: str):
        for iid in iids:
            self._items.pop(iid, None)
            if iid in self._order:
                self._order.remove(iid)


class TestProtocolAndParsers(unittest.TestCase):
    def test_parse_gsi_xml_trunked(self):
        raw = (
            'GSI,<ScannerInfo Mode="Trunk Scan">'
            '<System Name="MPSCS" />'
            '<Department Name="Baraga County" />'
            '<Site Name="LAnse" />'
            '<TGID Name="Central Dispatch" TGID="TGID:1234" Mod="NFM" />'
            '<SiteFrequency Freq="851.0125" />'
            '<UnitID U_Id="UID:7012345" />'
            '<Property Sig="7" Mute="Unmute" P25Status="P25" />'
            "</ScannerInfo>"
        )
        t = linscan_536.parse_gsi_xml(raw)
        self.assertIsNotNone(t)
        assert t is not None
        self.assertEqual(t.mode, "Trunk Scan")
        self.assertEqual(t.system, "MPSCS")
        self.assertEqual(t.department, "Baraga County")
        self.assertEqual(t.channel, "Central Dispatch")
        self.assertEqual(t.tgid, "1234")
        self.assertEqual(t.uid, "7012345")
        self.assertEqual(t.frequency, "851.0125")
        self.assertEqual(t.rssi, 5)  # Clamped to 5
        self.assertFalse(t.mute)
        self.assertTrue(t.squelch_open)

    def test_parse_gsi_xml_malformed(self):
        self.assertIsNone(linscan_536.parse_gsi_xml("GSI,<ScannerInfo><broken"))
        self.assertIsNone(linscan_536.parse_gsi_xml("STS,011000"))

    def test_scroll_catcher(self):
        sc = linscan_536.ScrollCatcher()
        self.assertEqual(sc.update("Baraga County Sh"), "Baraga County Sh")
        self.assertEqual(sc.update("araga County She"), "Baraga County She")
        self.assertEqual(sc.update("aga County Sheri"), "Baraga County Sheri")
        self.assertEqual(sc.update("New Channel"), "New Channel")

    def test_validate_scanner_ip(self):
        self.assertEqual(linscan_536.validate_scanner_ip(" 192.168.68.68 "), "192.168.68.68")
        self.assertIsNone(linscan_536.validate_scanner_ip(""))
        self.assertIsNone(linscan_536.validate_scanner_ip("999.1.1.1"))
        self.assertIsNone(linscan_536.validate_scanner_ip("::1"))

    def test_classify_agency_tag_word_boundaries(self):
        self.assertEqual(linscan_536.classify_agency_tag("County Sheriff", "Disp"), "law")
        self.assertEqual(linscan_536.classify_agency_tag("City Fire", "Tac 1"), "fire")
        self.assertEqual(linscan_536.classify_agency_tag("Bay EMS", "Med 1"), "ems")
        self.assertEqual(linscan_536.classify_agency_tag("County Road", "Plows"), "works")
        self.assertEqual(linscan_536.classify_agency_tag("Michigan DNR", "Forest"), "dnr")
        # Regression: substrings like ARMED or UPDATE must not falsely trigger EMS/LAW
        self.assertEqual(linscan_536.classify_agency_tag("General", "ARMED GUARD"), "default")
        self.assertEqual(linscan_536.classify_agency_tag("Weather", "UPDATE CHANNEL"), "default")

    def test_compute_mulaw_vu(self):
        self.assertEqual(linscan_536.compute_mulaw_vu(b""), 0)
        self.assertEqual(linscan_536.compute_mulaw_vu(bytes([0xFF] * 32)), 0)  # Silence
        self.assertEqual(linscan_536.compute_mulaw_vu(bytes([0x80] * 32)), 5)  # Full scale

    def test_unique_filepath(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clip.mp3"
            self.assertEqual(linscan_536.unique_filepath(p), p)
            p.write_bytes(b"1")
            p1 = linscan_536.unique_filepath(p)
            self.assertEqual(p1.name, "clip_1.mp3")
            p1.write_bytes(b"2")
            p2 = linscan_536.unique_filepath(p)
            self.assertEqual(p2.name, "clip_2.mp3")

    def test_safe_close_serial(self):
        calls = []

        class DummySer:
            def cancel_write(self):
                calls.append("cancel_write")
                raise RuntimeError("unsupported")

            def reset_output_buffer(self):
                calls.append("reset_output_buffer")

            def reset_input_buffer(self):
                calls.append("reset_input_buffer")

            def close(self):
                calls.append("close")

        linscan_536._safe_close_serial(DummySer())  # type: ignore[arg-type]
        self.assertEqual(calls, ["cancel_write", "reset_output_buffer", "reset_input_buffer", "close"])

    def test_drain_buffer_lines_udp_recovery_and_kerr_safety(self):
        mgr = linscan_536.SerialManager(queue.Queue())
        # Truncated GSI followed by STS must discard the truncated head
        buf = b"GSI,<ScannerInfo Mode='X'><SystemSTS,011000,KERR COUNTY,,1,0,0,0,4\r"
        lines, rem = mgr._drain_buffer_lines(buf, recover_frames=True)
        self.assertEqual(lines, ["STS,011000,KERR COUNTY,,1,0,0,0,4"])
        self.assertEqual(rem, b"")

        # Valid STS containing KERR (ends in ERR) must NOT be truncated
        buf2 = b"STS,011000,KERR DISPATCH,,1,0,0,0,4\rGSI,<ScannerInfo"
        lines2, rem2 = mgr._drain_buffer_lines(buf2, recover_frames=True)
        self.assertEqual(lines2, ["STS,011000,KERR DISPATCH,,1,0,0,0,4"])
        self.assertEqual(rem2, b"GSI,<ScannerInfo")

    def test_read_rtsp_response(self):
        s1, s2 = socket.socketpair()
        try:
            body = b"v=0\r\na=control:trackID=1\r\n"
            resp = (
                b"RTSP/1.0 200 OK\r\n"
                b"CSeq: 2\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            s2.sendall(resp)
            status, hdrs, parsed_body = linscan_536.read_rtsp_response(s1, timeout=2.0)
            self.assertEqual(status, 200)
            self.assertIn("CSeq: 2", hdrs)
            self.assertIn("trackID=1", parsed_body)
        finally:
            s1.close()
            s2.close()


class TestCallStoreAndProHelpers(unittest.TestCase):
    def test_call_store_crud_prune_and_update_clip(self):
        with tempfile.TemporaryDirectory() as td:
            store = linscan_pro.CallStore(Path(td) / "history.db", prune_every=2)
            try:
                ids = []
                for i in range(6):
                    row = (
                        f"2026-12-21 10:00:0{i} AM", f"10:00:0{i} AM",
                        "SYS", "DEPT", f"CH{i}", "155.475 MHz", str(100 + i),
                        str(9000 + i), 3.5, "", "law",
                    )
                    ids.append(store.add_call(row, keep=4))
                store.update_clip(ids[-1], "/tmp/clip_last.mp3")
                recent = store.recent(limit=10)
                self.assertEqual(len(recent), 4)
                self.assertEqual(recent[0][4], "CH2")
                self.assertEqual(recent[-1][4], "CH5")
                self.assertEqual(recent[-1][9], "/tmp/clip_last.mp3")

                store.clear()
                self.assertEqual(store.recent(), [])
            finally:
                store.close()

    def test_skey_sorting_timestamps_freqs_durations(self):
        times = ["01:00:00 PM", "12:05:00 PM", "09:30:00 AM", "11:59:59 PM"]
        self.assertEqual(
            sorted(times, key=linscan_pro._skey),
            ["09:30:00 AM", "12:05:00 PM", "01:00:00 PM", "11:59:59 PM"],
        )

        full_ts = [
            "2026-12-21 01:00:00 PM",
            "2026-12-21 12:00:00 PM",
            "2026-12-20 11:00:00 PM",
        ]
        self.assertEqual(
            sorted(full_ts, key=linscan_pro._skey),
            ["2026-12-20 11:00:00 PM", "2026-12-21 12:00:00 PM", "2026-12-21 01:00:00 PM"],
        )

        freqs = ["851.0125 MHz", "45.1000 MHz", "155.4750 MHz"]
        self.assertEqual(
            sorted(freqs, key=linscan_pro._skey),
            ["45.1000 MHz", "155.4750 MHz", "851.0125 MHz"],
        )

        durs = ["01:02:00", "00:45", "12:10"]
        self.assertEqual(
            sorted(durs, key=linscan_pro._skey),
            ["00:45", "12:10", "01:02:00"],
        )

    def test_filter_and_clear_tree_no_orphans(self):
        tree = FakeTree()
        hidden: dict = {}
        tree.insert("", 0, iid="k1", values=("10:00 AM", "MPSCS", "Police", "Disp"))
        tree.insert("", 0, iid="k2", values=("10:01 AM", "MPSCS", "Fire", "Tac 1"))

        linscan_pro.apply_filter(tree, hidden, "fire")
        self.assertEqual(tree.get_children(), ("k2",))
        self.assertEqual(hidden[tree], {"k1"})

        # New non-matching row must stay detached under active filter
        tree.insert("", 0, iid="k3", values=("10:02 AM", "MPSCS", "DPW", "Plows"))
        linscan_pro.place_row_with_filter(tree, hidden, "k3", "fire", index=0)
        self.assertEqual(tree.get_children(), ("k2",))
        self.assertEqual(hidden[tree], {"k1", "k3"})

        # Clearing must remove BOTH visible and hidden items completely
        linscan_pro.clear_tree_completely(tree, hidden)
        self.assertEqual(tree.get_children(), ())
        self.assertEqual(hidden[tree], set())
        self.assertFalse(tree.exists("k1"))
        self.assertFalse(tree.exists("k2"))
        self.assertFalse(tree.exists("k3"))


class TestWebServerAndStateHelpers(unittest.TestCase):
    def test_web_server_xss_safety_and_csrf_validation(self):
        pressed: list[str] = []
        state = {
            "link": "USB: ttyACM0",
            "status": "- SCANNING -",
            "sig": "SIG: □ □ □ □ □",
            "lcd": ["Line 1"],
            "history": [["10:00", "SYS", "<script>alert(1)</script>", "CH", "", "", "", "00:05"]],
        }
        # Bind to ephemeral port 0
        srv = linscan_536.LinScanWebServer(lambda: state, port=0, key_handler=pressed.append, bind_host="127.0.0.1")
        self.assertTrue(srv.start())
        try:
            assert srv.httpd is not None
            port = srv.httpd.server_address[1]

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/")
            r = conn.getresponse()
            html = r.read().decode("utf-8")
            self.assertEqual(r.status, 200)
            self.assertNotIn("innerHTML", html)
            self.assertIn("textContent", html)

            conn.request("GET", "/api/state")
            r = conn.getresponse()
            data = json.loads(r.read().decode("utf-8"))
            self.assertEqual(r.status, 200)
            self.assertEqual(data["link"], "USB: ttyACM0")

            # Missing CSRF header -> 403
            conn.request("POST", "/api/key", body=b"A")
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 403)

            # Disallowed key -> 400
            conn.request("POST", "/api/key", body=b"Z", headers={"X-LinScan-Key": "1"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 400)

            # Valid key with header -> 204
            conn.request("POST", "/api/key", body=b"A", headers={"X-LinScan-Key": "1"})
            r = conn.getresponse()
            r.read()
            self.assertEqual(r.status, 204)
            self.assertEqual(pressed, ["A"])
            conn.close()
        finally:
            srv.stop()

    def test_menu_and_call_switch_helpers(self):
        # Test unbound helper methods on a minimal dummy object without opening Tk window
        class DummyApp:
            latest_gsi = None
            latest_gsi_time = 0.0
            current_tgid = ""
            log_chan = linscan_536.ScrollCatcher()
            _call_switch_streak = 0

        app = DummyApp()
        # Channel containing the word MENU with signal active is NOT a menu screen
        self.assertFalse(
            linscan_536.VirtualScanner._is_menu_screen(
                app, ["MPSCS", "County", "MENU BOARD", "", "", ""], 3, "1234", ""
            )
        )
        # Actual top-line MENU screen with no signal IS a menu screen
        self.assertTrue(
            linscan_536.VirtualScanner._is_menu_screen(
                app, ["MENU", "Manage Favorites", "", "", "", ""], 0, "", ""
            )
        )

        # TGID change triggers immediate switch
        app.current_tgid = "1001"
        app.log_chan.update("Police Disp")
        self.assertTrue(linscan_536.VirtualScanner._is_call_changed(app, "Fire Disp", "2002"))

        # Conventional channel change triggers after 2 consecutive differing frames
        app.current_tgid = ""
        app.log_chan = linscan_536.ScrollCatcher()
        app.log_chan.update("Sheriff North")
        app._call_switch_streak = 0
        # Scroll continuation must not trigger switch
        self.assertFalse(linscan_536.VirtualScanner._is_call_changed(app, "heriff North 1", ""))
        # Completely different channel: 1st frame debounced, 2nd frame switches
        self.assertFalse(linscan_536.VirtualScanner._is_call_changed(app, "EMS Primary", ""))
        self.assertTrue(linscan_536.VirtualScanner._is_call_changed(app, "EMS Primary", ""))

    def test_rtsp_preroll_cleared_on_async_finalize(self):
        eng = linscan_536.RTSPAudioEngine("192.168.68.68")
        eng._append_pre_roll(b"\x80" * 1000)
        self.assertEqual(eng.pre_roll_bytes, 1000)
        done = threading.Event()
        eng.finalize_call_clip_async(discard=True, on_done=lambda p: done.set())
        self.assertTrue(done.wait(timeout=2.0))
        self.assertEqual(eng.pre_roll_bytes, 0)
        self.assertEqual(len(eng.pre_roll), 0)

    def test_async_pipe_sink_nonblocking_close(self):
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.bin"
            cmd = [
                sys.executable, "-c",
                f"import sys; open({str(out_file)!r}, 'wb').write(sys.stdin.buffer.read())",
            ]
            sink = linscan_pro.AsyncPipeSink(cmd, max_chunks=8)
            self.assertTrue(sink.push(b"hello "))
            self.assertTrue(sink.push(b"world"))
            sink.close(wait=True)
            self.assertFalse(sink.alive)
            self.assertEqual(out_file.read_bytes(), b"hello world")

    def test_handle_keypress_menu_arrows_and_shortcuts(self):
        class FakeWidget:
            def __init__(self, cls_name: str, toplevel):
                self._cls = cls_name
                self._top = toplevel

            def winfo_class(self):
                return self._cls

            def winfo_toplevel(self):
                return self._top

        class FakeEvent:
            def __init__(self, keysym: str, char: str = "", widget=None, state: int = 0):
                self.keysym = keysym
                self.char = char
                self.widget = widget
                self.state = state

        class DummyApp:
            def __init__(self):
                self.sent: list[str] = []

            def send_key(self, code: str):
                self.sent.append(code)

        app = DummyApp()
        tree_w = FakeWidget("Treeview", app)
        scale_w = FakeWidget("Scale", app)
        btn_w = FakeWidget("Button", app)
        entry_w = FakeWidget("Entry", app)
        dialog_w = FakeWidget("Frame", object())

        # Arrow keys & numpad arrows scroll menu even when Treeview/Scale has focus and return "break"
        for sym, expected in [
            ("Up", "<"), ("Left", "<"), ("KP_Up", "<"), ("KP_Left", "<"), ("less", "<"),
            ("Down", ">"), ("Right", ">"), ("KP_Down", ">"), ("KP_Right", ">"), ("greater", ">"),
        ]:
            app.sent.clear()
            res = linscan_536.VirtualScanner.handle_keypress(app, FakeEvent(sym, widget=tree_w))
            self.assertEqual(res, "break")
            self.assertEqual(app.sent, [expected])

        app.sent.clear()
        self.assertEqual(
            linscan_536.VirtualScanner.handle_keypress(app, FakeEvent("Down", widget=scale_w)),
            "break",
        )
        self.assertEqual(app.sent, [">"])

        # Enter/Space/Escape/Letters/Numpad work even with Button focus or NumLock/CapsLock/Mod4 state
        for ev, expected in [
            (FakeEvent("Return", "\r", widget=btn_w), "E"),
            (FakeEvent("KP_Enter", "", widget=btn_w, state=0x10), "E"),
            (FakeEvent("space", " ", widget=btn_w), "C"),
            (FakeEvent("Escape", "\x1b", widget=tree_w), "L"),
            (FakeEvent("m", "m", widget=tree_w, state=0x10), "M"),
            (FakeEvent("M", "", widget=tree_w, state=0x02), "M"),
            (FakeEvent("a", "a", widget=tree_w, state=0x40), "A"),
            (FakeEvent("KP_5", "", widget=tree_w, state=0x10), "5"),
            (FakeEvent("KP_Decimal", "", widget=tree_w, state=0x10), "."),
            (FakeEvent("period", ".", widget=tree_w), "."),
            (FakeEvent("7", "7", widget=tree_w), "7"),
        ]:
            app.sent.clear()
            res = linscan_536.VirtualScanner.handle_keypress(app, ev)
            self.assertEqual(res, "break")
            self.assertEqual(app.sent, [expected])

        # Entry fields, secondary Toplevel dialogs, Ctrl/Alt chords, and non-shortcut keys are ignored
        for ev in [
            FakeEvent("Up", "", widget=entry_w),
            FakeEvent("m", "m", widget=entry_w),
            FakeEvent("Down", "", widget=dialog_w),
            FakeEvent("c", "c", widget=tree_w, state=0x04),
            FakeEvent("m", "m", widget=tree_w, state=0x08),
            FakeEvent("Page_Down", "", widget=tree_w),
        ]:
            app.sent.clear()
            res = linscan_536.VirtualScanner.handle_keypress(app, ev)
            self.assertIsNone(res)
            self.assertEqual(app.sent, [])

    def test_drain_buffer_lines_multiline_gsi_and_errors(self):
        mgr = linscan_536.SerialManager(queue.Queue())
        # Real BCD536HP wire format: embedded CR after every XML tag, split across 2 chunks
        chunk1 = (
            b'GSI,<XML>,\r<?xml version="1.0" encoding="utf-8"?>\r'
            b'<ScannerInfo Mode="Trunk Scan" V_Screen="trunk_scan">\r'
            b'  <System Name="MPSCS" />\r'
            b'  <Site Name="Iron Mountain" Mod="NFM" />\r'
        )
        chunk2 = (
            b'  <SiteFrequency Freq=" 853.4500MHz" />\r'
            b'  <DualWatch PRI="Off" CC="DND" WX="Off" />\r'
            b'  <Property VOL="12" SQL="7" Sig="3" P25Status="P25" Mute="Unmute" />\r'
            b'</ScannerInfo>\rSTS,011000,TEST,,1,0,0,0,2\r'
        )
        lines1, rem1 = mgr._drain_buffer_lines(chunk1, recover_frames=True)
        self.assertEqual(lines1, [])
        self.assertTrue(rem1.startswith(b"GSI,<XML>,"))

        lines2, rem2 = mgr._drain_buffer_lines(rem1 + chunk2, recover_frames=True)
        self.assertEqual(rem2, b"")
        self.assertEqual(len(lines2), 2)
        self.assertTrue(lines2[0].startswith("GSI,<XML>,"))
        self.assertEqual(lines2[1], "STS,011000,TEST,,1,0,0,0,2")

        parsed = linscan_536.parse_gsi_xml(lines2[0])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.system, "MPSCS")
        self.assertEqual(parsed.site, "Iron Mountain")
        self.assertEqual(parsed.modulation, "NFM")
        self.assertEqual(parsed.frequency, "853.4500 MHz")
        self.assertEqual(parsed.vol, 12)
        self.assertEqual(parsed.sql, 7)
        self.assertEqual(parsed.cc_mode, "2")
        self.assertEqual(parsed.rssi, 3)
        self.assertTrue(parsed.squelch_open)

        # Short non-XML GSI error reply must not block waiting for </ScannerInfo>
        err_lines, err_rem = mgr._drain_buffer_lines(b"GSI,ERR\rSTS,011000,OK\r", recover_frames=True)
        self.assertEqual(err_lines, ["GSI,ERR", "STS,011000,OK"])
        self.assertEqual(err_rem, b"")

    def test_serial_manager_udp_failover_probe(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        stop = threading.Event()

        def _responder():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    data, addr = srv.recvfrom(1024)
                    if data.startswith(b"MDL"):
                        srv.sendto(b"MDL,BCD536HP\r", addr)
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_responder, daemon=True)
        t.start()
        try:
            mgr = linscan_536.SerialManager(queue.Queue(), scanner_ip="127.0.0.1", udp_port=port)
            self.assertTrue(mgr._probe_udp_reachable("127.0.0.1", port, timeout=1.0))
            self.assertFalse(mgr._probe_udp_reachable("", port, timeout=0.2))
        finally:
            stop.set()
            srv.close()
            t.join(timeout=1.0)

    def test_lcd_color_presets_valid_and_distinct(self):
        presets = linscan_536.LCD_COLOR_PRESETS
        self.assertEqual(len(presets), 28)
        names = [p[0] for p in presets]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(presets[0][0], "Classic Green")
        self.assertEqual(presets[20][0], "Night Vision Green")
        self.assertEqual(presets[-1][0], "Tactical Olive")
        for name, bg, fg, badge in presets:
            self.assertTrue(name)
            for col in (bg, fg, badge):
                self.assertRegex(col, r"^#[0-9A-Fa-f]{6}$")
            self.assertNotEqual(bg.upper(), fg.upper())


if __name__ == "__main__":
    unittest.main()
