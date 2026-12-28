import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cheatdetector.common import (  # noqa: E402
    add_finding,
    find_brand_hits,
    get_zip_entry_text,
    is_legit_mod_name,
    is_suspicious_token,
    open_zip,
    reset_state,
    severity_from_weight,
    shannon_entropy,
    state,
)
from cheatdetector.runner import run_scan  # noqa: E402
from cheatdetector.scan_instance import scan_instance  # noqa: E402


class HeuristicsTests(unittest.TestCase):
    def test_brand_hits(self):
        hits = find_brand_hits("Wurst Client 7.55 and meteor-client")
        ids = [h["Id"] for h in hits]
        self.assertIn("wurst", ids)
        self.assertIn("meteor", ids)
        self.assertEqual(find_brand_hits("sodium and lithium"), [])

    def test_suspicious_token(self):
        self.assertTrue(is_suspicious_token("CoUOaw"))
        self.assertTrue(is_suspicious_token("ZWXnmEj"))
        self.assertTrue(is_suspicious_token("AbCdEf"))
        self.assertFalse(is_suspicious_token("HTTPServer"))
        self.assertFalse(is_suspicious_token("PlayerRenderer"))
        self.assertFalse(is_suspicious_token("sodium"))
        self.assertFalse(is_suspicious_token("abc"))
        for normal in (
            "FabricBlockAccess",
            "WorldMapClientOnly",
            "TgfLabelProvider",
            "MaLiLib",
            "PlatformContextFabric",
            "ScModMenuEntry",
            "ClientStaticAudioChannel",
            "NetworkCheckerPRO_Setup",
            "UnityCrashHandler64",
            "D3D12Core",
            "d3d12SDKLayers",
            "LTspice64",
            "RimWorldWin64",
            "MCCheatScan",
            "esp32s31_mp3_bt_player_WIFI6_STACKFIX",
            "HF_HUB_ENABLE_HF_TRANSFER",
            "EdBPrepareCarefully",
        ):
            self.assertFalse(is_suspicious_token(normal), normal)

    def test_legit_mod_name(self):
        self.assertTrue(is_legit_mod_name("sodium-0.9.1"))
        self.assertTrue(is_legit_mod_name("fabric-api"))
        self.assertTrue(is_legit_mod_name("fabric-api-0.158.0+26.2"))
        self.assertTrue(is_legit_mod_name("malilib-0.29.4"))
        self.assertTrue(is_legit_mod_name("seedcrackerx"))
        self.assertTrue(is_legit_mod_name("voicechat"))
        self.assertFalse(is_legit_mod_name("wurstclient"))
        self.assertFalse(is_legit_mod_name("totally-normal-mod"))

    def test_severity(self):
        self.assertEqual(severity_from_weight(85), "Critical")
        self.assertEqual(severity_from_weight(84), "High")
        self.assertEqual(severity_from_weight(60), "High")
        self.assertEqual(severity_from_weight(30), "Medium")
        self.assertEqual(severity_from_weight(15), "Low")
        self.assertEqual(severity_from_weight(14), "Info")
        self.assertEqual(severity_from_weight(0), "Info")

    def test_process_findings_are_critical(self):
        reset_state()
        add_finding("Injection", 60, "Classloader oddity", "ev", "", "jcmd/classloader")
        add_finding("Memory", 20, "Heap hit", "ev", "", "memory")
        add_finding("File", 45, "Dropped thing", "ev", "/tmp/x", "files")
        sev = {f["Title"]: f["Severity"] for f in state["Findings"]}
        self.assertEqual(sev["Classloader oddity"], "Critical")
        self.assertEqual(sev["Heap hit"], "Critical")
        self.assertEqual(sev["Dropped thing"], "Medium")

    def test_entropy(self):
        self.assertEqual(shannon_entropy(""), 0)
        self.assertAlmostEqual(shannon_entropy("aaaa"), 0.0)
        self.assertGreater(shannon_entropy("abcd"), 1.9)

    def test_add_finding_dedupes(self):
        reset_state()
        add_finding("Mod", 90, "Cheat", "ev", "/p", "src")
        add_finding("Mod", 90, "Cheat", "ev2", "/p", "src")
        self.assertEqual(len(state["Findings"]), 1)


class InstanceScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.bus = tempfile.TemporaryDirectory()
        reset_state(bus_path=self.bus.name)

        os.makedirs(os.path.join(self.dir, "logs"))
        os.makedirs(os.path.join(self.dir, "mods"))
        os.makedirs(os.path.join(self.dir, "config"))
        os.makedirs(os.path.join(self.dir, "wurst"))
        os.makedirs(os.path.join(self.dir, "XaeroWaypoints_BACKUP240807"))
        os.makedirs(os.path.join(self.dir, "resourcepacks"))
        os.makedirs(
            os.path.join(self.dir, "XaeroWaypoints_BACKUP240808", "backup")
        )
        with open(
            os.path.join(self.dir, "XaeroWaypoints_BACKUP240808", "world.best"), "w"
        ) as f:
            f.write("data")

        with open(os.path.join(self.dir, "logs", "latest.log"), "w") as f:
            f.write(
                "[12:00:00] [main/INFO]: Loading 2 mods:\n"
                " - fabricloader 1.0\n"
                " - wurstclient 7.0\n"
                "[12:00:01] Picked up JAVA_TOOL_OPTIONS: -javaagent:/tmp/evil.jar\n"
                "[12:00:02] [Render thread/INFO]: [CHAT] <Steve> meteor client is tasty\n"
            )

        with zipfile.ZipFile(
            os.path.join(self.dir, "mods", "wurstclient-1.0.jar"), "w"
        ) as zf:
            zf.writestr("fabric.mod.json", '{"id": "wurstclient", "version": "1"}')
            zf.writestr("META-INF/MANIFEST.MF", "Premain-Class: evil.Agent\n")
            zf.writestr("net/evil/CoUOaw.class", b"")

        with zipfile.ZipFile(
            os.path.join(self.dir, "resourcepacks", "xray.zip"), "w"
        ) as zf:
            zf.writestr("pack.mcmeta", '{"pack": {"description": "xray"}}')
            zf.writestr("fabric.mod.json", '{"id": "sneaky"}')
            for i in range(10):
                zf.writestr(
                    f"assets/minecraft/textures/block/a{i}.png", b"\x89PNG" + b"\x00" * 8
                )

    def tearDown(self):
        self.tmp.cleanup()
        self.bus.cleanup()

    def test_scan_instance_findings(self):
        scan_instance(self.dir)
        findings = state["Findings"]
        titles = " || ".join(f["Title"] for f in findings)
        self.assertIn("Cheat jar name: Wurst Client", titles)
        self.assertIn("Loaded mod: Wurst Client", titles)
        self.assertIn("JVM env override: JAVA_TOOL_OPTIONS", titles)
        self.assertIn("Java agent jar (Premain-Class)", titles)
        self.assertIn("Cheat config folder: wurst", titles)
        self.assertIn("Disguised cheat config (ThunderHack UnHook)", titles)
        self.assertIn("Suspicious pack name: xray", titles)
        self.assertIn("Mod disguised as a resource pack", titles)
        self.assertIn("Suspicious pack description", titles)
        # chat lines and real Xaero backups are not flagged
        self.assertNotIn("Log mentions Meteor Client", titles)
        disguised = [f for f in findings if f["Title"].startswith("Disguised cheat config")]
        self.assertEqual(len(disguised), 1)
        self.assertTrue(disguised[0]["Path"].endswith("XaeroWaypoints_BACKUP240807"))
        by_title = {f["Title"]: f for f in findings}
        self.assertEqual(by_title["Cheat jar name: Wurst Client"]["Severity"], "High")
        self.assertEqual(by_title["Loaded mod: Wurst Client"]["Severity"], "High")
        self.assertEqual(by_title["Disguised cheat config (ThunderHack UnHook)"]["Severity"], "High")
        self.assertEqual(by_title["Suspicious pack description"]["Severity"], "High")
        self.assertEqual(by_title["Obfuscated class in jar"]["Severity"], "Low")
        self.assertEqual(by_title["Instance profile"]["Severity"], "Info")
        # dedupe / jsonl bus written
        with open(os.path.join(self.bus.name, "findings.jsonl")) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        self.assertEqual(len(lines), len(findings))

    def test_cheat_masquerading_as_legit_mod(self):
        reset_state(bus_path=self.bus.name)
        with zipfile.ZipFile(
            os.path.join(self.dir, "mods", "sodium-0.9.1.jar"), "w"
        ) as zf:
            zf.writestr("fabric.mod.json", '{"id": "sodium", "version": "0.9.1"}')
            zf.writestr("META-INF/MANIFEST.MF", "Premain-Class: x.Agent\n")
            zf.writestr("net/wurstclient/WurstClient.class", b"")
            zf.writestr("x/QwXzKv.class", b"")
            zf.writestr("payload/hidden.jar", b"")
        scan_instance(self.dir)
        findings = state["Findings"]
        titles = " || ".join(f["Title"] for f in findings)
        self.assertIn("Java agent jar (Premain-Class)", titles)
        self.assertIn("Cheat package inside jar: Wurst Client", titles)
        self.assertIn("Obfuscated class in jar", titles)
        self.assertIn("Nested jar payload", titles)

    def test_runner_summary(self):
        bus = tempfile.TemporaryDirectory()
        try:
            opts = {
                "Instance": True,
                "Process": False,
                "Memory": False,
                "DeepStrings": False,
                "Histogram": False,
                "Deleted": False,
                "Ntfs": False,
                "FullMft": False,
                "Prefetch": False,
                "LooseFiles": False,
            }
            s = run_scan(self.dir, 0, opts, bus.name, admin=False)
            self.assertEqual(s["Risk"], "High")
            self.assertGreater(s["Total"], 5)
            self.assertGreater(s["High"], 0)
            self.assertEqual(s["Critical"], 0)
            with open(os.path.join(bus.name, "summary.json")) as f:
                disk = json.load(f)
            self.assertEqual(disk["Risk"], "High")
            with open(os.path.join(bus.name, "run.log")) as f:
                text = f.read()
            self.assertIn("Scan started", text)
            self.assertIn("Scan finished", text)
        finally:
            bus.cleanup()


class RatingTests(unittest.TestCase):
    def setUp(self):
        self.bus = tempfile.TemporaryDirectory()
        reset_state(bus_path=self.bus.name)

    def tearDown(self):
        self.bus.cleanup()

    def test_trash_ratings(self):
        from cheatdetector.scan_files import _check_trash_item

        with tempfile.TemporaryDirectory() as game:
            mods = os.path.join(game, "mods")
            os.makedirs(mods)
            self.assertTrue(
                _check_trash_item(
                    "wurst.jar",
                    os.path.join(mods, "wurstclient-7.0.jar"),
                    "2026-01-01 10:00:00",
                    100,
                    game,
                )
            )
            self.assertTrue(
                _check_trash_item(
                    "wurst.jar",
                    "/home/user/Downloads/wurstclient-7.0.jar",
                    "2026-01-01 10:00:00",
                    100,
                    game,
                )
            )
            self.assertTrue(
                _check_trash_item(
                    "QwXzKv.jar",
                    "/home/user/Desktop/QwXzKv.jar",
                    "2026-01-01 10:00:00",
                    100,
                    game,
                )
            )
            self.assertFalse(
                _check_trash_item(
                    "shopping-list.zip",
                    "/home/user/Desktop/shopping-list.zip",
                    "2026-01-01 10:00:00",
                    100,
                    game,
                )
            )
        sev = [(f["Title"], f["Severity"]) for f in state["Findings"]]
        self.assertIn(("Trashed cheat artefact: Wurst Client", "High"), sev)
        self.assertEqual(
            sum(1 for t, s in sev if t == "Trashed cheat artefact: Wurst Client" and s == "Medium"),
            1,
        )
        self.assertIn(("Randomly named file in trash: QwXzKv.jar", "Info"), sev)
        self.assertEqual(len(state["Findings"]), 3)


class LanguageTests(unittest.TestCase):
    def test_polish_switch(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([])
        from cheatdetector.ui.main_window import MainWindow

        w = MainWindow()
        try:
            self.assertEqual(w.export_btn.text(), "Export CSV")
            self.assertEqual(w.tabs.tabText(0), "Findings")
            self.assertEqual(w.table.horizontalHeaderItem(0).text(), "SEV")
            w.lang_box.setCurrentIndex(1)
            self.assertEqual(w.export_btn.text(), "Eksportuj CSV")
            self.assertEqual(w.scan_btn.text(), "Skanuj")
            self.assertEqual(w.tabs.tabText(0), "Ustalenia")
            self.assertEqual(w.tabs.tabText(1), "Aktywność")
            self.assertEqual(w.table.horizontalHeaderItem(0).text(), "POZIOM")
            self.assertEqual(w.filter_box.itemText(0), "Wszystkie poziomy")
            self.assertIn("Gotowe", w.status_text.text())
            w._add_ui_finding(
                {
                    "Severity": "Critical",
                    "Weight": 95,
                    "Category": "Injection",
                    "Title": "Test",
                    "Evidence": "ev",
                    "Source": "x",
                    "Path": "",
                    "Time": "00:00:00",
                }
            )
            self.assertEqual(w.table.item(0, 0).text(), "Krytyczny")
            self.assertEqual(w.table.item(0, 2).text(), "Wstrzyknięcie")
            w._set_risk("Critical", 95)
            self.assertEqual(w.risk_text.text(), "Krytyczne (95)")
            w._set_count(
                "summary",
                summary={
                    "Total": 1,
                    "Critical": 1,
                    "High": 0,
                    "Medium": 0,
                    "Low": 0,
                    "Seconds": 3,
                },
            )
            self.assertIn("krytyczne: 1", w.count_text.text())
            w.lang_box.setCurrentIndex(0)
            self.assertEqual(w.table.item(0, 0).text(), "Critical")
            self.assertEqual(w.table.item(0, 2).text(), "Injection")
            self.assertEqual(w.risk_text.text(), "Critical (95)")
            app.processEvents()
        finally:
            w.close()


class ZipHelperTests(unittest.TestCase):
    def test_open_zip_and_entry(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.jar")
            with zipfile.ZipFile(p, "w") as zf:
                zf.writestr("fabric.mod.json", '{"id":"demo"}')
                zf.writestr("nested/inner.jar", b"x")
            zf = open_zip(p)
            self.assertIsNotNone(zf)
            self.assertEqual(get_zip_entry_text(zf, "fabric.mod.json"), '{"id":"demo"}')
            self.assertIsNone(get_zip_entry_text(zf, "missing"))
            zf.close()
            self.assertIsNone(open_zip(os.path.join(d, "missing.jar")))


if __name__ == "__main__":
    unittest.main()
