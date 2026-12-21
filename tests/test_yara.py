"""YARA obligatorio junto al motor propio: reglas, fallo cerrado y deduplicación.

Solo casos sintéticos seguros; nunca malware real. YARA es dependencia
obligatoria (requirements.txt): si no está instalado, estos tests deben
fallar, no saltarse.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from miniav.core.policy import decide
from miniav.core.scanner import scan_file
from miniav.core.yara_engine import scan_yara, yara_capability

RULES_DIR = Path(__file__).resolve().parents[1] / "miniav" / "rules"
REPO = Path(__file__).resolve().parents[1]


class YaraRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_engine_is_available_and_rules_compile(self):
        ok, detail = yara_capability()
        self.assertTrue(ok, f"YARA obligatorio no disponible: {detail}")
        import yara
        compiled = yara.compile(filepath=str(RULES_DIR / "default_rules.yar"))
        self.assertIsNotNone(compiled)

    def test_powershell_encoded_rule_matches_and_not_matches(self):
        hit = self.write("hit.txt", b"powershell -EncodedCommand AAA")
        matches, error = scan_yara(hit, RULES_DIR)
        self.assertIsNone(error)
        self.assertIn("MiniAV_PowerShell_Encoded", matches)
        miss = self.write("miss.txt", b"powershell -Command Get-Date")
        matches, error = scan_yara(miss, RULES_DIR)
        self.assertIsNone(error)
        self.assertNotIn("MiniAV_PowerShell_Encoded", matches)

    def test_injection_rule_needs_two_indicators(self):
        hit = self.write("hit.txt", b"WriteProcessMemory CreateRemoteThread")
        matches, _ = scan_yara(hit, RULES_DIR)
        self.assertIn("MiniAV_Process_Injection_Indicators", matches)
        miss = self.write("miss.txt", b"solo WriteProcessMemory aqui")
        matches, _ = scan_yara(miss, RULES_DIR)
        self.assertNotIn("MiniAV_Process_Injection_Indicators", matches)

    def test_lolbins_rule_needs_two_indicators(self):
        hit = self.write("hit.txt", b"mshta.exe regsvr32.exe")
        matches, _ = scan_yara(hit, RULES_DIR)
        self.assertIn("MiniAV_Suspicious_LOLBins", matches)
        miss = self.write("miss.txt", b"solo mshta.exe aqui")
        matches, _ = scan_yara(miss, RULES_DIR)
        self.assertNotIn("MiniAV_Suspicious_LOLBins", matches)


class YaraFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clean = self.root / "limpio.txt"
        self.clean.write_bytes(b"hola, analisis estatico sin indicios")

    def test_missing_rules_dir_is_error_never_clean(self):
        result = scan_file(self.clean, rules_dir=self.root / "no-existe")
        self.assertFalse(result.analysis_complete)
        self.assertTrue(any("YARA" in e for e in result.errors))
        self.assertEqual(decide(result).action, "ERROR")

    def test_empty_rules_dir_is_error_never_clean(self):
        empty = self.root / "vacio"
        empty.mkdir()
        result = scan_file(self.clean, rules_dir=empty)
        self.assertFalse(result.analysis_complete)
        self.assertEqual(decide(result).action, "ERROR")

    def test_missing_engine_is_error_never_clean(self):
        # Simula yara-python no instalado: import yara debe fallar.
        with mock.patch.dict(sys.modules, {"yara": None}):
            matches, error = scan_yara(self.clean, RULES_DIR)
            self.assertEqual(matches, [])
            self.assertIsNotNone(error)
            result = scan_file(self.clean)
        self.assertFalse(result.capabilities["yara"])
        self.assertFalse(result.analysis_complete)
        self.assertEqual(decide(result).action, "ERROR")

    def test_policy_looks_at_yara_capability(self):
        result = scan_file(self.clean)
        self.assertEqual(decide(result).action, "CLEAN")
        result.capabilities["yara"] = False
        result.analysis_complete = True
        result.errors = []
        result.error = None
        self.assertEqual(decide(result).action, "ERROR")


class BothEnginesDeduplicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scan(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return scan_file(path)

    def test_clean_file_both_engines(self):
        result = self.scan("limpio.txt", b"hola, analisis estatico sin indicios")
        self.assertTrue(result.capabilities["yara"])
        self.assertTrue(result.capabilities["yara_required"])
        self.assertEqual(result.yara_matches, [])
        self.assertEqual(decide(result).action, "CLEAN")

    def test_powershell_encoded_counted_once(self):
        # Motor propio (75) + YARA (80) son la misma señal: cuenta el
        # máximo del grupo (80) más SCRIPT_REVIEW_REQUIRED (20) = 100,
        # no 75 + 20 + 80 = 175 como antes de deduplicar.
        result = self.scan("launch.ps1", b"powershell -EncodedCommand AAA")
        codes = {f.code for f in result.findings}
        self.assertIn("SCRIPT_ENCODED_POWERSHELL", codes)
        self.assertIn("YARA_MATCH", codes)
        self.assertEqual(result.yara_matches, ["MiniAV_PowerShell_Encoded"])
        self.assertEqual(result.raw_score, 100)
        self.assertEqual(decide(result).action, "QUARANTINED")

    def test_powershell_encoded_in_text_counted_once(self):
        result = self.scan("nota.txt", b"powershell -EncodedCommand AAA")
        self.assertEqual(result.raw_score, 80)
        self.assertEqual(decide(result).action, "QUARANTINED")

    def test_injection_and_lolbins_quarantined_by_yara(self):
        for name, data in (
            ("inyeccion.txt", b"WriteProcessMemory CreateRemoteThread VirtualAllocEx"),
            ("lolbins.txt", b"mshta.exe regsvr32.exe rundll32.exe"),
        ):
            with self.subTest(name=name):
                result = self.scan(name, data)
                self.assertEqual(result.raw_score, 80)
                self.assertEqual(decide(result).action, "QUARANTINED")

    def test_yara_is_required_dependency_not_optional(self):
        required = (REPO / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("yara-python==", required)
        optional = (REPO / "requirements-optional.txt").read_text(encoding="utf-8")
        self.assertNotIn("yara-python", optional)


if __name__ == "__main__":
    unittest.main()
