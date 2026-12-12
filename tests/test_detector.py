import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detector import analyze_url

class DetectorTests(unittest.TestCase):
    def test_rejects_empty_or_invalid(self):
        with self.assertRaises(ValueError):
            analyze_url('')
        with self.assertRaises(ValueError):
            analyze_url('ftp://example.com')

    def test_https_domain_has_low_score(self):
        result = analyze_url('https://example.com')
        self.assertEqual(result['risk_score'], 0)
        self.assertEqual(result['level'], 'low')

    def test_ip_and_at_symbol_raise_score(self):
        result = analyze_url('http://192.0.2.1@evil.example/login')
        self.assertGreaterEqual(result['risk_score'], 25)

if __name__ == '__main__':
    unittest.main()
