import http.client
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from triage.analyzer import MAX_BYTES, MAX_URLS, analyze
from triage.build_demo import build_demo
from triage.server import DashboardHandler

ROOT = Path(__file__).resolve().parent.parent


def fixture(name):
    return (ROOT / "samples" / name).read_bytes()


def analyze_text(text):
    return analyze(text.encode(), "test.eml")


class AnalyzerTests(unittest.TestCase):
    def test_sample_scores_and_evidence(self):
        cases = [
            ("benign.eml", 0, "low", []),
            ("unusual-url.eml", 25, "medium", ["url_userinfo"]),
            ("suspicious.eml", 80, "high", ["reply_to_mismatch", "ip_host", "url_userinfo"]),
        ]
        for name, score, level, rules in cases:
            with self.subTest(name=name):
                report = analyze(fixture(name), name)
                self.assertEqual((report["score"], report["level"]), (score, level))
                self.assertEqual([item["id"] for item in report["findings"]], rules)
                self.assertTrue(all(item["evidence"] for item in report["findings"]))
        report = analyze(fixture("suspicious.eml"), "suspicious.eml")
        self.assertIn("casework.example", report["findings"][0]["evidence"][0])
        self.assertEqual(report["urls"][1]["host"], "casework.example")

    def test_missing_headers_do_not_block_body_inspection(self):
        report = analyze_text("\nSee https://192.0.2.8/path")
        self.assertEqual(report["score"], 25)
        self.assertTrue(all(value is None for value in report["headers"].values()))
        self.assertIn("Missing From header.", report["notes"])

    def test_duplicate_and_malformed_headers_are_not_scored(self):
        cases = [
            ("From: broken@\nReply-To: a@support.example", "Malformed From header."),
            ("From: a@studio.example\nFrom: b@studio.example\nReply-To: a@support.example", "Multiple From headers."),
            ("From: a@studio.example, b@studio.example\nReply-To: a@support.example", "From lacks a single unambiguous mailbox domain."),
        ]
        for headers, note in cases:
            with self.subTest(note=note):
                report = analyze_text(headers + "\nDate: nonsense\n\nHello")
                self.assertEqual(report["score"], 0)
                self.assertIn(note, report["notes"])
                self.assertIn("Malformed Date header.", report["notes"])

    def test_case_normalization_and_encoded_headers(self):
        report = analyze_text(
            "From: Name <a@STUDIO.EXAMPLE>\nReply-To: Reply <b@studio.example>\n"
            "Subject: =?UTF-8?Q?Caf=C3=A9?=\n\nHello"
        )
        self.assertEqual(report["domains"], {"from": "studio.example", "reply_to": "studio.example"})
        self.assertEqual(report["headers"]["subject"], "Café")
        self.assertEqual(report["score"], 0)

    def test_multiple_urls_preserve_evidence_and_score_once_per_rule(self):
        report = analyze_text(
            "\n(http://192.0.2.41/a). http://192.0.2.41/a https://[2001:db8::1]/p "
            "HTTPS://name@portal.example/a(b) https://portal.example/path?name=a@b"
        )
        self.assertEqual((report["score"], report["level"]), (50, "high"))
        self.assertEqual(len(report["urls"]), 4)
        self.assertEqual(len(report["findings"][0]["evidence"]), 2)
        self.assertEqual(report["urls"][2]["url"], "HTTPS://name@portal.example/a(b)")
        self.assertEqual(report["urls"][3]["indicators"], [])

    def test_malformed_message_and_url_are_reported(self):
        report = analyze_text("Broken headers\nhttps://[broken]/a https://studio.example:99999/path")
        self.assertTrue(any("MissingHeaderBodySeparatorDefect" in note for note in report["notes"]))
        self.assertEqual(len(report["urls"]), 2)
        self.assertTrue(all(entry["error"] for entry in report["urls"]))
        self.assertEqual(report["score"], 0)

    def test_attachments_and_html_do_not_contribute_urls(self):
        report = analyze_text(
            'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="test"\n\n'
            '--test\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n\n'
            'https://docs.studio.example/meet=\ning\n'
            '--test\nContent-Type: text/html\n\n<a href="http://192.0.2.31/">Open</a>\n'
            '--test\nContent-Type: text/plain; name="notes.txt"\n\nhttp://192.0.2.32/\n'
            '--test\nContent-Type: message/rfc822\nContent-Disposition: attachment\n\n'
            'From: test@studio.example\n\nhttp://192.0.2.33/\n--test--\n'
        )
        self.assertEqual([entry["url"] for entry in report["urls"]], ["https://docs.studio.example/meeting"])
        self.assertEqual(report["attachments"], [
            {"name": "notes.txt", "content_type": "text/plain"},
            {"name": None, "content_type": "message/rfc822"},
        ])

    def test_html_only_and_unknown_charset_flag_coverage(self):
        for content_type in ("text/html", "text/plain; charset=not-a-charset"):
            with self.subTest(content_type=content_type):
                report = analyze_text(f"Content-Type: {content_type}\n\nhttps://192.0.2.31/")
                self.assertIn("No non-empty plain-text body was available for URL inspection.", report["notes"])
                self.assertEqual(report["urls"], [])

    def test_input_limits(self):
        for data in (b"", b"x" * (MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                analyze(data, "bad.eml")
        urls = " ".join(f"https://studio.example/{number}" for number in range(MAX_URLS + 1))
        report = analyze_text("\nhttps://studio.example/" + "x" * 4096 + " " + urls)
        self.assertEqual(len(report["urls"]), MAX_URLS)
        self.assertTrue(any("longer than" in note for note in report["notes"]))
        self.assertTrue(any("inspection stopped" in note for note in report["notes"]))

    def test_cli_reports_same_score(self):
        output = subprocess.check_output(
            [sys.executable, "-m", "triage", "analyze", "samples/suspicious.eml"], cwd=ROOT
        )
        self.assertEqual(json.loads(output), analyze(fixture("suspicious.eml"), "suspicious.eml"))


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        self.addCleanup(connection.close)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()

    def test_page_and_assets(self):
        for path in ("/", "/app.js", "/style.css"):
            with self.subTest(path=path):
                status, headers, body = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertTrue(body)

    def test_sample_and_upload_share_report(self):
        name = "unusual-url.eml"
        sample = self.request("GET", f"/api/samples/{name}")
        upload = self.request("POST", f"/api/analyze?filename={name}", fixture(name), {"Content-Type": "message/rfc822"})
        self.assertEqual(sample[0], 200)
        self.assertEqual(upload[0], 200)
        self.assertEqual(json.loads(sample[2]), json.loads(upload[2]))

    def test_rejects_foreign_host_origin_and_unlisted_paths(self):
        status, _, _ = self.request("GET", "/", headers={"Host": "external.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("POST", "/api/analyze", headers={"Origin": "https://external.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/triage/analyzer.py")
        self.assertEqual(status, 404)

    def test_rejects_unsupported_uploads(self):
        content_type = {"Content-Type": "message/rfc822"}
        status, _, _ = self.request("POST", "/api/analyze?filename=a.txt", b"x", content_type)
        self.assertEqual(status, 400)
        status, _, _ = self.request("POST", "/api/analyze?filename=a.eml", b"", content_type)
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "POST", "/api/analyze?filename=a.eml", b"",
            {**content_type, "Content-Length": str(MAX_BYTES + 1)},
        )
        self.assertEqual(status, 413)
        status, _, _ = self.request("POST", "/api/analyze?filename=a.eml", b"x", {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)


class HostedDemoTests(unittest.TestCase):
    def test_static_build_contains_only_dashboard_and_fictional_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "dist"
            build_demo(output)
            self.assertIn('data-mode="demo"', (output / "index.html").read_text())
            self.assertEqual(
                {file.relative_to(output).as_posix() for file in output.rglob("*") if file.is_file()},
                {
                    "index.html", "style.css", "app.js", "icon.svg", "samples/benign.eml.json",
                    "samples/suspicious.eml.json", "samples/unusual-url.eml.json",
                },
            )
            for file in (output / "samples").glob("*.json"):
                name = file.stem
                self.assertEqual(json.loads(file.read_text()), analyze(fixture(name), name))
