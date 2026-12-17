from .base import ModuleTestBase
from bbot.modules.base import BaseModule
from bbot.test.worker import HTTPSERVER_URL


class TestWebReport(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "dotnetnuke", "badsecrets", "web_report", "trufflehog"]
    config_overrides = {"modules": {"trufflehog": {"only_verified": False}}}

    async def setup_before_prep(self, module_test):
        # trufflehog --> FINDING
        # dotnetnuke --> TECHNOLOGY
        # badsecrets --> FINDING
        respond_args = {"response_data": web_body}
        module_test.set_expect_requests(respond_args=respond_args)

    def check(self, module_test, events):
        report_file = module_test.scan.home / "web_report.html"
        with open(report_file) as f:
            report_content = f.read()
        assert "<li>Severity: [CRITICAL] Confidence: [" in report_content
        assert "CONFIRMED" in report_content
        assert "Known Secret Found" in report_content
        assert (
            f"""<h3>URL</h3>
<ul>
<li><strong>{HTTPSERVER_URL}/</strong>"""
            in report_content
        )
        assert """Possible Secret Found. Detector Type: [PrivateKey]""" in report_content
        assert "<h3>TECHNOLOGY</h3>" in report_content
        assert "<li>dotnetnuke</li>" in report_content


class TestWebReport_Markdown_In_Scan_Text(ModuleTestBase):
    """
    Text from the scan appears in the report as written. Markdown syntax in it doesn't become links or images.
    """

    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "excavate", "web_report"]
    markdown_text = "[View-evidence](javascript:alert(1))![](http://img.evilcorp.com/open.png)*d*_e_`f`"

    async def setup_before_prep(self, module_test):
        # excavate reports a WSDL URL and puts the whole match in the finding's description
        body = f"<html><body>http://wsdl.evilcorp.com/{self.markdown_text}.wsdl</body></html>"
        module_test.set_expect_requests(respond_args={"response_data": body})

    def check(self, module_test, events):
        report_content = (module_test.scan.home / "web_report.html").read_text()
        assert "contains a web service WSDL URL" in report_content, "The finding didn't reach the report"
        assert self.markdown_text in report_content, "The text was changed on its way into the report"
        for tag in ("<a ", "<img", "<em", "<code"):
            assert tag not in report_content, f"Markdown in scan text was rendered as {tag}"


class TestWebReport_Markdown_In_URL(ModuleTestBase):
    """
    A URL is shown in the report as written. Characters in its path that markdown reads as emphasis are left alone.
    """

    url_path = "/a_b_c/*d*_e_"
    targets = [f"{HTTPSERVER_URL}{url_path}"]
    modules_overrides = ["http", "web_report"]

    async def setup_before_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"uri": self.url_path}, respond_args={"response_data": "<html></html>"}
        )

    def check(self, module_test, events):
        report_content = (module_test.scan.home / "web_report.html").read_text()
        assert f"<strong>{HTTPSERVER_URL}{self.url_path}</strong>" in report_content
        assert "<em" not in report_content, "Part of the URL was rendered as emphasis"


class TestWebReport_Line_Breaks_In_Scan_Text(ModuleTestBase):
    """
    Text from the scan stays on one line of the report. Line breaks in it don't start a heading or end the list.
    """

    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "web_report"]

    class DummyModule(BaseModule):
        watched_events = ["URL"]
        _name = "dummy_module"

        async def handle_event(self, event):
            for description in ("first line\n===\r\n\r\nsecond block", "next finding"):
                await self.emit_event(
                    {
                        "host": str(event.host),
                        "url": event.url,
                        "name": "Dummy Finding",
                        "description": description,
                        "severity": "LOW",
                        "confidence": "HIGH",
                    },
                    "FINDING",
                    parent=event,
                )

    async def setup_before_prep(self, module_test):
        module_test.set_expect_requests(respond_args={"response_data": "<html></html>"})

    async def setup_after_prep(self, module_test):
        module_test.scan.modules["dummy_module"] = self.DummyModule(module_test.scan)

    def check(self, module_test, events):
        report_content = (module_test.scan.home / "web_report.html").read_text()
        assert "<li>Severity: [LOW] Confidence: [HIGH] first line === second block</li>" in report_content
        assert "<li>Severity: [LOW] Confidence: [HIGH] next finding</li>" in report_content
        assert report_content.count("<h1>") == 1, "A line break in scan text started a heading"


web_body = """
<html>
<body>
<!-- by DotNetNuke Corporation -->
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Open+Sans+Condensed:wght@700&family=Open+Sans:ital,wght@0,400;0,600;0,700;0,800;1,400&display=swap" rel="stylesheet">
    <form method="post" action="./query.aspx" id="form1">
<div class="aspNetHidden">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="rJdyYspajyiWEjvZ/SMXsU/1Q6Dp1XZ/19fZCABpGqWu+s7F1F/JT1s9mP9ED44fMkninhDc8eIq7IzSllZeJ9JVUME41i8ozheGunVSaESf4nBu" />
</div>

<div class="aspNetHidden">

    <input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="EDD8C9AE" />
    <input type="hidden" name="__VIEWSTATEENCRYPTED" id="__VIEWSTATEENCRYPTED" value="" />
</div>
    </form>
    <p>-----BEGIN PRIVATE KEY-----
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAOBY2pd9PSQvuxqu
WXFNVgILTWuUc721Wc2sFNvp4beowhUe1lfxaq5ZfCJcz7z4QsqFhOeks69O9UIb
oiOTDocPDog9PHO8yZXopHm0StFZvSjjKSNuFvy/WopPTGpxUZ5boCaF1CXumY7W
FL+jIap5faimLL9prIwaQKBwv80lAgMBAAECgYEAxvpHtgCgD849tqZYMgOTevCn
U/kwxltoMOClB39icNA+gxj8prc6FTTMwnVq0oGmS5UskX8k1yHCqUV1AvRU9o+q
I8L8a3F3TQKQieI/YjiUNK8A87bKkaiN65ooOnhT+I3ZjZMPR5YEyycimMp22jsv
LyX/35J/wf1rNiBs/YECQQDvtxgmMhE+PeajXqw1w2C3Jds27hI3RPDnamEyWr/L
KkSplbKTF6FuFDYOFdJNPrfxm1tx2MZ2cBfs+h/GnCJVAkEA75Z9w7q8obbqGBHW
9bpuFvLjW7bbqO7HBuXYX9zQcZL6GSArFP0ba5lhgH1qsVQfxVWVyiV9/chme7xc
ljfvkQJBAJ7MpSPQcRnRefNp6R0ok+5gFqt55PlWI1y6XS81bO7Szm+laooE0n0Q
yIpmLE3dqY9VgquVlkupkD/9poU0s40CQD118ZVAVht1/N9n1Cj9RjiE3mYspnTT
rCLM25Db6Gz6M0Y2xlaAB4S2uBhqE/Chj/TjW6WbsJJl0kRzsZynhMECQFYKiM1C
T4LB26ynW00VE8z4tEWSoYt4/Vn/5wFhalVjzoSJ8Hm2qZiObRYLQ1m0X4KnkShk
Gnl54dJHT+EhlfY=
-----END PRIVATE KEY-----</p>
</body>
</html>
"""
