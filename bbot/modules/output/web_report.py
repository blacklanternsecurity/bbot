from bbot.modules.output.base import BaseOutputModule
import markdown
import html
import re
from bbot.core.config.models import BaseModuleConfig, Field


class web_report(BaseOutputModule):
    watched_events = ["URL", "TECHNOLOGY", "FINDING"]
    meta = {
        "description": "Create a markdown report with web assets",
        "created_date": "2023-02-08",
        "author": "@liquidsec",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output to file")
        css_theme_file: str = Field(
            "https://cdnjs.cloudflare.com/ajax/libs/github-markdown-css/5.1.0/github-markdown.min.css",
            description="CSS theme URL for HTML output",
        )

    deps_pip = ["markdown~=3.4.3"]

    # the characters markdown lets a backslash escape
    _markdown_special_regex = re.compile(r"([\\`*_{}\[\]()#+\-.!])")
    # a line break lets the text after it start a new markdown block
    _line_break_regex = re.compile(r"[\r\n]+")

    def escape(self, text):
        """
        Escape text from the scan for both HTML and markdown, and keep it on one line, so the report shows it as written.
        """
        text = self._line_break_regex.sub(" ", html.escape(text))
        return self._markdown_special_regex.sub(r"\\\1", text)

    async def setup(self):
        html_css_file = self.config.get("css_theme_file", "")

        self.html_header = f"""
        <!DOCTYPE html>
        <html>
        <head>
        <link rel="stylesheet" href="{html_css_file}">
        </head>
        <body>
        """

        self.html_footer = "</body></html>"
        self.web_assets = {}
        self.markdown = ""

        self._prep_output_dir("web_report.html")
        return True

    async def handle_event(self, event):
        if event.type == "URL":
            parsed = event.parsed_url
            host = f"{parsed.scheme}://{parsed.netloc}/"
            if host not in self.web_assets.keys():
                self.web_assets[host] = {"URL": []}
            parent_chain = []

            current_parent = event.parent
            while not current_parent.type == "SCAN":
                parent_chain.append(
                    f" ({current_parent.module})---> [{current_parent.type}]:{self.escape(current_parent.pretty_string)}"
                )
                current_parent = current_parent.parent

            parent_chain.reverse()
            parent_chain_text = (
                "".join(parent_chain)
                + f" ({event.module})---> "
                + f"[{event.type}]:{self.escape(event.pretty_string)}"
            )
            self.web_assets[host]["URL"].append(f"**{self.escape(event.pretty_string)}**: {parent_chain_text}")

        else:
            current_parent = event.parent
            parsed = None
            while 1:
                if current_parent.type == "URL":
                    parsed = current_parent.parsed_url
                    break
                current_parent = current_parent.parent
                if current_parent.parent.type == "SCAN":
                    break
            if parsed:
                host = f"{parsed.scheme}://{parsed.netloc}/"
                if host not in self.web_assets.keys():
                    self.web_assets[host] = {"URL": []}
                if event.type not in self.web_assets[host].keys():
                    self.web_assets[host][event.type] = [self.escape(event.pretty_string)]
                else:
                    self.web_assets[host][event.type].append(self.escape(event.pretty_string))

    async def report(self):
        for host in self.web_assets.keys():
            self.markdown += f"# {self.escape(host)}\n\n"

            for event_type in self.web_assets[host].keys():
                self.markdown += f"### {event_type}\n"
                dedupe = []
                for e in self.web_assets[host][event_type]:
                    if e in dedupe:
                        continue
                    dedupe.append(e)
                    self.markdown += f"* {e}\n"
                self.markdown += "\n"

        if self.file is not None:
            self.file.write(self.html_header)
            self.file.write(markdown.markdown(self.markdown))
            self.file.write(self.html_footer)
            self.file.flush()
            self.info(f"Web Report saved to {self.output_file}")
