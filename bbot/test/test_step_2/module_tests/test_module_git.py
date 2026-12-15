from .base import ModuleTestBase
from bbot.test.worker import HTTPSERVER_URL


class TestGit(ModuleTestBase):
    targets = [
        f"{HTTPSERVER_URL}/",
        f"{HTTPSERVER_URL}/test/asdf",
        f"{HTTPSERVER_URL}/test2",
    ]

    modules_overrides = ["git", "http"]

    git_config = """[core]
    repositoryformatversion = 0
    filemode = true
    bare = false
    logallrefupdates = true"""

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"uri": "/.git/config"}, respond_args={"response_data": self.git_config}
        )
        module_test.set_expect_requests(
            expect_args={"uri": "/test/.git/config"}, respond_args={"response_data": self.git_config}
        )
        module_test.set_expect_requests(
            expect_args={"uri": "/test/asdf/.git/config"}, respond_args={"response_data": self.git_config}
        )
        module_test.set_expect_requests(expect_args={"uri": "/test2/.git/config"}, respond_args={"response_data": ""})

    def check(self, module_test, events):
        assert any(e.type == "FINDING" and f"{HTTPSERVER_URL}/.git/config" in e.data["description"] for e in events)
        assert any(
            e.type == "FINDING" and f"{HTTPSERVER_URL}/test/.git/config" in e.data["description"] for e in events
        )
        assert any(
            e.type == "FINDING" and f"{HTTPSERVER_URL}/test/asdf/.git/config" in e.data["description"] for e in events
        )
        assert not any(
            e.type == "FINDING" and f"{HTTPSERVER_URL}/test2/.git/config" in e.data["description"] for e in events
        )
        assert any(
            e.type == "CODE_REPOSITORY" and "git-directory" in e.tags and e.data["url"] == f"{HTTPSERVER_URL}/.git/"
            for e in events
        )
