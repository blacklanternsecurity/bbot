import os
import json
from subprocess import CompletedProcess

from .base import ModuleTestBase


trajan_github_output = json.dumps(
    {
        "summary": {"repositories": 1, "workflows": 3, "findings": 1, "errors": 0},
        "findings": [
            {
                "type": "pwn_request",
                "severity": "critical",
                "confidence": "high",
                "complexity": "zero_click",
                "platform": "github",
                "class": "injection",
                "repository": "blacklanternsecurity/bbot",
                "workflow": "CI",
                "workflow_file": ".github/workflows/ci.yml",
                "job": "build",
                "step": "checkout",
                "line": 42,
                "trigger": "pull_request_target",
                "evidence": "on: pull_request_target\nwith:\n  ref: ${{ github.event.pull_request.head.sha }}",
                "remediation": "Avoid using pull_request_target with user-controlled refs",
            }
        ],
    }
)

trajan_gitlab_output = json.dumps(
    {
        "summary": {"repositories": 1, "workflows": 2, "findings": 1, "errors": 0},
        "findings": [
            {
                "type": "token_exposure",
                "severity": "high",
                "confidence": "high",
                "platform": "gitlab",
                "class": "secrets_exposure",
                "repository": "someorg/somerepo",
                "workflow": "deploy",
                "workflow_file": ".gitlab-ci.yml",
                "evidence": "CI_JOB_TOKEN exposed in script block via echo $CI_JOB_TOKEN",
            }
        ],
    }
)

trajan_ado_output = json.dumps(
    {
        "summary": {"repositories": 1, "workflows": 1, "findings": 1, "errors": 0},
        "findings": [
            {
                "type": "script_injection",
                "severity": "high",
                "confidence": "medium",
                "platform": "azuredevops",
                "class": "injection",
                "repository": "myproject/myrepo",
                "workflow": "Build Pipeline",
                "workflow_file": "azure-pipelines.yml",
                "job": "build",
                "step": "run_script",
                "line": 15,
                "trigger": "pullRequest",
                "evidence": "script: echo $(Build.SourceBranch)",
            }
        ],
    }
)

trajan_jfrog_output = json.dumps(
    {
        "instance": "https://mycompany.jfrog.io",
        "artifactSecrets": [
            {
                "artifact": "config.yaml",
                "path": "libs-release/com/example/config.yaml",
                "repo": "libs-release",
                "secretTypes": ["aws_access_key", "generic_api_key"],
                "value": "AKIA...",
            }
        ],
        "buildSecrets": [
            {
                "buildName": "release-pipeline",
                "buildNumber": "42",
                "envVar": "AWS_SECRET_KEY",
                "value": "wJalr...",
                "secretTypes": ["aws_secret_key"],
            }
        ],
        "remoteRepoCredentials": [],
        "totalSecrets": 2,
    }
)

trajan_jenkins_output = json.dumps(
    {
        "summary": {"repositories": 1, "workflows": 4, "findings": 1, "errors": 0},
        "findings": [
            {
                "type": "jenkins_script_console",
                "severity": "critical",
                "confidence": "high",
                "platform": "jenkins",
                "class": "configuration",
                "repository": "deploy-pipeline",
                "workflow": "deploy-pipeline",
                "evidence": "Script console accessible at /script without authentication",
            }
        ],
    }
)


def assert_secrets_via_env(runs, expected_env):
    """trajan gets its secrets from its environment, never from its command line, and still inherits the operator's environment."""
    assert runs, "trajan was never run"
    for cmd, env in runs:
        for flag in ("--token", "--username", "--password"):
            assert flag not in cmd, f"{flag} on trajan's command line: {cmd}"
        for name, value in expected_env.items():
            assert not any(value in arg for arg in cmd), f"{name} value on trajan's command line: {cmd}"
            assert env.get(name) == value, f"{name} not set in trajan's environment"
        assert env.get("PATH") == os.environ.get("PATH"), "trajan didn't inherit the operator's environment"


class TestTrajanGithub(ModuleTestBase):
    targets = ["https://github.com/blacklanternsecurity/bbot"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"github_token": "test-gh-token"}}}
    expected_env = {"GH_TOKEN": "test-gh-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "github" in cmd
                assert "--repo" in cmd
                repo_idx = cmd.index("--repo")
                assert cmd[repo_idx + 1] == "blacklanternsecurity/bbot"
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_github_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 1, f"Expected 1 FINDING, got {len(findings)}"
        finding = findings[0]
        assert "pwn_request" in finding.data["name"]
        assert finding.data["severity"] == "CRITICAL"
        assert "CI" in finding.data["description"]


class TestTrajanGithubBorrowedKeyList(TestTrajanGithub):
    """A list-valued GitHub api_key borrowed from another module reaches trajan as its first key."""

    config_overrides = {"modules": {"github_org": {"api_key": ["borrowed-key-1", "borrowed-key-2"]}}}
    expected_env = {"GH_TOKEN": "borrowed-key-1"}


class TestTrajanGitlab(ModuleTestBase):
    targets = ["https://gitlab.com/someorg/somerepo"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"gitlab_token": "test-gl-token"}}}
    expected_env = {"GITLAB_TOKEN": "test-gl-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "gitlab" in cmd
                assert "--project" in cmd
                project_idx = cmd.index("--project")
                assert cmd[project_idx + 1] == "someorg/somerepo"
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_gitlab_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 1, f"Expected 1 FINDING, got {len(findings)}"
        finding = findings[0]
        assert "token_exposure" in finding.data["name"]
        assert finding.data["severity"] == "HIGH"
        assert "deploy" in finding.data["description"]


class TestTrajanAdo(ModuleTestBase):
    targets = ["https://dev.azure.com/myorg/myproject/_git/myrepo"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"ado_token": "test-ado-token"}}}
    expected_env = {"AZURE_DEVOPS_PAT": "test-ado-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "ado" in cmd
                assert "--org" in cmd
                org_idx = cmd.index("--org")
                assert cmd[org_idx + 1] == "myorg"
                assert "--repo" in cmd
                repo_idx = cmd.index("--repo")
                assert cmd[repo_idx + 1] == "myproject/myrepo"
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_ado_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 1, f"Expected 1 FINDING, got {len(findings)}"
        finding = findings[0]
        assert "script_injection" in finding.data["name"]
        assert finding.data["severity"] == "HIGH"
        assert "Build Pipeline" in finding.data["description"]


class TestTrajanJfrog(ModuleTestBase):
    targets = ["https://mycompany.jfrog.io/artifactory/libs-release"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"jfrog_token": "test-jfrog-token"}}}
    expected_env = {"JFROG_TOKEN": "test-jfrog-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "jfrog" in cmd
                assert "--url" in cmd
                url_idx = cmd.index("--url")
                assert cmd[url_idx + 1] == "https://mycompany.jfrog.io"
                assert "--secrets" in cmd
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_jfrog_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 2, f"Expected 2 FINDINGs (1 artifact + 1 build secret), got {len(findings)}"
        artifact_findings = [e for e in findings if "Artifact Secret" in e.data["name"]]
        assert len(artifact_findings) == 1
        assert "aws_access_key" in artifact_findings[0].data["name"]
        assert "config.yaml" in artifact_findings[0].data["description"]
        build_findings = [e for e in findings if "Build Secret" in e.data["name"]]
        assert len(build_findings) == 1
        assert "aws_secret_key" in build_findings[0].data["name"]
        assert "release-pipeline" in build_findings[0].data["description"]


class TestTrajanJenkins(ModuleTestBase):
    """Test Jenkins detection via TECHNOLOGY event on a non-jenkins hostname."""

    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"jenkins_token": "test-jenkins-token"}}}
    expected_env = {"JENKINS_TOKEN": "test-jenkins-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []
        # Inject a TECHNOLOGY event as if gowitness/shodan detected Jenkins
        tech_event = module_test.scan.make_event(
            {
                "technology": "jenkins",
                "url": "https://ci.blacklanternsecurity.com:8080/job/deploy-pipeline",
                "host": "ci.blacklanternsecurity.com",
            },
            "TECHNOLOGY",
            parent=module_test.scan.root_event,
        )
        await module_test.scan.ingress_module.queue_event(tech_event, {})

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "jenkins" in cmd
                assert "--url" in cmd
                url_idx = cmd.index("--url")
                assert cmd[url_idx + 1] == "https://ci.blacklanternsecurity.com:8080"
                assert "--repo" in cmd
                repo_idx = cmd.index("--repo")
                assert cmd[repo_idx + 1] == "deploy-pipeline"
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_jenkins_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 1, f"Expected 1 FINDING, got {len(findings)}"
        finding = findings[0]
        assert "jenkins_script_console" in finding.data["name"]
        assert finding.data["severity"] == "CRITICAL"


class TestTrajanJfrogTechnology(ModuleTestBase):
    """Test JFrog/Artifactory detection via TECHNOLOGY event on a non-jfrog hostname."""

    targets = ["blacklanternsecurity.com"]
    modules_overrides = ["trajan"]
    config_overrides = {"modules": {"trajan": {"jfrog_token": "test-jfrog-token"}}}
    expected_env = {"JFROG_TOKEN": "test-jfrog-token"}

    async def setup_after_prep(self, module_test):
        self.runs = []
        # Inject an "artifactory" TECHNOLOGY event on a self-hosted instance
        tech_event = module_test.scan.make_event(
            {
                "technology": "artifactory",
                "url": "https://artifacts.blacklanternsecurity.com/",
                "host": "artifacts.blacklanternsecurity.com",
            },
            "TECHNOLOGY",
            parent=module_test.scan.root_event,
        )
        await module_test.scan.ingress_module.queue_event(tech_event, {})

        async def mock_run(*command, **kwargs):
            cmd = command[0] if len(command) == 1 and isinstance(command[0], list) else list(command)
            if "trajan" in cmd:
                assert "jfrog" in cmd
                assert "--url" in cmd
                url_idx = cmd.index("--url")
                assert cmd[url_idx + 1] == "https://artifacts.blacklanternsecurity.com"
                assert "--secrets" in cmd
                self.runs.append((cmd, kwargs.get("env") or {}))
                return CompletedProcess(cmd, 0, trajan_jfrog_output, "")
            return CompletedProcess(cmd, 1, "", "")

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run", mock_run)

    def check(self, module_test, events):
        assert_secrets_via_env(self.runs, self.expected_env)
        findings = [e for e in events if e.type == "FINDING"]
        assert len(findings) == 2, f"Expected 2 FINDINGs (1 artifact + 1 build secret), got {len(findings)}"
        artifact_findings = [e for e in findings if "Artifact Secret" in e.data["name"]]
        assert len(artifact_findings) == 1
        build_findings = [e for e in findings if "Build Secret" in e.data["name"]]
        assert len(build_findings) == 1


class TestTrajanJenkinsBasicAuth(TestTrajanJenkins):
    """A configured Jenkins username/password reaches trajan even when the operator's environment has its own JENKINS_TOKEN."""

    config_overrides = {
        "modules": {"trajan": {"jenkins_username": "test-jenkins-user", "jenkins_password": "test-jenkins-pass"}}
    }
    expected_env = {"JENKINS_USERNAME": "test-jenkins-user", "JENKINS_PASSWORD": "test-jenkins-pass"}

    async def setup_after_prep(self, module_test):
        # trajan prefers JENKINS_TOKEN over JENKINS_PASSWORD, so an inherited one would silently replace the configured password
        module_test.monkeypatch.setenv("JENKINS_TOKEN", "decoy-inherited-token")
        await super().setup_after_prep(module_test)

    def check(self, module_test, events):
        super().check(module_test, events)
        for cmd, env in self.runs:
            assert "JENKINS_TOKEN" not in env, "an inherited JENKINS_TOKEN would override the configured password"
