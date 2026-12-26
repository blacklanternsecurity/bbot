import time
import threading
import subprocess
from types import SimpleNamespace
from itertools import chain
from importlib.metadata import version as installed_version

from ..bbot_fixtures import *


@pytest.mark.asyncio
async def test_depsinstaller(monkeypatch, bbot_scanner):
    scan = bbot_scanner(
        "127.0.0.1",
    )
    await scan._prep()

    # test shell
    test_file = Path("/tmp/test_file")
    test_file.unlink(missing_ok=True)
    scan.helpers.depsinstaller.shell(module="plumbus", commands=[f"touch {test_file}"])
    assert test_file.is_file()
    test_file.unlink(missing_ok=True)

    # test tasks
    scan.helpers.depsinstaller.tasks(
        module="plumbus",
        tasks=[{"name": "test task execution", "ansible.builtin.shell": {"cmd": f"touch {test_file}"}}],
    )
    assert test_file.is_file()
    test_file.unlink(missing_ok=True)

    await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_data_dir_is_private(bbot_scanner):
    """
    Only its owner can enter the installer's data folder. A folder left open by an earlier version is closed
    the next time the installer starts.
    """
    from bbot.core.helpers.depsinstaller import DepsInstaller

    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    data_dir = scan.helpers.depsinstaller.data_dir
    assert data_dir.stat().st_mode & 0o777 == 0o700

    data_dir.chmod(0o775)
    DepsInstaller(scan.helpers)
    assert data_dir.stat().st_mode & 0o777 == 0o700

    await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_pip_deps_satisfied(bbot_scanner):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    # pydantic is a core dependency, so it's always installed
    pydantic_version = installed_version("pydantic")
    assert installer._pip_deps_satisfied([]) == (True, "")
    assert installer._pip_deps_satisfied(["pydantic"]) == (True, "")
    assert installer._pip_deps_satisfied([f"pydantic=={pydantic_version}", "pydantic>=1.0"]) == (True, "")

    # not installed
    satisfied, reason = installer._pip_deps_satisfied(["bbot-nonexistent-package"])
    assert satisfied is False
    assert "is not installed" in reason

    # installed, but not at a version that satisfies the requirement
    satisfied, reason = installer._pip_deps_satisfied(["pydantic==0.0.1"])
    assert satisfied is False
    assert "does not satisfy" in reason

    # a single unsatisfied dep is enough to fail the whole set
    assert installer._pip_deps_satisfied(["pydantic", "bbot-nonexistent-package"])[0] is False

    # requirements that don't apply to this interpreter are skipped
    assert installer._pip_deps_satisfied(['bbot-nonexistent-package; python_version < "3.0"']) == (True, "")

    # requirements we can't parse are assumed satisfied
    assert installer._pip_deps_satisfied(["git+https://github.com/blacklanternsecurity/bbot.git"]) == (True, "")

    await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_pip_constraints(monkeypatch, bbot_scanner):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    commands = []

    class MockProcess:
        stdout = "Successfully installed nothing"

    async def mock_run(command, *args, **kwargs):
        commands.append(command)
        return MockProcess()

    monkeypatch.setattr(installer.parent_helper, "run", mock_run)

    def last_constraints():
        command = commands[-1]
        return Path(command[command.index("--constraint") + 1]).read_text()

    # custom constraints are passed through to pip
    assert await installer.pip_install(["pydantic"], constraints=["pydantic==1.2.3"]) is True
    assert "pydantic==1.2.3" in last_constraints()

    # modules without custom constraints fall back to bbot's own constraints
    for no_constraints in ([], None):
        assert await installer.pip_install(["pydantic"], constraints=no_constraints) is True
        bbot_constraints = last_constraints()
        assert "pydantic==1.2.3" not in bbot_constraints
        assert "pydantic" in bbot_constraints

    await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_stale_pip_cache(monkeypatch, bbot_scanner):
    """
    A cached dependency success must not be trusted when its pip packages have since vanished
    from the environment, e.g. because the virtualenv was rebuilt by `uv sync`.
    """
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    pip_installs = []

    async def mock_pip_install(packages, constraints=None):
        pip_installs.append(list(packages))
        return True

    async def mock_install_core_deps():
        return

    monkeypatch.setattr(installer, "pip_install", mock_pip_install)
    monkeypatch.setattr(installer, "install_core_deps", mock_install_core_deps)
    # keep our fake modules out of the shared setup status cache
    monkeypatch.setattr(installer, "setup_status_cache", scan.helpers.temp_filename())
    monkeypatch.setattr(installer, "setup_status", {})

    missing_module = "deps_test_missing"
    present_module = "deps_test_present"
    preloaded = scan.preset.module_loader._preloaded
    for module_name, pip_dep in ((missing_module, "bbot-nonexistent-package"), (present_module, "pydantic")):
        preloaded[module_name] = {
            "sudo": False,
            "deps": {
                "apt": [],
                "shell": [],
                "pip": [pip_dep],
                "pip_constraints": [],
                "common": [],
                "ansible": [],
            },
        }

    try:
        # first run: nothing is cached yet, so both modules install their deps.
        # the batch pass covers them in one resolver call, so assert on the set of
        # specs that reached pip rather than on how many subprocesses carried them
        succeeded, failed = await installer.install(missing_module, present_module)
        assert not failed
        assert succeeded == sorted([missing_module, present_module])
        assert sorted(chain(*pip_installs)) == ["bbot-nonexistent-package", "pydantic"]

        # second run: the cache is warm, but only pydantic is actually installed.
        # the missing package must be reinstalled instead of silently assumed present
        pip_installs.clear()
        succeeded, failed = await installer.install(missing_module, present_module)
        assert not failed
        assert succeeded == sorted([missing_module, present_module])
        assert sorted(chain(*pip_installs)) == ["bbot-nonexistent-package"]
    finally:
        for module_name in (missing_module, present_module):
            preloaded.pop(module_name, None)
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_batch_covers_satisfied_deps(monkeypatch, bbot_scanner):
    """
    The batch pass must cover every spec it installs, including ones already present in
    the environment. Leaving those uncovered made each owning module spawn its own no-op
    pip subprocess, which dominated `bbot --install-all-deps`.
    """
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    pip_installs = []

    async def mock_pip_install(packages, constraints=None):
        pip_installs.append(list(packages))
        return True

    async def mock_install_core_deps():
        return

    monkeypatch.setattr(installer, "pip_install", mock_pip_install)
    monkeypatch.setattr(installer, "install_core_deps", mock_install_core_deps)
    monkeypatch.setattr(installer, "setup_status_cache", scan.helpers.temp_filename())
    monkeypatch.setattr(installer, "setup_status", {})

    preloaded = scan.preset.module_loader._preloaded
    # pydantic is installed in every test environment, so these are the "satisfied" case
    # distinct specs so the two modules hash differently; both are already installed,
    # which is precisely the case the batch pass used to leave uncovered
    shared_modules = ["deps_batch_a", "deps_batch_b"]
    shared_specs = {"deps_batch_a": "pydantic", "deps_batch_b": "orjson"}
    constrained_module = "deps_batch_constrained"
    for module_name in shared_modules:
        preloaded[module_name] = {
            "sudo": False,
            "deps": {
                "apt": [],
                "shell": [],
                "pip": [shared_specs[module_name]],
                "pip_constraints": [],
                "common": [],
                "ansible": [],
            },
        }
    preloaded[constrained_module] = {
        "sudo": False,
        "deps": {
            "apt": [],
            "shell": [],
            "pip": ["pydantic"],
            "pip_constraints": ["pydantic>=1.0"],
            "common": [],
            "ansible": [],
        },
    }

    try:
        succeeded, failed = await installer.install(*shared_modules)
        assert not failed
        assert succeeded == sorted(shared_modules)
        # one resolver pass covers both modules; neither may add a subprocess of its own
        assert pip_installs == [["pydantic", "orjson"]]

        # a spec shared with a module carrying custom constraints must still be resolved
        # against those constraints, so the batch may not claim it
        pip_installs.clear()
        # install() re-reads the status cache under the lock, so a fresh file is what
        # actually makes this a cold run
        monkeypatch.setattr(installer, "setup_status_cache", scan.helpers.temp_filename())
        monkeypatch.setattr(installer, "setup_status", {})
        succeeded, failed = await installer.install(*shared_modules, constrained_module)
        assert not failed
        assert succeeded == sorted([*shared_modules, constrained_module])
        # pydantic is claimed by the constrained module, so only orjson may be covered
        assert installer._batch_installed == {"orjson"}
        assert ["pydantic"] in pip_installs
    finally:
        for module_name in (*shared_modules, constrained_module):
            preloaded.pop(module_name, None)
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_ansible_failure_reports_stderr_and_cleans_artifacts(monkeypatch, bbot_scanner):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller
    from bbot.core.helpers.depsinstaller import installer as installer_module

    artifact_dirs = []

    def fake_run(**kwargs):
        artifact = Path(kwargs["artifact_dir"]) / kwargs["ident"]
        artifact.mkdir(parents=True)
        artifact_dirs.append(artifact)
        failed = {"event": "runner_on_failed", "event_data": {"res": {"stderr": "unarchive: bad tarball"}}}
        return SimpleNamespace(status="failed", rc=2, events=[failed])

    monkeypatch.setattr(installer_module, "run", fake_run)
    try:
        success, err = installer.ansible_run(module="command", args={"cmd": "true"})
        assert success is False
        assert err == "unarchive: bad tarball"
        assert artifact_dirs and not artifact_dirs[0].exists()
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_discards_corrupt_fact_cache_on_each_install(monkeypatch, bbot_scanner, tmp_path):
    """A fact cache entry corrupted after the installer was built must still be discarded, under install.lock."""
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    fact_cache = tmp_path / "fact_cache"
    fact_cache.mkdir()
    lock_held_during_discard = []

    async def mock_install_core_deps():
        return

    def lock_is_held():
        with open(tmp_path / "install.lock", "w") as probe:
            return not installer._try_lock(probe)

    discard = installer._discard_corrupt_fact_cache

    def tracking_discard():
        lock_held_during_discard.append(lock_is_held())
        discard()

    monkeypatch.setattr(installer, "data_dir", tmp_path)
    monkeypatch.setattr(installer, "setup_status_cache", tmp_path / "setup_status.json")
    monkeypatch.setattr(installer, "ansible_fact_cache", fact_cache)
    monkeypatch.setattr(installer, "_core_deps_cached", lambda: False)
    monkeypatch.setattr(installer, "install_core_deps", mock_install_core_deps)
    monkeypatch.setattr(installer, "_discard_corrupt_fact_cache", tracking_discard)
    try:
        for attempt in range(2):
            corrupt = fact_cache / "localhost"
            corrupt.write_text('{"ansible_facts": ')
            valid = fact_cache / "otherhost"
            valid.write_text('{"ansible_facts": {}}')
            await installer.install("deps_test_no_such_module")
            assert not corrupt.exists(), f"corrupt fact cache entry survived install #{attempt + 1}"
            assert valid.exists()
        assert lock_held_during_discard == [True, True]
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_concurrent_installs_share_one_event_loop(monkeypatch, bbot_scanner, tmp_path):
    """
    Two scans in one process each open their own install.lock fd. If the second takes the
    flock synchronously while the first is suspended inside it, the loop thread blocks and
    the first can never resume to release it.
    """
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    async def mock_install(*modules):
        await asyncio.sleep(0.5)
        return sorted(modules), []

    monkeypatch.setattr(installer, "data_dir", tmp_path)
    monkeypatch.setattr(installer, "setup_status_cache", tmp_path / "setup_status.json")
    monkeypatch.setattr(installer, "_core_deps_cached", lambda: False)
    monkeypatch.setattr(installer, "_install", mock_install)

    results = []

    async def both():
        results.extend(await asyncio.gather(installer.install("a"), installer.install("b")))

    # own loop on a daemon thread: a deadlocked loop cannot time itself out
    worker = threading.Thread(target=asyncio.run, args=(both(),), daemon=True)
    try:
        worker.start()
        worker.join(timeout=10)
        assert not worker.is_alive(), "concurrent install() calls deadlocked the event loop on install.lock"
        assert results == [(["a"], []), (["b"], [])]
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_waiter_does_not_block_on_unrelated_installs(monkeypatch, bbot_scanner):
    """
    A lock holder installs its whole module list under a single hold. A waiter whose own
    deps land partway through that chain must return as soon as they land, rather than
    blocking for the remainder of the holder's unrelated work.
    """
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller

    async def mock_install_core_deps():
        return

    status_cache = Path(scan.helpers.temp_filename())
    monkeypatch.setattr(installer, "install_core_deps", mock_install_core_deps)
    monkeypatch.setattr(installer, "setup_status_cache", status_cache)
    monkeypatch.setattr(installer, "setup_status", {})
    monkeypatch.setattr(installer, "_setup_status_stamp", None)
    monkeypatch.setattr(installer, "_core_deps_cached", lambda: True)

    mine = "deps_test_waiter_mine"
    preloaded = scan.preset.module_loader._preloaded
    preloaded[mine] = {
        "sudo": False,
        "deps": {
            "apt": [],
            "shell": [],
            "pip": [],
            "pip_constraints": [],
            "common": [],
            "ansible": [{"name": f"{mine} task"}],
        },
    }
    mine_hash = installer._module_hash(preloaded[mine])

    holder_chain_secs = 6
    lock_path = str(installer.data_dir / "install.lock")
    # a real second process, because the convoy this guards against is cross-process
    holder_src = (
        "import fcntl,json,sys,time\n"
        "f=open(sys.argv[1],'w')\n"
        "fcntl.flock(f,fcntl.LOCK_EX)\n"
        "print('locked',flush=True)\n"
        "time.sleep(0.5)\n"
        "open(sys.argv[2],'w').write(json.dumps({sys.argv[3]:True}))\n"
        f"time.sleep({holder_chain_secs})\n"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", holder_src, lock_path, str(status_cache), mine_hash],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "locked"

        start = time.time()
        succeeded, failed = await installer.install(mine)
        waited = time.time() - start

        assert not failed
        assert succeeded == [mine]
        assert waited < holder_chain_secs, (
            f"waiter blocked {waited:.2f}s on the holder's unrelated work; "
            f"it should have returned once its own dep was published"
        )
    finally:
        holder.kill()
        holder.wait()
        preloaded.pop(mine, None)
        await scan._cleanup()


def test_sql_modules_request_sqlalchemy_asyncio_extra():
    """SQLAlchemy 2.1 moved greenlet out of its default install and into the `asyncio` extra.

    The SQL output modules drive `sqlalchemy.ext.asyncio`, which hard-requires greenlet, so each
    one must ask for the extra explicitly. A bare `sqlmodel` resolves without greenlet and the
    module then hard-fails setup at scan time.
    """
    from bbot.core.modules import MODULE_LOADER

    MODULE_LOADER.preload()
    preloaded = MODULE_LOADER.preloaded()

    sqlmodel_modules = sorted(
        name
        for name, module in preloaded.items()
        if any(dep.split("[")[0].split("=")[0].split("~")[0].strip() == "sqlmodel" for dep in module["deps"]["pip"])
    )
    assert sqlmodel_modules, "expected to find modules depending on sqlmodel"

    for module_name in sqlmodel_modules:
        deps_pip = preloaded[module_name]["deps"]["pip"]
        provides_greenlet = any(
            (dep.startswith("sqlmodel[") and "asyncio" in dep.split("]")[0])
            or dep.split("=")[0].split("~")[0].split("<")[0].split(">")[0].strip() == "greenlet"
            for dep in deps_pip
        )
        assert provides_greenlet, (
            f"{module_name}.deps_pip must pull in greenlet "
            f"(via sqlmodel[asyncio] or an explicit greenlet dep), got {deps_pip}"
        )


def test_darwin_homebrew_packages():
    from bbot.core.helpers.depsinstaller import darwin

    # tools from the Xcode Command Line Tools and the macOS SDK need nothing from Homebrew
    assert darwin.homebrew_packages(["gcc", "git", "make", "libpcap"]) == []
    # everything else keeps its name, in order, without duplicates
    assert darwin.homebrew_packages(["autoconf", "gcc", "automake", "autoconf"]) == ["autoconf", "automake"]
    # comma-separated strings, as some tasks use
    assert darwin.homebrew_packages("chromium,xz, openssl") == ["xz", "openssl"]


def test_darwin_adapt_tasks():
    from bbot.core.helpers.depsinstaller import darwin
    from bbot.core.shared_deps import DEP_MASSCAN

    shell_task = {"name": "build", "command": {"cmd": "make"}, "become": True}
    package_task = {
        "name": "deps",
        "package": {"name": ["gcc", "autoconf"], "state": "present", "update_cache": True},
        "become": True,
    }
    tasks = [shell_task, package_task]
    adapted = darwin.adapt_tasks(tasks)
    # Homebrew refuses to run as root, has no update_cache, and gets its own package names
    assert adapted == [
        shell_task,
        {"name": "deps", "package": {"name": ["autoconf"], "state": "present"}, "become": False},
    ]
    # the caller's tasks are left alone, since they're shared between scans
    assert package_task["become"] is True
    assert package_task["package"]["name"] == ["gcc", "autoconf"]

    # a package task with nothing left to install is dropped: masscan builds against the macOS SDK.
    # The Debian one stays, for Ansible to skip.
    adapted = darwin.adapt_tasks(DEP_MASSCAN)
    assert [t["name"] for t in adapted if "package" in t] == ["install os deps (Debian)"]
    assert [t["name"] for t in adapted if "package" not in t] == [t["name"] for t in DEP_MASSCAN if "package" not in t]


def test_darwin_task_can_run():
    from bbot.core.helpers.depsinstaller import darwin

    facts = {"os_family": "Darwin", "system": "Darwin", "distribution": "MacOSX", "architecture": "arm64"}
    assert darwin.task_can_run({"name": "no condition"}, facts) is True
    assert darwin.task_can_run({"when": "ansible_facts['os_family'] == 'Debian'"}, facts) is False
    assert darwin.task_can_run({"when": "ansible_facts['os_family'] != 'Debian'"}, facts) is True
    assert darwin.task_can_run({"when": "ansible_facts['architecture'] == 'x86_64'"}, facts) is False
    # every condition in a list has to hold
    assert darwin.task_can_run({"when": ["ansible_facts['os_family'] == 'Darwin'", "false"]}, facts) is False
    # a variable registered by an earlier task can't be judged up front, so the task might run
    assert darwin.task_can_run({"when": "java_installed.rc != 0"}, facts) is True
    assert (
        darwin.task_can_run({"when": "ansible_facts['os_family'] == 'Debian' and java_installed.rc != 0"}, facts)
        is False
    )


def test_darwin_needs_root():
    from bbot.core.helpers.depsinstaller import darwin
    from bbot.core.shared_deps import SHARED_DEPS

    # Homebrew never needs root, and neither does a Chromium snapshot download; the sudo
    # tasks in the Chromium deps only run on Debian
    for name, tasks in SHARED_DEPS.items():
        assert darwin.needs_root(tasks) is False, f"shared dependency {name} would prompt for sudo on macOS"
    assert darwin.needs_root([{"name": "x", "command": "true", "become": True}]) is True
    assert (
        darwin.needs_root(
            [{"name": "x", "command": "true", "become": True, "when": "ansible_facts['os_family'] == 'Debian'"}]
        )
        is False
    )


def test_darwin_module_preload_sudo(monkeypatch):
    """On macOS, a module only asks for sudo when one of its tasks would actually run with it."""
    from bbot.core import modules
    from bbot.core.modules import MODULE_LOADER

    gowitness = Path(modules.__file__).parent.parent / "modules" / "gowitness.py"
    portscan = Path(modules.__file__).parent.parent / "modules" / "portscan.py"
    # on Linux, both install packages with sudo
    monkeypatch.setattr(modules, "os_platform", lambda: "linux")
    assert MODULE_LOADER.preload_module(gowitness)["sudo"] is True
    assert MODULE_LOADER.preload_module(portscan)["sudo"] is True
    monkeypatch.setattr(modules, "os_platform", lambda: "darwin")
    assert MODULE_LOADER.preload_module(gowitness)["sudo"] is False
    assert MODULE_LOADER.preload_module(portscan)["sudo"] is False


@pytest.mark.asyncio
async def test_depsinstaller_darwin_core_deps(monkeypatch, bbot_scanner):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller
    from bbot.core.helpers.depsinstaller import darwin

    try:
        # Linux keeps the core deps it always had
        monkeypatch.setattr(installer, "os_platform", "linux")
        assert installer.core_deps == installer.CORE_DEPS
        # macOS adds GNU tar, which Ansible's unarchive needs for tarballs
        monkeypatch.setattr(installer, "os_platform", "darwin")
        assert installer.core_deps["gtar"] == "gnu-tar"
        assert set(installer.CORE_DEPS).issubset(installer.core_deps)

        # installing core deps on macOS goes through Homebrew, without asking for a sudo password
        ensure_root_calls = []
        playbooks = []
        monkeypatch.setattr(installer, "ensure_root", lambda *a, **kw: ensure_root_calls.append(a))
        monkeypatch.setattr(installer, "_core_dep_satisfied", lambda command: command not in ("gtar", "xz"))
        monkeypatch.setattr(installer, "ansible_run", lambda tasks: playbooks.append(tasks) or (True, ""))
        monkeypatch.setattr(installer.parent_helper, "cache_dir", installer.data_dir)
        await installer.install_core_deps()
        assert ensure_root_calls == []
        assert len(playbooks) == 1
        adapted = [task for task in darwin.adapt_tasks(playbooks[0]) if darwin.task_can_run(task)]
        installed = sorted(name for task in adapted if "package" in task for name in task["package"]["name"])
        assert installed == ["gnu-tar", "xz"]
        assert not any(task.get("become") for task in adapted)
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_darwin_without_homebrew(monkeypatch, bbot_scanner, caplog):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller
    from bbot.core.helpers.depsinstaller import installer as installer_module

    def fake_run(**kwargs):
        raise AssertionError("ansible should not run without Homebrew")

    monkeypatch.setattr(installer_module, "run", fake_run)
    monkeypatch.setattr(installer, "os_platform", "darwin")
    monkeypatch.setattr(installer.parent_helper, "which", lambda binary: None)
    try:
        success, err = installer.ansible_run(tasks=[{"name": "x", "package": {"name": ["xz"]}, "become": True}])
        assert success is False
        assert "Homebrew" in err
        assert "https://brew.sh" in caplog.text
        assert installer.apt_install(["xz"]) is False
        # nothing to install is not a failure, even without Homebrew
        assert installer.apt_install(["gcc", "make"]) is True
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_openssl_headers(monkeypatch, bbot_scanner):
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller
    try:
        checked = []
        monkeypatch.setattr(Path, "exists", lambda self: checked.append(str(self)) or False)
        monkeypatch.setattr(installer, "os_platform", "darwin")
        assert installer._core_dep_satisfied("openssl_dev_headers") is False
        assert checked == installer.OPENSSL_HEADERS["darwin"]
        checked.clear()
        monkeypatch.setattr(installer, "os_platform", "linux")
        assert installer._core_dep_satisfied("openssl_dev_headers") is False
        assert checked == installer.OPENSSL_HEADERS_DEFAULT
    finally:
        await scan._cleanup()


@pytest.mark.asyncio
async def test_depsinstaller_sudo_prompt_without_tty(monkeypatch, bbot_scanner, caplog):
    """Without a TTY, getpass reads stdin and raises EOFError at its end. That must not crash the scan."""
    scan = bbot_scanner("127.0.0.1")
    await scan._prep()
    installer = scan.helpers.depsinstaller
    from bbot.core.helpers.depsinstaller import installer as installer_module

    def no_tty(*args, **kwargs):
        raise EOFError

    monkeypatch.delenv("BBOT_SUDO_PASS", raising=False)
    monkeypatch.setattr(installer, "_sudo_password", None)
    monkeypatch.setattr(installer_module.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(installer_module, "can_sudo_without_password", lambda: False)
    monkeypatch.setattr(installer_module.getpass, "getpass", no_tty)
    try:
        installer.ensure_root("test needs root")
        assert installer._sudo_password is None
        assert "Set BBOT_SUDO_PASS" in caplog.text
    finally:
        await scan._cleanup()


@pytest.mark.parametrize(
    "os_platform,cpu_arch,node_platform,legba_platform",
    [
        ("linux", "x86_64", "linux-x64", "linux-x86_64"),
        ("linux", "aarch64", "linux-arm64", "linux-arm64"),
        ("darwin", "arm64", "darwin-arm64", "apple-darwin-arm64"),
        ("darwin", "x86_64", "darwin-x64", "apple-darwin-x86_64"),
    ],
)
def test_binary_download_platforms(os_platform, cpu_arch, node_platform, legba_platform):
    """Tools that name their release builds their own way get the right build for each platform."""
    import jinja2
    from bbot.core import modules
    from bbot.core.modules import MODULE_LOADER
    from bbot.core.helpers.misc import search_format_dict

    rust_arch = "arm64" if cpu_arch == "aarch64" else cpu_arch
    golang_arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(cpu_arch, cpu_arch)
    variables = {
        "BBOT_OS_PLATFORM": os_platform,
        "BBOT_OS": "macOS" if os_platform == "darwin" else os_platform,
        "BBOT_CPU_ARCH": cpu_arch,
        "BBOT_CPU_ARCH_RUST": rust_arch,
        "BBOT_CPU_ARCH_GOLANG": golang_arch,
    }
    # preload straight from disk, since scans substitute this machine's values into the shared loader
    modules_dir = Path(modules.__file__).parent.parent / "modules"
    preloaded = {m: MODULE_LOADER.preload_module(modules_dir / f"{m}.py") for m in ("retirejs", "legba", "trajan")}

    def facts(module):
        tasks = search_format_dict(preloaded[module]["deps"]["ansible"], **variables)
        set_fact = next(task["set_fact"] for task in tasks if "set_fact" in task)
        return {k: jinja2.Template(v).render() for k, v in set_fact.items()}, tasks

    # Node.js: node-v<version>-<os>-<arch>
    retirejs_facts, _ = facts("retirejs")
    assert retirejs_facts["node_platform"] == node_platform

    # legba: macOS builds are "apple-darwin", and there are none for Intel Macs, which use Homebrew
    legba_facts, _ = facts("legba")
    assert legba_facts["legba_platform"] == legba_platform
    assert legba_facts["legba_from_homebrew"] == str(os_platform == "darwin" and cpu_arch == "x86_64")

    # trajan publishes darwin_<arch> builds
    trajan_tasks = search_format_dict(preloaded["trajan"]["deps"]["ansible"], **variables)
    assert trajan_tasks[0]["unarchive"]["src"].endswith(f"_{os_platform}_{golang_arch}.tar.gz")
