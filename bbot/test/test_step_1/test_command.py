import time
import psutil
import contextlib
from ..bbot_fixtures import *

from bbot.test.worker import BBOT_TEST_DIR
from subprocess import CalledProcessError


@pytest.mark.asyncio
async def test_command_timeout_stops_process_tree(bbot_scanner, tmp_path):
    """A command that times out is stopped with every process it started, even one that ignores the first signal"""
    scan = bbot_scanner()
    await scan._prep()

    async def run(command):
        await scan.helpers.run(command, idle_timeout=1)

    async def run_live(command):
        async for _ in scan.helpers.run_live(command, idle_timeout=1):
            pass

    for runner in (run, run_live):
        pidfile = tmp_path / runner.__name__
        # a script's background child ignores SIGINT, and outlives the script unless it's stopped too
        command = ["sh", "-c", f"sleep 600 & echo $! > {pidfile}; wait $!"]
        with pytest.raises(asyncio.exceptions.TimeoutError):
            await runner(command)
        with contextlib.suppress(psutil.NoSuchProcess):
            child = psutil.Process(int(pidfile.read_text()))
            # a killed process can take a moment to go
            with contextlib.suppress(psutil.TimeoutExpired):
                child.wait(timeout=5)
            assert child.status() == psutil.STATUS_ZOMBIE, f"{runner.__name__}() left the script's child running"


@pytest.mark.asyncio
async def test_command(bbot_scanner):
    scan1 = bbot_scanner()
    await scan1._prep()

    # test timeouts
    command = ["sleep", "3"]
    start = time.time()
    with pytest.raises(asyncio.exceptions.TimeoutError):
        await scan1.helpers.run(command, idle_timeout=1)
    end = time.time()
    elapsed = end - start
    assert 0 < elapsed < 2

    start = time.time()
    with pytest.raises(asyncio.exceptions.TimeoutError):
        async for line in scan1.helpers.run_live(command, idle_timeout=1):
            print(line)
    end = time.time()
    elapsed = end - start
    assert 0 < elapsed < 2

    # run
    assert "plumbus\n" == (await scan1.helpers.run(["echo", "plumbus"])).stdout
    assert b"plumbus\n" == (await scan1.helpers.run(["echo", "plumbus"], text=False)).stdout
    result = (await scan1.helpers.run(["cat"], input="some\nrandom\nstdin")).stdout
    assert result.splitlines() == ["some", "random", "stdin"]
    result = (await scan1.helpers.run(["cat"], input=b"some\nrandom\nstdin", text=False)).stdout
    assert result.splitlines() == [b"some", b"random", b"stdin"]
    result = (await scan1.helpers.run(["cat"], input=["some", "random", "stdin"])).stdout
    assert result.splitlines() == ["some", "random", "stdin"]
    result = (await scan1.helpers.run(["cat"], input=[b"some", b"random", b"stdin"], text=False)).stdout
    assert result.splitlines() == [b"some", b"random", b"stdin"]

    # test overflow - run
    tmpfile_path = BBOT_TEST_DIR / "test_bigfile"
    with open(tmpfile_path, "w") as f:
        # write 2MB
        f.write("A" * 1024 * 1024 * 2)
    result = (await scan1.helpers.run(["cat", str(tmpfile_path)], limit=1024 * 64, text=False)).stdout
    assert len(result) == 1024 * 1024 * 2
    tmpfile_path.unlink(missing_ok=True)
    # test overflow - run_live
    tmpfile_path = BBOT_TEST_DIR / "test_bigfile"
    with open(tmpfile_path, "w") as f:
        # write 2MB
        f.write("A" * 10 + "\n")
        f.write("B" * 1024 * 1024 * 2 + "\n")
        f.write("C" * 10 + "\n")
    lines = []
    async for line in scan1.helpers.run_live(["cat", str(tmpfile_path)], limit=1024 * 64):
        lines.append(line)
    # only a small bit of the overflowed line survives, that's okay.
    assert lines == ["AAAAAAAAAA", "BBBBBBBBBBB", "CCCCCCCCCC"]
    tmpfile_path.unlink(missing_ok=True)

    # run_live
    lines = []
    async for line in scan1.helpers.run_live(["echo", "plumbus"]):
        lines.append(line)
    assert lines == ["plumbus"]
    lines = []
    async for line in scan1.helpers.run_live(["echo", "plumbus"], text=False):
        lines.append(line)
    assert lines == [b"plumbus"]
    lines = []
    async for line in scan1.helpers.run_live(["cat"], input="some\nrandom\nstdin"):
        lines.append(line)
    assert lines == ["some", "random", "stdin"]
    lines = []
    async for line in scan1.helpers.run_live(["cat"], input=["some", "random", "stdin"]):
        lines.append(line)
    assert lines == ["some", "random", "stdin"]

    # test check=True
    with pytest.raises(CalledProcessError) as excinfo:
        lines = [line async for line in scan1.helpers.run_live(["ls", "/aslkdjflasdkfsd"], check=True)]
    assert "No such file or directory" in excinfo.value.stderr
    with pytest.raises(CalledProcessError) as excinfo:
        lines = [line async for line in scan1.helpers.run_live(["ls", "/aslkdjflasdkfsd"], check=True, text=False)]
    assert b"No such file or directory" in excinfo.value.stderr
    with pytest.raises(CalledProcessError) as excinfo:
        await scan1.helpers.run(["ls", "/aslkdjflasdkfsd"], check=True)
    assert "No such file or directory" in excinfo.value.stderr
    with pytest.raises(CalledProcessError) as excinfo:
        await scan1.helpers.run(["ls", "/aslkdjflasdkfsd"], check=True, text=False)
    assert b"No such file or directory" in excinfo.value.stderr

    # test piping
    lines = []
    async for line in scan1.helpers.run_live(
        ["cat"], input=scan1.helpers.run_live(["echo", "-en", r"some\nrandom\nstdin"])
    ):
        lines.append(line)
    assert lines == ["some", "random", "stdin"]
    lines = []
    async for line in scan1.helpers.run_live(
        ["cat"], input=scan1.helpers.run_live(["echo", "-en", r"some\nrandom\nstdin"], text=False), text=False
    ):
        lines.append(line)
    assert lines == [b"some", b"random", b"stdin"]

    # test missing executable
    result = await scan1.helpers.run(["sgkjlskdfsdf"])
    assert result is None
    lines = [l async for l in scan1.helpers.run_live(["ljhsdghsdf"])]
    assert not lines
    # test stderr
    result = await scan1.helpers.run(["ls", "/sldikgjasldkfsdf"])
    assert "No such file or directory" in result.stderr
    lines = [l async for l in scan1.helpers.run_live(["ls", "/sldikgjasldkfsdf"])]
    assert not lines

    # test sudo + existence of environment variables
    await scan1._prep()
    path_parts = os.environ.get("PATH", "").split(":")
    assert str(scan1.helpers.tools_dir) in path_parts
    run_lines = (await scan1.helpers.run(["env"])).stdout.splitlines()
    assert "BBOT_WEB_USER_AGENT=BBOT Test User-Agent" in run_lines
    for line in run_lines:
        if line.startswith("PATH="):
            path_parts = line.split("=", 1)[-1].split(":")
            assert str(scan1.helpers.tools_dir) in path_parts
    run_lines_sudo = (await scan1.helpers.run(["env"], sudo=True)).stdout.splitlines()
    assert "BBOT_WEB_USER_AGENT=BBOT Test User-Agent" in run_lines_sudo
    for line in run_lines_sudo:
        if line.startswith("PATH="):
            path_parts = line.split("=", 1)[-1].split(":")
            assert str(scan1.helpers.tools_dir) in path_parts
    run_live_lines = [l async for l in scan1.helpers.run_live(["env"])]
    assert "BBOT_WEB_USER_AGENT=BBOT Test User-Agent" in run_live_lines
    for line in run_live_lines:
        if line.startswith("PATH="):
            path_parts = line.strip().split("=", 1)[-1].split(":")
            assert str(scan1.helpers.tools_dir) in path_parts
    run_live_lines_sudo = [l async for l in scan1.helpers.run_live(["env"], sudo=True)]
    assert "BBOT_WEB_USER_AGENT=BBOT Test User-Agent" in run_live_lines_sudo
    for line in run_live_lines_sudo:
        if line.startswith("PATH="):
            path_parts = line.strip().split("=", 1)[-1].split(":")
            assert str(scan1.helpers.tools_dir) in path_parts

    await scan1._cleanup()


@pytest.mark.asyncio
async def test_command_logging_redacts_secrets(bbot_scanner, caplog):
    """Command lines BBOT logs never contain the values of sensitive config fields, unless redact_secrets is off."""
    global_secret = "SECRET-INTERACTSH-1234"
    module_secret = "SECRET-TRAJAN-5678"
    failing = ["sh", "-c", "echo oops >&2; exit 1", "sh"]

    scan = bbot_scanner(
        config={"interactsh_token": global_secret, "modules": {"trajan": {"github_token": module_secret}}}
    )
    await scan._prep()
    caplog.set_level(logging.DEBUG, logger="bbot")

    # every command is logged as "run: ..." under -v / -d
    await scan.helpers.run(["echo", f"--token={global_secret}", module_secret])
    # a failing command with stderr is logged as a warning at the default level, by both run() and run_live()
    await scan.helpers.run(failing + [f"--token={global_secret}", module_secret])
    async for _ in scan.helpers.run_live(failing + [f"--token={global_secret}", module_secret]):
        pass

    assert "run: " in caplog.text
    assert "Stderr for run(" in caplog.text
    assert "Stderr for run_live(" in caplog.text
    # the rest of each command is still logged
    assert "--token=" in caplog.text
    assert global_secret not in caplog.text
    assert module_secret not in caplog.text
    await scan._cleanup()

    # with redaction turned off, the command is logged as-is
    caplog.clear()
    scan = bbot_scanner(config={"redact_secrets": False, "interactsh_token": global_secret})
    await scan._prep()
    caplog.set_level(logging.DEBUG, logger="bbot")
    await scan.helpers.run(failing + [f"--token={global_secret}"])
    assert f"--token={global_secret}" in caplog.text
    await scan._cleanup()


@pytest.mark.asyncio
async def test_command_logging_keeps_usernames(bbot_scanner, caplog):
    """Usernames aren't secrets: a logged command keeps a configured username, and a default one like mysql's root,
    while the password beside it is masked."""
    password = "SECRET-JENKINS-PASS-1234"
    scan = bbot_scanner(config={"modules": {"trajan": {"jenkins_username": "jenkins", "jenkins_password": password}}})
    await scan._prep()
    caplog.set_level(logging.DEBUG, logger="bbot")
    await scan.helpers.run(["echo", "trajan", "jenkins", "scan", "/root/.bbot", password])
    assert "trajan jenkins scan /root/.bbot [REDACTED]" in caplog.text
    await scan._cleanup()


@pytest.mark.asyncio
async def test_command_logging_keeps_default_values(bbot_scanner, caplog):
    """A sensitive field's default is public, so a logged command keeps it. Only a value the user configured is masked,
    even when another field still defaults to the value it replaced."""
    password = "SECRET-NEO4J-PASS-1234"
    scan = bbot_scanner(config={"modules": {"neo4j": {"password": password}}})
    await scan._prep()
    caplog.set_level(logging.DEBUG, logger="bbot")
    # neo4j's uri keeps its default, and so do the elastic, mysql and postgres passwords
    await scan.helpers.run(["echo", "bolt://localhost:7687", "bbotislife", password])
    assert "bolt://localhost:7687 bbotislife [REDACTED]" in caplog.text
    await scan._cleanup()
