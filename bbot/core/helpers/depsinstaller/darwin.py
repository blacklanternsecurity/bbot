"""
macOS support for the dependency installer.

On macOS, Ansible's ``package`` action is backed by Homebrew. Homebrew refuses to run as root,
uses its own formula names, and has nothing to install for tools that ship with macOS or with the
Xcode Command Line Tools (which Homebrew itself requires). Every dependency task goes through
``adapt_tasks()`` before it runs on macOS, so module and shared dependency definitions can keep
using the same package names they use on Linux.
"""

import copy
import platform
from contextlib import suppress

from jinja2.sandbox import SandboxedEnvironment
from jinja2 import StrictUndefined

HOMEBREW_URL = "https://brew.sh"

# OS package names used in BBOT's dependency tasks, mapped to the Homebrew formula that provides them.
# Names that Homebrew installs under the same name are not listed.
# None means there's nothing for Homebrew to install.
HOMEBREW_PACKAGES = {
    # provided by the Xcode Command Line Tools
    "gcc": None,
    "make": None,
    "git": None,
    # part of the macOS SDK
    "libpcap": None,
    # only a cask on Homebrew; DEP_CHROMIUM downloads a Chromium snapshot for macOS instead
    "chromium": None,
}

# Core dependencies macOS needs in addition to DepsInstaller.CORE_DEPS, in the same binary: package format
CORE_DEPS = {
    # Ansible's unarchive only extracts tarballs with GNU tar, and macOS ships bsdtar
    "gtar": "gnu-tar",
}

_jinja = SandboxedEnvironment(undefined=StrictUndefined)


def homebrew_packages(names):
    """
    Translate OS package names into Homebrew formula names, dropping the ones macOS already provides.

    Args:
        names (str | list[str]): A package name, a comma-separated string of names, or a list of names.

    Returns:
        list[str]: Homebrew formula names, in their original order.

    Examples:
        >>> homebrew_packages(["gcc", "git", "make", "libpcap", "xz"])
        ['xz']
    """
    if isinstance(names, str):
        names = names.split(",")
    translated = []
    for name in names:
        name = name.strip()
        brew_name = HOMEBREW_PACKAGES.get(name, name)
        if brew_name and brew_name not in translated:
            translated.append(brew_name)
    return translated


def adapt_tasks(tasks):
    """
    Return a copy of a list of Ansible tasks, adapted to run on macOS.

    ``package`` tasks are never run with sudo (Homebrew refuses to run as root), their names are
    translated to Homebrew formulae, and a ``package`` task left with nothing to install is dropped.
    Other tasks are returned unchanged.
    """
    adapted = []
    for task in tasks:
        if "package" not in task:
            adapted.append(task)
            continue
        task = copy.deepcopy(task)
        package_args = task["package"]
        # brew doesn't support update_cache
        package_args.pop("update_cache", None)
        task["become"] = False
        names = homebrew_packages(package_args.get("name", []))
        if not names and "register" not in task:
            continue
        package_args["name"] = names
        adapted.append(task)
    return adapted


def ansible_facts():
    """
    The subset of Ansible's facts that BBOT's dependency tasks condition on, for this Mac.
    """
    return {
        "os_family": "Darwin",
        "system": "Darwin",
        "distribution": "MacOSX",
        "architecture": platform.machine(),
    }


def task_can_run(task, facts=None):
    """
    Whether an Ansible task can run on this Mac, judging by its ``when`` condition.

    Conditions are evaluated against ``ansible_facts()``. Anything that can't be decided up front,
    such as a condition on a variable that an earlier task registers, counts as able to run.

    Examples:
        >>> task_can_run({"when": "ansible_facts['os_family'] == 'Debian'"})
        False
    """
    conditions = task.get("when", [])
    if isinstance(conditions, (str, bool)):
        conditions = [conditions]
    if facts is None:
        facts = ansible_facts()
    for condition in conditions:
        if isinstance(condition, bool):
            if not condition:
                return False
            continue
        with suppress(Exception):
            if not _jinja.compile_expression(condition)(ansible_facts=facts):
                return False
    return True


def needs_root(tasks):
    """
    Whether any of these Ansible tasks would run with sudo on this Mac.
    """
    return any(task.get("become", False) is True and task_can_run(task) for task in adapt_tasks(tasks))
