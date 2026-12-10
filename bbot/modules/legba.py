import json
from typing import Union
from pathlib import Path
from bbot.errors import WordlistError
from bbot.modules.base import BaseModule
from bbot.core.config.models import BaseModuleConfig, Field, VersionStr

# key: <common-protocol-name> value: <legba-protocol-plugin-name>
# List with `legba -L`
PROTOCOL_LEGBA_PLUGIN_MAP = {
    "postgresql": "pgsql",
}


# Maps common protocol names to Legba protocol plugin names
def map_protocol_to_legba_plugin_name(common_protocol_name: str) -> str:
    return PROTOCOL_LEGBA_PLUGIN_MAP.get(common_protocol_name, common_protocol_name)


class legba(BaseModule):
    watched_events = ["PROTOCOL"]
    produced_events = ["FINDING"]
    flags = ["active", "loud", "invasive"]
    per_hostport_only = True
    meta = {
        "description": "Credential bruteforcing supporting various services.",
        "created_date": "2025-07-18",
        "author": "@christianfl, @fuzikowski",
    }
    _module_threads = 25
    scope_distance_modifier = None

    class Config(BaseModuleConfig):
        ssh_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/ssh-betterdefaultpasslist.txt",
            description="Wordlist for SSH combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        ftp_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/ftp-betterdefaultpasslist.txt",
            description="Wordlist for FTP combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        telnet_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/telnet-betterdefaultpasslist.txt",
            description="Wordlist for TELNET combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        vnc_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/vnc-betterdefaultpasslist.txt",
            description="Wordlist for VNC passwords, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        mssql_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/mssql-betterdefaultpasslist.txt",
            description="Wordlist for MSSQL combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        mysql_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/mysql-betterdefaultpasslist.txt",
            description="Wordlist for MySQL combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        postgresql_wordlist: Union[str, list[str]] = Field(
            "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Passwords/Default-Credentials/postgres-betterdefaultpasslist.txt",
            description="Wordlist for PostgreSQL combined username:password, newline separated. Accepts a URL or local file path, or a list of URLs/paths to merge multiple wordlists (duplicates removed).",
        )
        concurrency: int = Field(3, description="Number of concurrent workers, gets overridden for SSH")
        rate_limit: int = Field(3, description="Limit the number of requests per second, gets overridden for SSH")
        version: VersionStr = Field("1.1.1", description="legba version")

    deps_ansible = [
        # legba names its macOS builds "apple-darwin", and publishes none for Intel Macs, where Homebrew has it instead
        {
            "name": "Determine legba platform",
            "set_fact": {
                "legba_platform": "{{ {'darwin': 'apple-darwin'}.get('#{BBOT_OS_PLATFORM}', '#{BBOT_OS_PLATFORM}') }}-#{BBOT_CPU_ARCH_RUST}",
                "legba_from_homebrew": "{{ '#{BBOT_OS_PLATFORM}' == 'darwin' and '#{BBOT_CPU_ARCH_RUST}' == 'x86_64' }}",
            },
        },
        {
            "name": "Install legba (macOS Intel)",
            "package": {"name": ["legba"], "state": "present"},
            "when": "legba_from_homebrew | bool",
        },
        {
            "name": "Download legba",
            "unarchive": {
                "src": "https://github.com/evilsocket/legba/releases/download/#{BBOT_MODULES_LEGBA_VERSION}/legba-#{BBOT_MODULES_LEGBA_VERSION}-{{ legba_platform }}.tar.gz",
                "dest": "#{BBOT_TEMP}",
                "include": "legba-#{BBOT_MODULES_LEGBA_VERSION}-{{ legba_platform }}/legba",
                "remote_src": True,
                "mode": "u+x,g+x,o+x",
            },
            "when": "not (legba_from_homebrew | bool)",
        },
        # the download above only extracts the binary into BBOT_TEMP; it has to be on BBOT's PATH
        {
            "name": "Install legba",
            "copy": {
                "src": "#{BBOT_TEMP}/legba-#{BBOT_MODULES_LEGBA_VERSION}-{{ legba_platform }}/legba",
                "dest": "#{BBOT_TOOLS}/",
                "mode": "u+x,g+x,o+x",
                "remote_src": True,
            },
            "when": "not (legba_from_homebrew | bool)",
        },
    ]

    async def setup(self):
        self.output_dir = Path(self.scan.temp_dir / "legba-output")
        self.helpers.mkdir(self.output_dir)
        if not "fingerprintx" in self.scan.modules:
            self.warning("Enabling 'fingerprintx' module is recommended for discovery of PROTOCOL events")

        return True

    async def filter_event(self, event):
        handled_protocols = ["ssh", "ftp", "telnet", "vnc", "mssql", "mysql", "postgresql"]

        protocol = event.data["protocol"].lower()
        if not protocol in handled_protocols:
            return False, f"service {protocol} is currently not supported or can't be bruteforced by Legba"

        return True

    async def handle_event(self, event):
        host = str(event.host)
        port = str(event.port)
        protocol = event.data["protocol"].lower()

        command_data = await self.construct_command(host, port, protocol)

        if not command_data:
            self.warning(f"Skipping {host}:{port} ({protocol}) due to errors while constructing the command")
            return

        command, output_path = command_data

        await self.run_process(command)

        async for finding_event in self.parse_output(output_path, event):
            await self.emit_event(finding_event)

    async def parse_output(self, output_filepath, event):
        protocol = event.data["protocol"].lower()

        try:
            with open(output_filepath) as file:
                for line in file:
                    # example line (ssh):
                    # {"found_at":"2025-07-18T06:28:08.969812152+01:00","target":"localhost:22","plugin":"ssh","data":{"username":"user","password":"pass"},"partial":false}
                    line = line.strip()

                    try:
                        data = json.loads(line)["data"]
                        username = data.get("username", "")
                        password = data.get("password", "")

                        if username and password:
                            message_addition = f"{username}:{password}"
                        elif username:
                            message_addition = username
                        elif password:
                            message_addition = password
                    except Exception as e:
                        self.warning(f"Failed to parse Legba output ({line}), using raw output instead: {e}")
                        message_addition = f"raw output: {line}"

                    yield self.make_event(
                        {
                            "severity": "CRITICAL",
                            "confidence": "CONFIRMED",
                            "host": str(event.host),
                            "port": str(event.port),
                            "name": f"Legba - {protocol.upper()} Credentials",
                            "description": f"Valid {protocol} credentials found - {message_addition}",
                        },
                        "FINDING",
                        parent=event,
                    )
        except FileNotFoundError:
            self.info(
                f"Could not open Legba output file {output_filepath}. File is missing if no valid credentials could be found"
            )
        except Exception as e:
            self.warning(f"Error processing Legba output file {output_filepath}: {e}")
        else:
            self.helpers.delete_file(output_filepath)

    async def construct_command(self, host, port, protocol):
        # -C                Combo wordlist delimited by ':'
        # -P                Passwordlist
        # --target          Target (allowed: host, url, IP address, CIDR, @filename)
        # --output-format   Output file format
        # --output          Save results to this file
        # -Q                Do not report statistics
        #
        # --wait            Wait time in milliseconds per login attempt
        # --rate-limit      Limit the number of requests per second
        # --concurrency     Number of concurrent workers

        # Example command to bruteforce SSH:
        #
        # legba ssh -C combolist.txt --target 127.0.0.1:22 --output-format jsonl --output out.txt -Q --wait 4000 --rate-limit 1 --concurrency 1

        try:
            wordlist_path = await self.helpers.wordlist(self.config.get(f"{protocol}_wordlist"))
        except WordlistError as e:
            self.warning(f"Error retrieving wordlist for protocol {protocol}: {e}")
            return None
        except Exception as e:
            self.warning(f"Unexpected error during wordlist loading for protocol {protocol}: {e}")
            return None

        protocol_plugin_name = map_protocol_to_legba_plugin_name(protocol)
        output_path = Path(self.output_dir) / f"{host}_{port}.json"

        cmd = [
            "legba",
            protocol_plugin_name,
        ]

        if protocol == "vnc":
            # use only passwords, not combinations
            cmd += ["-P"]

        else:
            # use combinations
            cmd += ["-C"]

        # wrap IPv6 addresses in square brackets
        if self.helpers.is_ip(host, version=6):
            host = f"[{host}]"

        cmd += [
            wordlist_path,
            "--target",
            f"{host}:{port}",
            "--output-format",
            "jsonl",
            "--output",
            output_path,
            "-Q",
        ]

        if protocol == "ssh":
            # With OpenSSH 9.8, the sshd_config option "PerSourcePenalties" was introduced (on by default)
            # The penalty "authfail" defaults to 5 seconds, so bruteforcing fast will block access.
            # Legba is not able to check that by itself, so the wait time is set to 5 s, rate limit to 1 and concurrency to 1 with SSH.
            # See https://www.openssh.com/txt/release-9.8
            cmd += [
                "--wait",
                "5000",
                "--rate-limit",
                "1",
                "--concurrency",
                "1",
            ]
        else:
            cmd += [
                "--rate-limit",
                str(self.config.get("rate_limit")),
                "--concurrency",
                str(self.config.get("concurrency")),
            ]

        return cmd, output_path
