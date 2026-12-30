# Getting Started

<video controls="" autoplay="" name="media"><source src="https://github.com/blacklanternsecurity/bbot/assets/20261699/e539e89b-92ea-46fa-b893-9cde94eebf81" type="video/mp4"></video>

_A BBOT scan in real-time - visualization with [VivaGraphJS](https://github.com/blacklanternsecurity/bbot-vivagraphjs)_

## Installation

!!! info "Supported Platforms"

    **Linux** and **macOS** (Apple Silicon and Intel) are supported. **Windows** is *not* supported; on Windows, use [Docker](#docker).

BBOT offers multiple methods of installation, including **pipx** and **Docker**. If you're looking to tinker or write your own module, see [Setting up a Dev Environment](./dev/dev_environment.md).

### [Python (pip / pipx)](https://pypi.org/project/bbot/)


???+ note inline end

    `pipx` installs BBOT inside its own virtual environment.

```bash
# stable version
pipx install bbot

# bleeding edge (dev branch)
pipx install git+https://github.com/blacklanternsecurity/bbot@dev

# execute bbot command
bbot --help
```

Installing `dev` from git can build dependencies from source, which may need a [Rust toolchain](https://rustup.rs).

### macOS

BBOT installs its module dependencies with [Homebrew](https://brew.sh), so install that first. Homebrew also brings the Xcode Command Line Tools, which BBOT uses to compile tools like masscan.

```bash
# Python 3.13: newer Pythons have no macOS wheels for yara-python yet
brew install pipx openssl@3

# blasthttp has no macOS wheels yet, so pip builds it from source against Homebrew's OpenSSL
OPENSSL_DIR="$(brew --prefix openssl@3)" pipx install --python python3.13 bbot
# or, with uv
OPENSSL_DIR="$(brew --prefix openssl@3)" uv tool install --python 3.13 bbot

# optional: install every module's dependencies up front, instead of on first use
bbot --install-all-deps
```

Module dependencies on macOS never need `sudo`: Homebrew refuses to run as root, and BBOT doesn't ask for it. A few things differ from Linux:

- **Port scanning (`portscan`)**: masscan sends raw packets through the BPF devices (`/dev/bpf*`). If you can open them, BBOT runs masscan without root. Wireshark's ChmodBPF sets that up for members of the `access_bpf` group: `brew install --cask wireshark-chmodbpf`. Otherwise BBOT asks for your sudo password. If masscan can't resolve your router's MAC address, pass it in: `-c modules.portscan.router_mac=<mac>` (find it with `arp -n "$(route -n get default | awk '/gateway/ {print $2}')"`). masscan cannot scan the machine it runs on, so it finds nothing on `127.0.0.1`.
- **legba**: there's no Intel macOS release, so on Intel Macs BBOT installs it from Homebrew.
- **Java (`jadx`)**: macOS ships a `java` stub that only works once a JRE is installed. If it doesn't work, BBOT installs Homebrew's `openjdk` for its own use.

### Docker

Docker images are provided on [Docker Hub](https://hub.docker.com/r/blacklanternsecurity/bbot) and [GHCR](https://github.com/blacklanternsecurity/bbot/pkgs/container/bbot), along with helper script `bbot-docker.sh` to persist your scan data. Releases are on Docker Hub as `stable` and `stable-full`. The bleeding edge `dev` and `dev-full` images are built from every push to `dev` and published to GHCR at `ghcr.io/blacklanternsecurity/bbot`. `-full` images are larger and have all of BBOT's module dependencies preinstalled (wordlists, pip packages, etc.). Docker Hub's `dev` tags and the `--pre` PyPI builds are no longer updated.

Scans are output to `~/.bbot/scans` (the usual place for BBOT scan data).

The published images are `linux/amd64`, so on Apple Silicon (and other arm64 hosts) Docker runs them under emulation. To run BBOT natively instead, build the image yourself, which takes a few minutes:

```bash
git clone https://github.com/blacklanternsecurity/bbot && cd bbot
docker build -t bbot:full -f Dockerfile.full .
docker run -it bbot:full --help
```

```bash
# dev (bleeding edge)
docker run -it ghcr.io/blacklanternsecurity/bbot:dev --help
# dev (bleeding edge - full)
docker run -it ghcr.io/blacklanternsecurity/bbot:dev-full --help

# stable
docker run -it blacklanternsecurity/bbot:stable --help
# stable (full)
docker run -it blacklanternsecurity/bbot:stable-full --help

# helper script
git clone https://github.com/blacklanternsecurity/bbot && cd bbot
./bbot-docker.sh --help
```

Note: If you need to pass in a custom preset, you can do so by mapping the preset into the container:

```bash
# use the preset `my_preset.yml` from the current directory
docker run --rm -it \
  -v "$HOME/.bbot/scans:/root/.bbot/scans" \
  -v "$PWD/my_preset.yml:/my_preset.yml" \
  blacklanternsecurity/bbot -p /my_preset.yml
```

## Example Commands

Below are some examples of common scans.

<!-- BBOT EXAMPLE COMMANDS -->
**Subdomains:**

```bash
# Perform a full subdomain enumeration on evilcorp.com
bbot -t evilcorp.com -p subdomain-enum
```

**Subdomains (passive only):**

```bash
# Perform a passive-only subdomain enumeration on evilcorp.com
bbot -t evilcorp.com -p subdomain-enum -rf passive
```

**Subdomains + port scan + web screenshots:**

```bash
# Port-scan every subdomain, screenshot every webpage, output to current directory
bbot -t evilcorp.com -p subdomain-enum -m portscan gowitness -n my_scan -o .
```

**Subdomains + basic web scan:**

```bash
# A basic web scan includes robots.txt, storage buckets, IIS shortnames, and other non-intrusive web modules
bbot -t evilcorp.com -p subdomain-enum web
```

**Web spider:**

```bash
# Crawl www.evilcorp.com up to a max depth of 2, automatically extracting emails, secrets, etc.
bbot -t www.evilcorp.com -p spider -c web.spider_distance=2 web.spider_depth=2
```

**Everything everywhere all at once:**

```bash
# Subdomains, emails, cloud buckets, port scan, basic web, web screenshots, nuclei
bbot -t evilcorp.com -p kitchen-sink
```
<!-- END BBOT EXAMPLE COMMANDS -->

## API Keys

BBOT works just fine without API keys. However, there are certain modules that need them to function. If you have API keys and want to make use of these modules, you can place them either in your preset:

```yaml title="my_preset.yml"
description: My custom subdomain enum preset

include:
  - subdomain-enum
  - cloud-enum

config:
  modules:
    shodan_dns:
      api_key: deadbeef
    virustotal:
      api_key: cafebabe
```

...in BBOT's global secrets file (`~/.config/bbot/secrets.yml`):

Note: this will ensure the API keys are used in all scans, regardless of preset.

```yaml title="~/.config/bbot/secrets.yml"
modules:
  shodan_dns:
    api_key: deadbeef
  virustotal:
    api_key: cafebabe
```

...or directly on the command-line:

```bash
# specify API key with -c
bbot -t evilcorp.com -f subdomain-enum -c modules.shodan_dns.api_key=deadbeef modules.virustotal.api_key=cafebabe
```

For more information, see [Configuration](./scanning/configuration.md). For a full list of modules, including which ones require API keys, see [List of Modules](./modules/list_of_modules.md).

[Next Up: Scanning -->](./scanning/index.md){ .md-button .md-button--primary }
