#!/usr/bin/env python3
"""Install ziti CLI releases side by side, one directory per release.

    install-ziti-clis.py <install dir> <JSON object of ziti versions, or the path of a file with one>

The object maps a version spec to the list of auth modes to test it in, e.g.
{"maint-lts": ["oidc", "legacy"], "v2.1": ["oidc"]}. tests/integ/ziti-versions.json is the one CI uses.
A spec is what openziti/ziti/setup-cli takes as its `version`: "stable", "active-lts", "maint-lts", or a release
tag / tag regex such as "v1.6" or "v2.0.[0-9]+$" (the latest matching release; pre-releases included). The spec must
be followed by "." or "-" or the end of the tag: "v2.1" matches v2.1.0-pre4 and v2.1.3, not v2.10.0.
An auth mode is how the integration tests run against that release:
  "oidc"    the controller as quickstart generates it
  "legacy"  a controller without OIDC, where the SDK logs in the legacy way
A release is installed once, however many times or in however many modes it is listed.
setup-cli cannot be used for this: it unpacks into one fixed directory, so it installs one version only,
and an action cannot be called once per element of a list.

Prints "<name> <path to the ziti executable>" for each release and mode to stdout, progress goes to stderr. The name
is the release tag, with "-legacy" added for the legacy mode: the integration tests (tests/integ/CMakeLists.txt) run a
name that ends in "-legacy" against a controller without OIDC. The paths use forward slashes, also on Windows.
Needs gh (authenticated) and python 3.8 or later.
"""
from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPO = "openziti/ziti"
# auth mode -> what it adds to the name of a run
AUTH_SUFFIX = {"oidc": "", "legacy": "-legacy"}
USAGE = "usage: install-ziti-clis.py <install dir> <JSON object of ziti versions, or the path of a file with one>"


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def gh(*args: str) -> str:
    try:
        done = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", check=True)
    except FileNotFoundError:
        sys.exit("gh is needed to find and download the ziti releases, and it is not installed")
    except subprocess.CalledProcessError as e:
        sys.exit(f"gh {' '.join(args)} failed: {e.stderr.strip()}")
    return done.stdout


def unique_keys(pairs):
    """json object_pairs_hook: a version listed twice would silently lose its first modes."""
    keys = [key for key, _ in pairs]
    for key in set(keys):
        if keys.count(key) > 1:
            sys.exit(f"'{key}' is listed more than once: list its auth modes together")
    return dict(pairs)


def load_versions(arg: str):
    """The JSON in arg, or in the file that arg names."""
    try:
        return json.loads(arg, object_pairs_hook=unique_keys)
    except ValueError:
        pass
    path = Path(arg)
    try:
        # utf-8-sig: a file saved on Windows may start with a byte order mark
        return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
    except OSError:
        sys.exit(f"{arg} is neither a JSON object nor the path of a file: {USAGE}")
    except ValueError as e:
        sys.exit(f"{path} is not valid JSON: {e}")


def parse_versions(versions) -> list[tuple[str, str]]:
    """The (spec, auth mode) pairs of the object, in order. All of it is checked before anything is downloaded."""
    form = 'the ziti versions must be a JSON object of version: [<auth mode>, ...]'
    if not isinstance(versions, dict):
        sys.exit(f"{form}, not {json.dumps(versions)}")
    runs = []
    for spec, modes in versions.items():
        if not spec or not isinstance(modes, list) or not modes:
            sys.exit(f"{form}, not {json.dumps({spec: modes})}")
        for mode in modes:
            if not isinstance(mode, str) or mode not in AUTH_SUFFIX:
                sys.exit(f"unknown auth {json.dumps(mode)} for '{spec}': it is {' or '.join(AUTH_SUFFIX)}")
            runs.append((spec, mode))
    if not runs:
        sys.exit("no ziti versions to install")
    return runs


def resolve(spec: str) -> str:
    """The release tag a spec stands for."""
    if spec == "stable":
        return json.loads(gh("release", "view", "--repo", REPO, "--json", "tagName"))["tagName"]

    releases = json.loads(gh("release", "list", "--repo", REPO, "--limit", "200",
                             "--json", "tagName,isPrerelease,publishedAt"))
    releases.sort(key=lambda r: r["publishedAt"])  # the latest last
    if spec in ("active-lts", "maint-lts"):
        key = "active" if spec == "active-lts" else "maintenance"
        minor = json.loads(gh("api", f"repos/{REPO}/contents/lts-versions.json",
                              "-H", "Accept: application/vnd.github.raw")).get(key)
        if not minor:
            sys.exit(f"no {key} entry in lts-versions.json")
        pattern = re.compile(rf"v{re.escape(str(minor))}\.")
        releases = [r for r in releases if not r["isPrerelease"]]
    else:
        try:
            pattern = re.compile(rf"{spec}([.-]|$)")
        except re.error as e:
            sys.exit(f"'{spec}' is not a valid version or tag regex: {e}")
    tags = [r["tagName"] for r in releases if pattern.match(r["tagName"])]
    if not tags:
        sys.exit(f"no release matches {spec}")
    return tags[-1]


def install(tag: str, dest: Path, os_name: str, arch: str) -> Path:
    """Download and unpack a release into dest/tag; the path of its ziti executable."""
    folder = dest / tag
    folder.mkdir(parents=True, exist_ok=True)
    bundle = dest / f"{tag}.bundle"
    gh("release", "download", tag, "--repo", REPO, "--pattern", f"ziti-{os_name}-{arch}-*", "--output", str(bundle))
    if os_name == "windows":
        with zipfile.ZipFile(bundle) as archive:
            archive.extractall(folder)
    else:
        with tarfile.open(bundle) as archive:
            # the "data" filter (python 3.12, and the security releases of older ones) keeps the mode of the files
            # and refuses what points out of the folder
            archive.extractall(folder, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    bundle.unlink()
    exe = folder / ("ziti.exe" if os_name == "windows" else "ziti")
    try:
        done = subprocess.run([str(exe), "version"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        sys.exit(f"{exe} does not run: {e}")
    log((done.stdout + done.stderr).strip())
    return exe


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        sys.exit(USAGE)
    dest = Path(argv[1])
    runs = parse_versions(load_versions(argv[2]))

    os_name = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}.get(platform.system())
    if not os_name:
        sys.exit(f"unsupported OS {platform.system()}")
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower(), platform.machine().lower())

    dest.mkdir(parents=True, exist_ok=True)
    names: set[str] = set()  # the names printed
    installed: dict[str, Path] = {}  # release tag -> its ziti executable
    for spec, mode in runs:
        tag = resolve(spec)
        name = tag + AUTH_SUFFIX[mode]
        log(f"ziti '{spec}' ({mode}) -> {name}")
        if name in names:
            log(f"{name} is already listed, skipping")
            continue
        names.add(name)
        if tag not in installed:
            installed[tag] = install(tag, dest, os_name, arch)
        # forward slashes: cmake reads this list, and a backslash is an escape there
        print(f"{name} {installed[tag].as_posix()}", flush=True)


if __name__ == "__main__":
    main(sys.argv)
