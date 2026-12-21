#!/usr/bin/env python3

import os
import re
import shutil
import subprocess
import sys
from argparse import ArgumentParser
from pathlib import Path

REPO = "chatmail/core"


def run(*cmd):
    print("$", " ".join(cmd))
    subprocess.run(cmd, check=True)


def output(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def wait_for_enter(prompt):
    input(f"\n>>> {prompt} Press Enter to continue (Ctrl+C to abort). ")


def step(text):
    print(f"\n=== {text}\n")


def check_git_cliff():
    if shutil.which("git-cliff") is None:
        sys.exit(
            "`git cliff` is not installed.\n"
            "Install it, e.g. with `cargo install git-cliff`,\n"
            "or see https://git-cliff.org/docs/installation."
        )


def gh_available():
    if shutil.which("gh") is None:
        return False
    return subprocess.run(["gh", "auth", "status"], capture_output=True).returncode == 0


def check_git_state():
    if output("git", "status", "--porcelain", "--untracked-files=no"):
        sys.exit("There are uncommitted changes. Commit or stash them first.")
    run("git", "switch", "main")
    run("git", "pull", "--ff-only", "origin", "main")


def previous_version():
    links = re.findall(r"^\[(\S+)\]: ", Path("CHANGELOG.md").read_text(), re.MULTILINE)
    return links[-1]


def next_dev_version(version):
    major, minor, _patch = version.split(".")
    return f"{major}.{int(minor) + 1}.0-dev"


def open_blockers():
    return output(
        "gh",
        "issue",
        "list",
        "--repo",
        REPO,
        "--label",
        "blocker",
        "--state",
        "open",
    )


def main():
    parser = ArgumentParser(prog="release")
    parser.add_argument("version", help="version to release, e.g. 2.70.0")
    version = parser.parse_args().version
    os.chdir(Path(__file__).parent.parent)
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        sys.exit(f"Invalid version {version!r}, expected something like 2.70.0")

    check_git_cliff()
    use_gh = gh_available()
    if not use_gh:
        print("`gh` is not installed or not logged in, so some steps use the web UI.")
    check_git_state()

    prev = previous_version()
    next_dev = next_dev_version(version)
    print(f"\nReleasing {version} (previous: {prev}, next: {next_dev}).")
    wait_for_enter("Is this correct?")

    step(f"1. Resolve all blocker issues: https://github.com/{REPO}/labels/blocker")
    if use_gh:
        while blockers := open_blockers():
            print(blockers)
            wait_for_enter("Resolve the blocker issues above, then check again.")
        print("No open blocker issues.")
    else:
        wait_for_enter("Resolve all open blocker issues at the link above.")
    run("git", "pull", "--ff-only", "origin", "main")

    step("2. Update the changelog")
    run("git", "cliff", "--unreleased", "--tag", version, "--prepend", "CHANGELOG.md")

    step("3. Add a link to compare previous with current version to CHANGELOG.md")
    with open("CHANGELOG.md", "a") as f:
        f.write(f"[{version}]: https://github.com/{REPO}/compare/v{prev}..v{version}\n")
    wait_for_enter("Review and, if needed, edit CHANGELOG.md.")

    step("4. Update the version")
    run("scripts/set_core_version.py", version)

    step("5. Commit the changes")
    run("git", "commit", "-am", f"chore(release): prepare for {version}")

    step("6. Push the commit to the `main` branch")
    run("git", "push", "origin", "main")

    step("7. Once the commit passed CI, tag the release")
    commit = output("git", "rev-parse", "HEAD")
    print(f"CI status: https://github.com/{REPO}/commit/{commit}")
    wait_for_enter("Wait until CI passed.")
    run("git", "tag", "--annotate", f"v{version}", "-m", f"Release {version}")

    step("8. Push the release tag")
    run("git", "push", "origin", f"v{version}")

    step("9. Create a GitHub release")
    if use_gh:
        run("gh", "release", "create", f"v{version}", "--repo", REPO, "--notes", "")
    else:
        print(
            f"Go to https://github.com/{REPO}/releases/new?tag=v{version},\n"
            f"set the title to v{version}, leave the description empty,\n"
            "and click 'Publish release'."
        )
        wait_for_enter("Create the GitHub release.")

    step("10. Update the version to the next development version")
    run("scripts/set_core_version.py", next_dev)

    step("11. Commit and push the change")
    run("git", "commit", "-am", f"chore: bump version to {next_dev}")
    run("git", "push", "origin", "main")

    step("12. Check Windows binaries for false positive detections")
    print(
        f"Once the binaries are published at https://github.com/{REPO}/releases/tag/v{version},\n"
        "check the Windows binaries at https://www.virustotal.com/.\n"
        "See the end of RELEASE.md for the details\n"
        "and for what to do if there are false positive detections."
    )


if __name__ == "__main__":
    main()
