#!/usr/bin/env python3
"""One command for a release:   make release      (or tools/release.py [--ref REF] [--no-appimage])

  1. builds the sdist and the wheel (make dist) and the AppImage (make appimage) of REF (default: HEAD, normally the
     merge on master that you will tag), each inside a container, from a clean `git archive`;
  2. stores them under releases/<version>/ (git-ignored: binaries do not belong in the history; the GitHub release
     is where they are published) with SHA256SUMS and the changelog section as RELEASE_NOTES.md;
  3. prints the commands to tag, push, make the GitHub release and upload to PyPI. It runs none of them: nothing
     is tagged, pushed or uploaded from here.

Needs a clean tracked tree and a release version (no "dev" in it). An existing releases/<version>/ is rebuilt.
Older versions: --ref v3.1.4 --no-appimage. The container engine is $CONTAINER (default podman).
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/miguelinux314/cryptoluggage"
NOT_A_RELEASE = re.compile(r"dev|rc|a\d|b\d")


def die(message: str) -> None:
    print(f"release: {message}", file=sys.stderr)
    sys.exit(1)


def git(*args: str) -> str:
    """The output of `git <args>` in the repository; raises CalledProcessError when git fails."""
    done = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)
    if done.returncode != 0:
        raise subprocess.CalledProcessError(done.returncode, done.args, done.stdout, done.stderr)
    return done.stdout


def build(target: str, sha: str, work: Path, container: str) -> None:
    """`make <target>` for the commit `sha`, its output into `work`; the log is shown only if it fails."""
    log = work / f"{target}.log"
    with open(log, "w") as out:
        done = subprocess.run(["make", "--no-print-directory", target, f"REF={sha}", f"DIST_DIR={work}",
                               f"CONTAINER={container}"], cwd=REPO, stdout=out, stderr=subprocess.STDOUT)
    if done.returncode != 0:
        print("\n".join(log.read_text(errors="replace").splitlines()[-30:]))
        die(f"make {target} failed (log above)")


def changelog_section(changelog: str, version: str) -> str:
    """The lines of the `## v<version> ...` section of CHANGELOG.md, without its heading, up to the next `## v`."""
    lines, on = [], False
    for line in changelog.splitlines():
        if line.startswith(f"## v{version} "):
            on = True
        elif line.startswith("## v"):
            on = False
        elif on:
            lines.append(line)
    return "\n".join(lines).strip("\n")


def main() -> int:
    summary, details = __doc__.split("\n\n", 1)
    parser = argparse.ArgumentParser(prog="release.py", description=summary, epilog=details,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", default="HEAD", help="the commit to release (default: HEAD)")
    parser.add_argument("--no-appimage", action="store_true", help="only the sdist and the wheel (older versions)")
    args = parser.parse_args()
    container = os.environ.get("CONTAINER", "podman")

    try:
        sha = git("rev-parse", "--verify", f"{args.ref}^{{commit}}").strip()
    except subprocess.CalledProcessError:
        die(f"no such commit: {args.ref}")
    found = re.search(r'^version = "(.*)"$', git("show", f"{sha}:pyproject.toml"), re.MULTILINE)
    if not found:
        die(f"no version in pyproject.toml of {args.ref}")
    version = found.group(1)
    if NOT_A_RELEASE.search(version):
        die(f"{args.ref} is version {version}, not a release version")
    if git("status", "--porcelain", "--untracked-files=no").strip():
        die("uncommitted changes in tracked files: commit or stash them first")
    rel = Path("releases") / version
    out = REPO / rel

    print(f"== cryptoluggage {version}, from {git('log', '-1', '--format=%h %s', sha).strip()}")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        print("== sdist and wheel")
        build("dist", sha, work, container)
        if not args.no_appimage:
            print("== AppImage")
            build("appimage", sha, work, container)
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        for pattern in ("*.whl", "*.tar.gz") + (() if args.no_appimage else ("*.AppImage",)):
            for path in sorted(work.glob(pattern)):
                shutil.copy2(path, out)

    changelog = git("show", f"{sha}:CHANGELOG.md")
    notes = changelog_section(changelog, version)
    if not notes:
        die(f"CHANGELOG.md of {args.ref} has no '## v{version}' section (or it is empty): the release notes come from it")
    (out / "RELEASE_NOTES.md").write_text(notes + "\n", encoding="utf-8")
    newest = re.search(r"^## (v\S+) ", changelog, re.MULTILINE)
    if not newest or newest.group(1) != f"v{version}":
        print(f"note: the newest CHANGELOG section of {args.ref} is {newest.group(1) if newest else '(none)'}, "
              f"not v{version} (fine for an older release)")

    artifacts = [p for pattern in ("*.whl", "*.tar.gz", "*.AppImage") for p in sorted(out.glob(pattern))]
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in artifacts))
    print(f"== {rel}")
    for path in sorted(out.iterdir()):
        print(f"   {path.name:<52} {path.stat().st_size / 1e3:9.1f} KB")

    files = " ".join(f"{rel}/{p.name}" for p in artifacts) + f" {rel}/SHA256SUMS"
    branch = git("branch", "--show-current").strip()
    push_branches = branch
    has_dev = subprocess.run(["git", "show-ref", "--verify", "--quiet", "refs/heads/dev"], cwd=REPO).returncode == 0
    if branch != "dev" and has_dev:
        push_branches = f"{branch} dev"                     # dev too, if there is one
    if shutil.which("gh"):
        gh_step = (f"  # 3. GitHub release: deletes a release already published for this tag (nothing happens if there is none),\n"
                   f"  #    then creates it from the files, named after the tag\n"
                   f"  gh release delete v{version} --yes 2>/dev/null; gh release create v{version} {files} "
                   f"--notes-file {rel}/RELEASE_NOTES.md")
    else:
        gh_step = (f"  # 3. GitHub release (gh is not installed, so by hand): {GITHUB}/releases\n"
                   f"  #    if a release of v{version} exists, delete it there first; then {GITHUB}/releases/new\n"
                   f"  #    tag: v{version} (after step 2) | description: paste {rel}/RELEASE_NOTES.md\n"
                   f"  #    attach: {files}")
    print(f"""
== Commands for you to run when everything is checked (none was run):

  # 1. the tag goes on the commit the artifacts were built from (-f moves it if it exists locally)
  git tag -f -a v{version} {sha[:12]} -m "cryptoluggage v{version}"
  # 2. GitHub: the branch(es) and the tag (the manual's pages deploy by themselves from the push). One line that works
  #    for a first push, a normal one, rewritten history and a tag that already exists there: the fetch lets
  #    --force-with-lease check what GitHub has (it refuses if somebody else pushed meanwhile); a tag has nothing to
  #    lease against, so it is forced (it points where step 1 put it)
  git fetch origin && git push --force-with-lease origin {push_branches} && git push --force origin v{version}
{gh_step}
  # 4. PyPI (with your token; a file name can only be uploaded once)
  twine upload {rel}/*.whl {rel}/*.tar.gz""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
