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

On the branch `dev`, with a ".devN" version in pyproject.toml, it makes a CHECKPOINT instead (an internal release to test and to
read the new manual of; --dev forces it, --no-dev refuses it): the version becomes ".dev<N+1>", that one-line change is committed
("Checkpoint v<X.Y.Z>-dev-<N+1>"), the commit is tagged `v<X.Y.Z>-dev-<N+1>`, and the sdist, the wheel, the AppImage and the built
manual (manual-<version>.tar.gz, from the same commit) are stored under releases/<version>/ with the release notes: the unreleased
section of the changelog and the commits since the previous checkpoint. Everything stays local (commit and tag included): no push, no
upload, no GitHub release. If a build fails, the version commit and the tag are undone. --no-docs and --no-appimage skip those parts.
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


DEV_VERSION = re.compile(r"^(\d+\.\d+\.\d+)\.dev(\d+)$")
WINDOWS_NOTE = """## Not in this checkpoint: Windows

There is no Windows executable here: it has to be built on Windows (`container/windows/build.ps1`, or the draft
`.github/workflows/windows.yml`), and nothing of the Windows support has been run on Windows. What a tester on Windows should
do is in the manual: `using/platforms.md` (page "Operating systems").
"""


def build_docs(sha: str, work: Path, container: str, version: str) -> None:
    """The manual of the commit `sha`, built in the docs container from a clean `git archive`, as manual-<version>.tar.gz in `work`."""
    log = work / "docs.log"
    src = work / "docs-src"
    src.mkdir()
    with open(log, "w") as out:
        steps = [
            ["make", "--no-print-directory", "docs-image", f"CONTAINER={container}"],
            ["sh", "-c", f"git archive --format=tar {sha} | tar -x -C {src}"],
            [container, "run", "--rm", *(["--userns=keep-id"] if container == "podman" else []), "--user", f"{os.getuid()}:{os.getgid()}",
             "-e", "HOME=/tmp", "-e", "NO_MKDOCS_2_WARNING=true", "-v", f"{src}:/work:Z", "-w", "/work", "cryptoluggage-docs",
             "mkdocs", "build", "-f", "doc/manual/mkdocs.yml"],
            ["tar", "-czf", str(work / f"manual-{version}.tar.gz"), "-C", str(src / "doc" / "manual"), "--transform", "s,^site,manual,", "site"],
        ]
        for step in steps:
            done = subprocess.run(step, cwd=REPO, stdout=out, stderr=subprocess.STDOUT)
            if done.returncode != 0:
                print("\n".join(log.read_text(errors="replace").splitlines()[-30:]))
                die(f"building the manual failed at: {' '.join(step[:4])} (log above)")
    shutil.rmtree(src, ignore_errors=True)


def previous_checkpoint(base: str) -> str:
    """The newest tag `v<base>-dev-N` already made, else the newest tag of a released version reachable from HEAD."""
    tags = [tag for tag in git("tag", "--list", f"v{base}-dev-*").split() if re.fullmatch(rf"v{re.escape(base)}-dev-\d+", tag)]
    if tags:
        return max(tags, key=lambda tag: int(tag.rsplit("-", 1)[1]))
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "--exclude", "*-dev-*", "HEAD").strip()
    except subprocess.CalledProcessError:
        return ""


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


def checkpoint(args, container: str, version_now: str) -> int:
    """An internal release of the branch `dev`: bump `.devN`, commit, tag locally, build everything from that commit, store it."""
    if git("branch", "--show-current").strip() != "dev":
        die("a checkpoint is made on the branch dev")
    found = DEV_VERSION.match(version_now)
    if not found:
        die(f"pyproject.toml says version {version_now}: a checkpoint needs X.Y.Z.devN")
    if git("status", "--porcelain", "--untracked-files=no").strip():
        die("uncommitted changes in tracked files: commit or stash them first")
    base, number = found.group(1), int(found.group(2)) + 1
    version, tag = f"{base}.dev{number}", f"v{base}-dev-{number}"
    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"], cwd=REPO, capture_output=True).returncode == 0:
        die(f"the tag {tag} exists already")
    before = git("rev-parse", "HEAD").strip()
    previous = previous_checkpoint(base)

    pyproject = REPO / "pyproject.toml"
    pyproject.write_text(pyproject.read_text(encoding="utf-8").replace(f'version = "{version_now}"', f'version = "{version}"', 1), encoding="utf-8")
    git("add", "pyproject.toml")
    git("commit", "-q", "-m", f"Checkpoint {tag}: version {version}")
    sha = git("rev-parse", "HEAD").strip()
    git("tag", "-a", tag, sha, "-m", f"cryptoluggage {version} (internal checkpoint)")
    out = REPO / "releases" / version
    print(f"== checkpoint {tag}: version {version}, commit {sha[:12]} (local: nothing is pushed)")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            print("== sdist and wheel")
            build("dist", sha, work, container)
            if not args.no_appimage:
                print("== AppImage")
                build("appimage", sha, work, container)
            if not args.no_docs:
                print("== manual")
                build_docs(sha, work, container, version)
            shutil.rmtree(out, ignore_errors=True)
            out.mkdir(parents=True)
            for pattern in ("*.whl", "*.tar.gz", "*.AppImage"):
                for path in sorted(work.glob(pattern)):
                    shutil.copy2(path, out)
    except SystemExit:
        if git("rev-parse", "HEAD").strip() == sha:                       # undo our own commit and tag, nothing else
            subprocess.run(["git", "tag", "-d", tag], cwd=REPO, capture_output=True)
            subprocess.run(["git", "reset", "-q", "--hard", before], cwd=REPO, capture_output=True)
            print(f"release: the build failed: the version commit and the tag {tag} were undone")
        raise

    changelog = git("show", f"{sha}:CHANGELOG.md")
    unreleased = changelog_section(changelog, base) or "(the changelog has no section of this version yet)"
    lines = git("log", "--no-merges", "--format=- %s (%h)", f"{previous}..{sha}~1").strip().splitlines() if previous else []
    since = "\n".join(lines[:60] + ([f"- ... and {len(lines) - 60} older ones"] if len(lines) > 60 else []))
    notes = [f"# cryptoluggage {version} (checkpoint {tag})", "",
             f"Internal checkpoint of the branch `dev`, commit {sha[:12]}. Not a release: nothing of it is published.", ""]
    if previous:
        notes += [f"## Commits since {previous}", "", since or "(none)", ""]
    notes += ["## Changelog of this version so far", "", unreleased, "", WINDOWS_NOTE]
    (out / "RELEASE_NOTES.md").write_text("\n".join(notes) + "\n", encoding="utf-8")
    artifacts = [p for pattern in ("*.whl", "*.tar.gz", "*.AppImage") for p in sorted(out.glob(pattern))]
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in artifacts))
    rel = out.relative_to(REPO)
    print(f"== {rel}")
    for path in sorted(out.iterdir()):
        print(f"   {path.name:<52} {path.stat().st_size / 1e3:9.1f} KB")
    appimage = next(iter(sorted(out.glob("*.AppImage"))), None)
    print(f"""
== To look at it (nothing was pushed, uploaded or published; the commit and the tag {tag} are local):
  notes:    {rel}/RELEASE_NOTES.md
  manual:   mkdir -p ~/tmp/manual-{version} && tar -xzf {rel}/manual-{version}.tar.gz -C ~/tmp/manual-{version} && python3 -m http.server -d ~/tmp/manual-{version}/manual 8001
  AppImage: chmod +x {rel}/{appimage.name if appimage else '<the AppImage>'} && {rel}/{appimage.name if appimage else '<the AppImage>'} --appimage-extract-and-run info --quiet
  wheel:    python3 -m venv ~/tmp/venv-{version} && ~/tmp/venv-{version}/bin/pip install {rel}/*.whl && ~/tmp/venv-{version}/bin/cl info --quiet
  publish:  git push origin dev && git push origin {tag}   # your step: GitHub builds it and makes a PRE-RELEASE (never "Latest"; release.yml)
  undo:     git tag -d {tag} && git reset --hard {before[:12]}   # drops the checkpoint commit (only before you commit anything else)""")
    return 0


def main() -> int:
    summary, details = __doc__.split("\n\n", 1)
    parser = argparse.ArgumentParser(prog="release.py", description=summary, epilog=details,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", default="HEAD", help="the commit to release (default: HEAD)")
    parser.add_argument("--no-appimage", action="store_true", help="only the sdist and the wheel (older versions)")
    parser.add_argument("--dev", action="store_true", help="make a checkpoint (the default on branch dev with a .devN version)")
    parser.add_argument("--no-dev", action="store_true", help="never make a checkpoint: a release version is required")
    parser.add_argument("--no-docs", action="store_true", help="a checkpoint without the built manual")
    args = parser.parse_args()
    container = os.environ.get("CONTAINER", "podman")
    on_dev = git("branch", "--show-current").strip() == "dev"
    current = re.search(r'^version = "(.*)"$', Path(REPO / "pyproject.toml").read_text(encoding="utf-8"), re.MULTILINE)
    if args.dev or (on_dev and args.ref == "HEAD" and not args.no_dev and current and DEV_VERSION.match(current.group(1))):
        return checkpoint(args, container, current.group(1) if current else "")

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

  # (pushing the tag also starts release.yml on GitHub, which builds everything there and makes the release marked "Latest";
  #  step 3 below replaces it with the files built here)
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
