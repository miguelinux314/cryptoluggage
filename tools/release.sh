#!/usr/bin/env bash
# One command for a release:   make release      (or tools/release.sh [--ref REF] [--no-appimage])
#
#   1. builds the sdist and the wheel (make dist) and the AppImage (make appimage) of REF (default: HEAD, normally the
#      merge on master that you will tag), each inside a container, from a clean `git archive`;
#   2. stores them under releases/<version>/ (git-ignored: binaries do not belong in the history; the GitHub release
#      is where they are published) with SHA256SUMS and the changelog section as RELEASE_NOTES.md;
#   3. prints the commands to tag, push, make the GitHub release and upload to PyPI. It runs none of them: nothing
#      is tagged, pushed or uploaded from here.
#
# Needs a clean tracked tree and a release version (no "dev" in it). An existing releases/<version>/ is rebuilt.
# Older versions: --ref v3.1.4 --no-appimage.
set -euo pipefail
cd "$(dirname "$0")/.."

REF=HEAD; APPIMAGE=1; CONTAINER=${CONTAINER:-podman}
while [ $# -gt 0 ]; do
    case "$1" in
        --ref) REF="$2"; shift 2;;
        --no-appimage) APPIMAGE=0; shift;;
        -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
        *) echo "unknown option: $1" >&2; exit 2;;
    esac
done
die() { echo "release: $*" >&2; exit 1; }

SHA=$(git rev-parse --verify "$REF^{commit}") || die "no such commit: $REF"
VERSION=$(git show "$SHA:pyproject.toml" | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
[ -n "$VERSION" ] || die "no version in pyproject.toml of $REF"
case "$VERSION" in *dev*|*rc*|*a[0-9]*|*b[0-9]*) die "$REF is version $VERSION, not a release version";; esac
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "uncommitted changes in tracked files: commit or stash them first"
OUT="releases/$VERSION"

echo "== cryptoluggage $VERSION, from $(git log -1 --format='%h %s' "$SHA")"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
echo "== sdist and wheel"
make --no-print-directory dist REF="$SHA" DIST_DIR="$WORK" CONTAINER="$CONTAINER" >"$WORK/dist.log" 2>&1 \
    || { tail -30 "$WORK/dist.log"; die "make dist failed (log above)"; }
if [ "$APPIMAGE" = 1 ]; then
    echo "== AppImage"
    make --no-print-directory appimage REF="$SHA" DIST_DIR="$WORK" CONTAINER="$CONTAINER" >"$WORK/appimage.log" 2>&1 \
        || { tail -30 "$WORK/appimage.log"; die "make appimage failed (log above)"; }
fi

rm -rf "$OUT"; mkdir -p "$OUT"
cp "$WORK"/*.whl "$WORK"/*.tar.gz "$OUT"/
[ "$APPIMAGE" = 0 ] || cp "$WORK"/*.AppImage "$OUT"/
git show "$SHA:CHANGELOG.md" | awk -v v="## v$VERSION " 'index($0, v) == 1 {on=1; next} /^## v/ {on=0} on' \
    | sed -e '/./,$!d' > "$OUT/RELEASE_NOTES.md"
[ -s "$OUT/RELEASE_NOTES.md" ] || die "CHANGELOG.md of $REF has no '## v$VERSION' section (or it is empty): the release notes come from it"
NEWEST=$(git show "$SHA:CHANGELOG.md" | sed -n 's/^## \(v[^ ]*\) .*/\1/p' | head -1)
[ "$NEWEST" = "v$VERSION" ] || echo "note: the newest CHANGELOG section of $REF is $NEWEST, not v$VERSION (fine for an older release)"
( cd "$OUT" && sha256sum -- *.whl *.tar.gz $(ls *.AppImage 2>/dev/null) > SHA256SUMS )
echo "== $OUT"; ls -l "$OUT" | tail -n +2 | awk '{printf "   %-52s %9.1f KB\n", $9, $5/1e3}'

FILES=$( (cd "$OUT" && ls *.whl *.tar.gz *.AppImage SHA256SUMS 2>/dev/null || true) | sed "s#^#$OUT/#" | tr '\n' ' ')
BRANCH=$(git branch --show-current)
PUSH_BRANCHES="$BRANCH"
[ "$BRANCH" = dev ] || ! git show-ref --verify --quiet refs/heads/dev || PUSH_BRANCHES="$BRANCH dev"   # dev too, if there is one
if command -v gh >/dev/null 2>&1; then
    GH_STEP="  # 3. GitHub release: deletes a release already published for this tag (nothing happens if there is none),
  #    then creates it from the files, named after the tag
  gh release delete v$VERSION --yes 2>/dev/null; gh release create v$VERSION $FILES --notes-file $OUT/RELEASE_NOTES.md"
else
    GH_STEP="  # 3. GitHub release (gh is not installed, so by hand): https://github.com/miguelinux314/cryptoluggage/releases
  #    if a release of v$VERSION exists, delete it there first; then https://github.com/miguelinux314/cryptoluggage/releases/new
  #    tag: v$VERSION (after step 2) | description: paste $OUT/RELEASE_NOTES.md
  #    attach: $FILES"
fi
cat <<CMDS

== Commands for you to run when everything is checked (none was run):

  # 1. the tag goes on the commit the artifacts were built from (-f moves it if it exists locally)
  git tag -f -a v$VERSION ${SHA:0:12} -m "cryptoluggage v$VERSION"
  # 2. GitHub: the branch(es) and the tag (the manual's pages deploy by themselves from the push). One line that works
  #    for a first push, a normal one, rewritten history and a tag that already exists there: the fetch lets
  #    --force-with-lease check what GitHub has (it refuses if somebody else pushed meanwhile); a tag has nothing to
  #    lease against, so it is forced (it points where step 1 put it)
  git fetch origin && git push --force-with-lease origin $PUSH_BRANCHES && git push --force origin v$VERSION
${GH_STEP}
  # 4. PyPI (with your token; a file name can only be uploaded once)
  twine upload $OUT/*.whl $OUT/*.tar.gz
CMDS
