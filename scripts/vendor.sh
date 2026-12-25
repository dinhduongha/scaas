#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# vendor/: the third-party sources the repository builds, git-ignored, each fetched as an exact published package and
# checked against its pins (owner 2026-11-26, ARCH-POS-0024; vendor/README.md).
#   scripts/vendor.sh install [group...]   fetch every package of the groups (default core) whose directory is missing or
#                                          fails its check; the archive's sha256 is checked before it is unpacked
#   scripts/vendor.sh check [group...]     each installed directory against its pinned git tree id; exit 1 on a mismatch
#                                          or a missing directory
#   scripts/vendor.sh pin <directory> [<vendor dir>]   one package (its PINS row) in <vendor dir>, default vendor/
#   scripts/vendor.sh link <main checkout> [group...]   in a worktree: each package whose copy in <main checkout>/vendor
#                                          passes this checkout's pin becomes a link to it (no second copy); a package
#                                          whose pin differs (a branch that moves it) is installed here as a real copy.
#                                          check reads through a link exactly as through a directory; install never
#                                          writes through one (SYMLINK_FAILS_CHECK when the linked copy is not the pin)
#                                          It also copies the main checkout's smartcontracts/algorand/out (built, git-ignored)
#                                          when it matches this checkout's artifacts.json
# Groups: core (what CI builds: Aerie and Akita (pqz-core/fndsa-multi; aerie-49b6c21 and akita-e023b6a carry patch files, PATCHED below), ua-rs's Falcon sources (falcon-rs 0.4.0 and the 0.3.1 its `round3` re-exports), the forge libraries of smartcontracts/evm), kat (upstream LaZer
# for the pqz-core KAT and cross-check scripts), research (the lattice estimators of pqz-core/pqzl/params; LaBRADOR, LaZer b958e24 and SIMDe for
# pqz-core/research/labrador-spike).
# The pin of a directory is its git tree id (`git write-tree` over every file under it, ignore rules off): what `git
# rev-parse <commit>:<dir>` names for a committed tree, so a pin reproduces from the package alone.
# A git package (kind git) is fetched by its full commit id alone (`git fetch --depth 1`, which checks every object id) and
# keeps that one-commit `.git`, so a script can still ask `git -C <dir> rev-parse HEAD` or clone it; the tree id leaves
# `.git` out (git never adds it). Its sha256 is over `sha256sum` of every other file, sorted by path, so the content is
# also pinned by SHA-256; install and check require the commit, the sha256 and the tree id.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
V="$root/vendor"

# group | directory | kind | package | version | sha256 of the archive | git tree id of the directory
PINS='
core|falcon-rs-0.3.1|crate|falcon-rs|0.3.1|97afa6b3e692aa0c332b883f18e3f999e99df06331ac93196b60805950b0f65f|315fb462132276c5cdf64dca2ee094f9652c5f85
core|falcon-rs-0.4.0|crate|falcon-rs|0.4.0|7efd548cc428112069ef69eb36713d1e9a7bd577aa2b500742777bcb9d3a1d26|ce1881a943e0072ba67d67e697b23d5ee08daa40
core|openzeppelin-contracts-5.7.0|git|https://github.com/OpenZeppelin/openzeppelin-contracts|cab19933c33c2ad1d4c7a84864a3601dddfd16f3|6a7825498359344ddde5fbc5e97707b18b78f863dd5dff8aaa46fea8572046b9|81034bc575199aa38658327f1c7643cbb94bd541
core|forge-std-1.17.0|git|https://github.com/foundry-rs/forge-std|f3dae6e6ee381f25eb6a246f7da9b85c91a68219|4cc0357be33802a624b60da9a18726628190a0fc8ff7e3de16d60c7f5231226a|1b681a9fd4f2eb68670e529082b158903abde81e
core|aerie-49b6c21|git|https://github.com/a16z/aerie|49b6c212c209286c536196f53618823ffdf0e899|df286bfe23fc9d612e7da04eda03ce4c1b5de03aee6f4c39d6083eaa782a94e8|49afbe35eea8d077ef497fb9e9dea5160b2f6771
core|akita-e023b6a|git|https://github.com/LayerZero-Labs/akita|e023b6a46143f7b23199ccecb2684192baf7b640|65a593a6102b2670e51766ccdd7d929a7293222e86fe70eed0cdaa3c2aed0a73|132974cf1fb65a0c83ed9bf7efc501e78aca59a8
kat|lazer-3330e48|git|https://github.com/lazer-crypto/lazer|3330e487228f633eceb322807b13a596b516770f|d84efa27e9da25602dc844e561582c37e79c8c25405350fc3842e8a5dff02d4a|930143bfdf00172100a2c6ca8a0df4f6e7e7d2d2
research|leaky-LWE-Estimator-0a9caf8|git|https://github.com/lducas/leaky-LWE-Estimator|0a9caf8bf0f80097724e0c6147194c52c6b90f86|200aa5fd0f441e120cf31cd6926789b2ac4b9ff03136709048259f8512fafcf0|ff8f143c948362d60c6c49f8b3be7bc9dfb62bee
research|lattice-estimator-53da598|git|https://github.com/malb/lattice-estimator|53da5982597709ba0fdf94ea37a84d822310fd84|6e44b984b1d0470f73087ed62da650ad12d8f867871cce61feb5aa61fe263fd9|7cb765baf3bb401580c08f678dcee8c6f35e66d1
research|labrador-c1ae0e6|git|https://github.com/lazer-crypto/labrador|c1ae0e612d5accd9e7d9d1c264951c1afe949c83|26591c5176a5e4b68d37cadef5b02113e8c3a330cb56840a90c16b4cb1dd7ecd|8abd8ecc1dc2f569a954f8d6e432d95019d7ddd8
research|lazer-b958e24|git|https://github.com/lazer-crypto/lazer|b958e247a2fdb9593b3c25c9603c6c5305c19420|5d7b1036b847256db92ecdaa0677923681cd354a196ef3b44672f98945cd7fee|57d6c9dd8f08d53dac27395a35abbe57b8cdfadc
research|simde-0.8.2|git|https://github.com/simd-everywhere/simde|71fd833d9666141edcd1d3c109a80e228303d8d7|8b80fffa8c597f5951820dc22866f9df1aae329a70158d0af1dd66e2e656e4e9|21fb1da8cc485846ddb216cc4f74ceac58eae586
'
# Git packages with our patch files (spec CTR-PQZ-0049): directory | sha256 | tree id of the pristine commit as fetched.
# install checks the pristine pins, applies vendor/<directory>.local/*.patch in file order (`git apply`), then requires
# the row's pins above, which are of the patched tree; check reads only those. A package with no row here takes no patch.
PATCHED='
aerie-49b6c21|04dbf212d4408bc5c6d18ff0e2748189224ef2afb3731a6e2a878c4c5d671b50|72b9d45dba2c5a43a008c338dd734fa202f56a5f
akita-e023b6a|fbfb5727cb4df902f4443ed3c2a66702303bd13bd64f83805e4aa947bbad5463|9a54609977469a8d0e45ff2bb400545761ea9d17
'
# Links into vendor/ (path from the root | the vendor directory): forge reads smartcontracts/evm/lib/<name> as before, so its
# remappings, every source unit name (lib/openzeppelin-contracts/...) and the metadata stay as they were (TODO 8b-9
# (4b)). install writes each link of its groups (relative, inside this tree) and replaces an old
# link; a real directory there is refused (LINK_IS_A_DIRECTORY: the copy the old evm_libs.sh installed; remove it).
LINKS='
smartcontracts/evm/lib/openzeppelin-contracts|openzeppelin-contracts-5.7.0
smartcontracts/evm/lib/forge-std|forge-std-1.17.0
'
# falcon-rs-0.3.1 as the Fable audit read it (docs/audit/audited/vendor-falcon-rs.md): the package's tree plus the
# VENDORED.md of 5120ac3c5 (blob c0866a60), which then sat inside the directory
AUDIT_TREE=57a1aa39f980835a94100cf0b0d81bf8b221752e
AUDIT_VENDORED_BLOB=c0866a60d826f57b50928e65231c55b57d47910e
say() { echo "vendor: $*"; }
die() {
    echo "vendor: $*" >&2
    exit 1
}

# git tree id of every file under $1, as git would store it (no ignore rules, no global attributes); with $2, the tree
# that also holds the blob $2 as VENDORED.md (the object itself not needed)
treeid() {
    g=$(mktemp -d)
    git init -q --bare "$g"
    GIT_INDEX_FILE="$g/index" git -c core.autocrlf=false -c core.attributesFile=/dev/null -c core.excludesFile=/dev/null \
        --git-dir="$g" --work-tree="$1" add -A -f . &&
        if [ -n "${2:-}" ]; then
            GIT_INDEX_FILE="$g/index" git --git-dir="$g" update-index --add --cacheinfo "100644,$2,VENDORED.md"
        fi &&
        GIT_INDEX_FILE="$g/index" git --git-dir="$g" write-tree --missing-ok
    rm -rf "$g"
}

sha256() { # GNU coreutils, else macOS (the ua-rs-targets cell)
    if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# sha256 over `sha256sum` of every file of a git package but its .git, sorted by path (C locale)
filesum() {
    if command -v sha256sum >/dev/null; then set -- "$1" sha256sum; else set -- "$1" shasum -a 256; fi
    d=$1
    shift
    (cd "$d" && find . -path ./.git -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 "$@") | "$@" | cut -d' ' -f1
}

# url commit dest: that one commit, fetched by its id (git checks every object id against it), checked out in dest
gitpkg() {
    git init -q "$3"
    git -C "$3" fetch -q --depth 1 "$1" "$2" || die "GIT_FETCH_FAILED: $1 $2"
    git -C "$3" -c advice.detachedHead=false checkout -q FETCH_HEAD
    [ "$(git -C "$3" rev-parse HEAD)" = "$2" ] || die "GIT_COMMIT_MISMATCH: $1: $(git -C "$3" rev-parse HEAD), pin $2"
}

# crate name version sha256 dest-dir: the .crate from the cargo cache, else crates.io; sha256 checked, unpacked into dest
crate() {
    f="$4/$1-$2.crate"
    c=$(ls "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$1-$2.crate" 2>/dev/null | head -n 1 || true)
    if [ -n "$c" ]; then
        say "$1 $2: from the cargo cache"
        cp "$c" "$f"
    else
        say "$1 $2: from static.crates.io"
        curl -sSfL -o "$f" "https://static.crates.io/crates/$1/$1-$2.crate" || die "CRATE_FETCH_FAILED: $1 $2"
    fi
    got=$(sha256 "$f")
    [ "$got" = "$3" ] || die "CRATE_SHA256_MISMATCH: $1 $2: $got, pin $3"
    tar -xzf "$f" -C "$4"
    rm -f "$f"
}

# falcon-rs 0.4.0's feature `round3` is the published falcon-rs 0.3.1, a crates.io dependency (`falcon-round3`, `=0.3.1`):
# the one step on this package points it at vendor/falcon-rs-0.3.1 (the audited tree), so cargo builds that copy and no
# second one from the registry. One line added to Cargo.toml, nothing else edited (ARCH-POS-0030, owner 2026-11-28).
round3_path() { # package dir
    m=$1/Cargo.toml
    [ "$(grep -c '^\[dependencies\.falcon-round3\]$' "$m")" = 1 ] || die "ROUND3_DEP_MISSING: $m"
    sed -i.orig -e '/^\[dependencies\.falcon-round3\]$/a\
path = "../falcon-rs-0.3.1"' "$m"
    [ "$(diff "$m.orig" "$m" | grep -c '^>')" = 1 ] || die "ROUND3_STEP_FAILED: $m"
    rm -f "$m.orig"
}

# check one row: 0 when the directory's tree equals the pin (a git package: its commit and sha256 too)
check_one() { # dir tree [kind commit sha256]
    [ -d "$V/$1" ] || {
        echo "vendor: $1 MISSING (scripts/vendor.sh install)" >&2
        return 1
    }
    got=$(treeid "$V/$1")
    if [ "$got" != "$2" ]; then
        echo "vendor: $1 MISMATCH: tree $got, pin $2" >&2
        return 1
    fi
    if [ "${3:-}" = git ]; then
        c=$(git -C "$V/$1" rev-parse -q --verify HEAD 2>/dev/null || echo none)
        [ "$c" = "$4" ] || {
            echo "vendor: $1 MISMATCH: commit $c, pin $4" >&2
            return 1
        }
        f=$(filesum "$V/$1")
        [ "$f" = "$5" ] || {
            echo "vendor: $1 MISMATCH: sha256 $f, pin $5" >&2
            return 1
        }
        say "$1 OK (commit $c, sha256 $f, tree $got)"
        return 0
    fi
    say "$1 OK (tree $got)"
    if [ "$1" = falcon-rs-0.3.1 ]; then
        a=$(treeid "$V/$1" "$AUDIT_VENDORED_BLOB")
        [ "$a" = "$AUDIT_TREE" ] || {
            echo "vendor: $1: with the audited VENDORED.md, tree $a, not the audit's $AUDIT_TREE" >&2
            return 1
        }
        say "$1 = the audited tree $AUDIT_TREE without its VENDORED.md (blob $AUDIT_VENDORED_BLOB)"
    fi
}

# the link a path should hold: ../ per directory level of the path, then vendor/<dir>
linkto() { # path dir
    echo "$(dirname "$1" | sed -E 's#[^/]+#..#g')/vendor/$2"
}
links() { # groups... -> the LINKS rows whose directory is in those groups
    for r in $LINKS; do
        rows "$@" | cut -d'|' -f2 | grep -qx "${r#*|}" && echo "$r"
    done
    return 0
}
check_link() { # path dir
    if [ -L "$root/$1" ] && [ "$(readlink "$root/$1")" = "$(linkto "$1" "$2")" ]; then
        say "$1 -> vendor/$2 OK"
        return 0
    fi
    if [ -L "$root/$1" ]; then
        echo "vendor: $1 LINK_MISMATCH: -> $(readlink "$root/$1"), want $(linkto "$1" "$2") (scripts/vendor.sh install)" >&2
    elif [ -e "$root/$1" ]; then
        echo "vendor: $1 LINK_IS_A_DIRECTORY: not a link to vendor/$2; remove it, then scripts/vendor.sh install" >&2
    else
        echo "vendor: $1 LINK_MISSING (scripts/vendor.sh install)" >&2
    fi
    return 1
}

rows() { # groups... -> the PINS rows of those groups
    for grp in "$@"; do echo "$PINS" | grep "^$grp|"; done
}

# install one PINS row into vendor/ (nothing to do when it already passes its check); never through a link
install_row() { # row
    IFS='|' read -r _ dir kind pkg ver sha tree <<ROW
$1
ROW
    if [ -L "$V/$dir" ]; then
        check_one "$dir" "$tree" "$kind" "$ver" "$sha" >/dev/null 2>&1 && {
            say "$dir: a link that passes its check, left as it is"
            return 0
        }
        die "SYMLINK_FAILS_CHECK: vendor/$dir is a link whose content is not the pin; install never writes through a link: run scripts/vendor.sh link, or remove the link"
    fi
    if [ -e "$V/$dir" ]; then
        if check_one "$dir" "$tree" "$kind" "$ver" "$sha" 2>/dev/null; then return 0; fi
        say "$dir: not the pin, re-installing"
    fi
    t=$(mktemp -d)
    mkdir "$t/out"
    case "$kind" in
        crate)
            crate "$pkg" "$ver" "$sha" "$t"
            rm -f "$t/$pkg-$ver/.cargo-ok" "$t/$pkg-$ver/.cargo_vcs_info.json"
            rmdir "$t/out"
            mv "$t/$pkg-$ver" "$t/out"
            [ "$dir" != falcon-rs-0.4.0 ] || round3_path "$t/out"
            ;;
        git)
            gitpkg "$pkg" "$ver" "$t/out"
            p=$(echo "$PATCHED" | grep "^$dir|" || true)
            if [ -n "$p" ]; then
                f=$(filesum "$t/out")
                [ "$f" = "$(echo "$p" | cut -d'|' -f2)" ] || die "PRISTINE_SHA256_MISMATCH: $dir as fetched: $f"
                got=$(treeid "$t/out")
                [ "$got" = "$(echo "$p" | cut -d'|' -f3)" ] || die "PRISTINE_TREE_MISMATCH: $dir as fetched: $got"
                say "$dir: pristine as fetched (sha256 $f, tree $got)"
                for pf in "$V/$dir.local"/*.patch; do
                    [ -f "$pf" ] || die "PATCH_MISSING: $V/$dir.local/*.patch"
                    git -C "$t/out" apply --whitespace=nowarn "$pf" || die "PATCH_FAILED: $pf"
                    say "$dir: applied $(basename "$pf")"
                done
            fi
            f=$(filesum "$t/out")
            [ "$f" = "$sha" ] || die "SHA256_MISMATCH: $dir as installed: $f, pin $sha"
            ;;
        *) die "UNKNOWN_KIND: $kind" ;;
    esac
    got=$(treeid "$t/out")
    [ "$got" = "$tree" ] || {
        rm -rf "$t"
        die "TREE_MISMATCH: $dir as installed: $got, pin $tree"
    }
    rm -rf "${V:?}/$dir"
    # an empty tree has no vendor/ (the reproduction image's context excludes it; re-review Y-1)
    mkdir -p "$V"
    mv "$t/out" "$V/$dir"
    rm -rf "$t"
    say "$dir installed (tree $got)"
}

# the LINKS rows of the groups (smartcontracts/evm/lib/<name> -> vendor/<dir>, relative)
write_links() { # groups...
    for r in $(links "$@"); do
        p=${r%%|*} dir=${r#*|}
        if [ -e "$root/$p" ] && [ ! -L "$root/$p" ]; then check_link "$p" "$dir" || exit 1; fi
        mkdir -p "$(dirname "$root/$p")"
        ln -sfn "$(linkto "$p" "$dir")" "$root/$p"
        check_link "$p" "$dir" >/dev/null || exit 1
        say "$p -> vendor/$dir"
    done
}

cmd=${1:-}
[ $# -gt 0 ] && shift
M=
if [ "$cmd" = link ]; then
    M=${1:-}
    [ -n "$M" ] || die "usage: $0 link <main checkout> [group...]"
    shift
    [ -d "$M/vendor" ] || die "LINK_SOURCE_MISSING: $M/vendor is not a directory"
    MV=$(cd "$M/vendor" && pwd -P)
    [ "$MV" != "$(cd "$V" && pwd -P)" ] || die "LINK_TO_SELF: $M is this checkout"
fi
if [ "$cmd" = pin ]; then
    # one package by its directory name, in <vendor dir> (default vendor/), against its PINS row: what Aerie's catalog
    # audit asks of the vendored Akita (vendor/aerie-49b6c21.local/0003-audit-vendored-akita.patch)
    [ $# -ge 1 ] && [ $# -le 2 ] || die "usage: $0 pin <directory> [<vendor dir>]"
    r=$(echo "$PINS" | grep "^[a-z]*|$1|" || true)
    [ -n "$r" ] || die "UNKNOWN_PACKAGE: $1"
    if [ $# = 2 ]; then V=$(cd "$2" && pwd) || die "NO_VENDOR_DIR: $2"; fi
    IFS='|' read -r _ dir kind _ ver sha tree <<ROW
$r
ROW
    check_one "$dir" "$tree" "$kind" "$ver" "$sha"
    exit 0
fi
[ $# -gt 0 ] || set -- core
for grp in "$@"; do
    echo "$PINS" | grep -q "^$grp|" || die "UNKNOWN_GROUP: $grp (core, kat, research)"
done
# The built Algorand programs (git-ignored; the node's adapter tests read them): a worktree gets a real copy of the main
# checkout's when it is the build this checkout's artifacts.json pins; else the line names the command that builds them.
copy_algorand_out() {
    A=smartcontracts/algorand
    if [ -e "$root/$A/out" ] && python3 -I "$root/$A/scripts/artifacts.py" --check >/dev/null 2>&1; then
        say "$A/out: OK"
        return 0
    fi
    if [ ! -e "$root/$A/out" ] && [ ! -L "$root/$A/out" ] && [ -d "$M/$A/out" ]; then
        cp -r "$M/$A/out" "$root/$A/out"
        if python3 -I "$root/$A/scripts/artifacts.py" --check >/dev/null 2>&1; then
            say "$A/out: COPIED from $M (matches artifacts.json)"
            return 0
        fi
        rm -rf "${root:?}/$A/out"
    fi
    say "$A/out: MISSING or not artifacts.json's build: run smartcontracts/scripts/build.sh algorand"
}
t=
trap 'rm -rf "$t"' EXIT
case "$cmd" in
    install)
        for r in $(rows "$@"); do install_row "$r"; done
        write_links "$@"
        ;;
    link)
        # each package whose copy in the main checkout passes this checkout's pin (commit, sha256, tree id, as check
        # computes them) becomes a link to it; any other is installed here as a real copy, and the line says which
        for r in $(rows "$@"); do
            IFS='|' read -r _ dir kind _ ver sha tree <<ROW
$r
ROW
            VV=$V
            V=$MV
            same=1
            if check_one "$dir" "$tree" "$kind" "$ver" "$sha" >/dev/null 2>&1; then same=0; fi
            V=$VV
            if [ $same = 0 ]; then
                [ -L "$V/$dir" ] || rm -rf "${V:?}/$dir"
                ln -sfn "$MV/$dir" "$V/$dir"
                check_one "$dir" "$tree" "$kind" "$ver" "$sha" >/dev/null || exit 1
                say "$dir: LINKED -> $MV/$dir (the same pin)"
            else
                [ ! -L "$V/$dir" ] || rm -f "$V/$dir"
                say "$dir: COPY: the main checkout's vendor/$dir is missing or not this pin; installing a real copy here"
                install_row "$r"
            fi
        done
        write_links "$@"
        copy_algorand_out
        ;;
    check)
        bad=0
        for r in $(rows "$@"); do
            IFS='|' read -r _ dir kind _ ver sha tree <<ROW
$r
ROW
            check_one "$dir" "$tree" "$kind" "$ver" "$sha" || bad=1
        done
        for r in $(links "$@"); do
            check_link "${r%%|*}" "${r#*|}" || bad=1
        done
        exit "$bad"
        ;;
    *)
        echo "usage: $0 install|check [group...] | link <main checkout> [group...] (groups: core, the default; kat; research)" >&2
        exit 2
        ;;
esac
