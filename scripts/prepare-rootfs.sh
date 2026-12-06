#!/bin/sh
# Prepare a Debian rootfs for bionilux / the DSH Linux runtime.
#
# Three things a rootfs needs before a guest can use it on Android, all of
# which bionilux deliberately does *not* fix at run time:
#
#  1. Absolute symbolic links. A Debian rootfs contains links such as
#     /etc/localtime -> /usr/share/zoneinfo/Etc/UTC. The kernel resolves that
#     target against the real root, so inside a guest it silently reaches the
#     *host's* file of the same name instead of the guest's. Rewriting them to
#     point inside the rootfs keeps resolution where it belongs. Relative links
#     that climb above the guest root must be clamped there as well. This is
#     preparation of existing links, not a sandbox against later link changes.
#
#  2. Name resolution. Android has no standard /etc/resolv.conf, so the guest's
#     resolver configuration must be supplied from outside. DNS reachability
#     depends on the device and network. This script only writes what it is told to; the
#     consuming app is responsible for learning the device's DNS servers and
#     passing them here.
#
#  3. ldconfig. libc-bin's dpkg trigger runs /usr/sbin/ldconfig, which is a
#     static binary and therefore outside preload control; `-r /` then makes
#     it write the host's read-only /etc. --android keeps the real binary as
#     /usr/sbin/ldconfig.distrib and installs scripts/ldconfig-android.sh in
#     its place. This has to be part of the published rootfs: the consuming
#     app never runs a device-side preparation step before installing packages.
#
# Usage:
#   prepare-rootfs.sh --rootfs DIR [--dns "1.2.3.4 5.6.7.8"] [--relative-links]
#                     [--android] [--dry-run] [--verify]
#
#   --rootfs DIR        rootfs to modify (required)
#   --dns "A B"         write /etc/resolv.conf with these nameservers
#   --relative-links    rewrite absolute links as relative instead of
#                       rootfs-absolute. Keeps the rootfs relocatable, but the
#                       guest then sees a relative link target.
#   --android           divert /usr/sbin/ldconfig to /usr/sbin/ldconfig.distrib
#                       and install the ldconfig adapter in its place. Uses the
#                       host's dpkg-divert on the rootfs, is idempotent, and
#                       refuses to overwrite a diversion it does not own.
#   --dry-run           report what would change, change nothing
#   --verify            only check, and fail if anything needs fixing
set -eu

ROOTFS=""
DNS=""
MODE=absolute
ANDROID=0
DRY=0
VERIFY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --rootfs|--dns)
            [ $# -ge 2 ] && [ -n "$2" ] || { echo "$1 requires a value" >&2; exit 2; }
            case "$1" in --rootfs) ROOTFS="$2" ;; --dns) DNS="$2" ;; esac
            shift 2 ;;
        --relative-links)  MODE=relative; shift ;;
        --android)         ANDROID=1; shift ;;
        --dry-run)         DRY=1; shift ;;
        --verify)          VERIFY=1; shift ;;
        -h|--help)         sed -n '2,42p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ -n "$ROOTFS" ] || { echo "--rootfs is required" >&2; exit 2; }
[ -d "$ROOTFS" ] || { echo "not a directory: $ROOTFS" >&2; exit 2; }

[ "$DRY$VERIFY" != 11 ] || { echo "--dry-run and --verify are mutually exclusive" >&2; exit 2; }
ROOTFS="$(cd "$ROOTFS" && pwd -P)"
[ "$ROOTFS" != / ] || { echo "refusing to prepare the host root /" >&2; exit 2; }
ROOTFS="${ROOTFS%/}"

# Capture find's status before entering a pipeline: unreadable trees must fail.
links=$(find "$ROOTFS" -type l) || exit 1
# Normalise components without consulting the host filesystem. In particular,
# /../../etc names the guest's /etc, never a parent of the physical rootfs.
normalise_guest() {
    remaining=${1#/}
    normalised=""
    while [ -n "$remaining" ]; do
        component=${remaining%%/*}
        case "$remaining" in */*) remaining=${remaining#*/} ;; *) remaining="" ;; esac
        case "$component" in
            ''|.) ;;
            ..) normalised=${normalised%/*} ;;
            *) normalised="$normalised/$component" ;;
        esac
    done
    printf '%s\n' "${normalised:-/}"
}

desired_link_target() {
    link_path=$1
    link_target=$2
    directory=${link_path#"$ROOTFS"/}
    case "$directory" in */*) directory=${directory%/*} ;; *) directory=. ;; esac
    case "$link_target" in
        "$ROOTFS") guest_target=/ ;;
        "$ROOTFS"/*) guest_target=${link_target#"$ROOTFS"} ;;
        /*) guest_target=$link_target ;;
        *)
            # Leave ordinary relative links byte-for-byte intact. Only links
            # whose lexical traversal goes above / need changing here.
            remaining="$directory/$link_target"
            depth=0
            escaped=0
            while [ -n "$remaining" ]; do
                component=${remaining%%/*}
                case "$remaining" in */*) remaining=${remaining#*/} ;; *) remaining="" ;; esac
                case "$component" in
                    ''|.) ;;
                    ..) if [ "$depth" -eq 0 ]; then escaped=1; else depth=$((depth - 1)); fi ;;
                    *) depth=$((depth + 1)) ;;
                esac
            done
            if [ "$escaped" -eq 0 ]; then printf '%s\n' "$link_target"; return; fi
            guest_target="/$directory/$link_target" ;;
    esac
    guest_target=$(normalise_guest "$guest_target")
    if [ "$MODE" = relative ]; then
        prefix=""
        while [ "$directory" != . ]; do
            prefix="../$prefix"
            case "$directory" in */*) directory=${directory%/*} ;; *) directory=. ;; esac
        done
        new_target="$prefix${guest_target#/}"
        printf '%s\n' "${new_target:-.}"
    else
        printf '%s\n' "$ROOTFS${guest_target%/}"
    fi
}

count_pending_links() {
    count=0
    while IFS= read -r link; do
        [ -n "$link" ] || continue
        target=$(readlink "$link") || return 1
        wanted=$(desired_link_target "$link" "$target") || return 1
        [ "$wanted" = "$target" ] || count=$((count + 1))
    done <<EOF
$links
EOF
    printf '%s' "$count"
}

echo "== absolute symlinks under $ROOTFS"
before=$(count_pending_links) || exit 1
if [ "$VERIFY" = 1 ]; then
    [ "$before" -eq 0 ] || { echo "NEEDS-FIX $before absolute link(s) need rewriting"; exit 1; }
elif [ "$DRY" = 1 ]; then
    echo "would rewrite $before absolute link(s) (mode: $MODE)"
else
    while IFS= read -r link; do
        [ -n "$link" ] || continue
        target=$(readlink "$link") || exit 1
        new_target=$(desired_link_target "$link" "$target") || exit 1
        [ "$target" != "$new_target" ] || continue
        ln -sfn "$new_target" "$link" || exit 1
    done <<EOF
$links
EOF
    after=$(count_pending_links) || exit 1
    [ "$after" -eq 0 ] || { echo "NEEDS-FIX $after link(s) still need rewriting" >&2; exit 1; }
    echo "rewrote $before link(s); pending links now: $after"
fi

# ── 2. resolver configuration ───────────────────────────────────────
if [ -n "$DNS" ]; then
    if [ "$VERIFY" = 1 ]; then
        for ns in $DNS; do
            awk -v ns="$ns" '$1 == "nameserver" && $2 == ns { found=1 } END { exit !found }' \
                "$ROOTFS/etc/resolv.conf" || {
                echo "NEEDS-FIX /etc/resolv.conf is missing nameserver $ns"; exit 1;
            }
        done
        echo "/etc/resolv.conf ok"
    elif [ "$DRY" = 1 ]; then
        echo "would write /etc/resolv.conf with: $DNS"
    else
        mkdir -p "$ROOTFS/etc"
        {
            echo "# Written by bionilux prepare-rootfs.sh."
            echo "# DNS servers supplied by the host application."
            for ns in $DNS; do echo "nameserver $ns"; done
        } > "$ROOTFS/etc/resolv.conf"
        echo "wrote /etc/resolv.conf: $(echo "$DNS" | tr ' ' ',')"
    fi
fi

# ── 3. directories the guest expects to exist ───────────────────────
for d in tmp var/tmp proc sys dev dev/shm root; do
    if [ "$DRY" = 1 ]; then
        [ -d "$ROOTFS/$d" ] || echo "would create /$d"
    elif [ "$VERIFY" = 1 ]; then
        [ -d "$ROOTFS/$d" ] || { echo "NEEDS-FIX /$d missing"; exit 1; }
    else
        mkdir -p "$ROOTFS/$d"
    fi
done
for d in tmp var/tmp dev/shm; do
    if [ "$VERIFY" = 1 ]; then
        [ "$(stat -c %a "$ROOTFS/$d")" = 1777 ] || {
            echo "NEEDS-FIX /$d must have mode 1777"; exit 1;
        }
    elif [ "$DRY" = 1 ]; then
        if [ ! -d "$ROOTFS/$d" ] || [ "$(stat -c %a "$ROOTFS/$d")" != 1777 ]; then
            echo "would set /$d mode to 1777"
        fi
    else
        chmod 1777 "$ROOTFS/$d"
    fi
done

# ── 3b. no init system ──────────────────────────────────────
# Maintainer scripts call invoke-rc.d.  Without an init system it warns and
# blocks, and `systemctl` does not exist at all.  policy-rc.d exiting 101 is
# the documented way for a container to say "no service manager here", so
# installs stay quiet and the host application owns service start/stop.
if [ "$VERIFY" = 1 ]; then
    [ -x "$ROOTFS/usr/sbin/policy-rc.d" ] || {
        echo "NEEDS-FIX /usr/sbin/policy-rc.d missing"; exit 1;
    }
elif [ "$DRY" = 1 ]; then
    echo "would install /usr/sbin/policy-rc.d (exit 101)"
else
    mkdir -p "$ROOTFS/usr/sbin"
    cat > "$ROOTFS/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
# bionilux: the guest has no init system; the host starts services.
exit 101
EOF
    chmod 0755 "$ROOTFS/usr/sbin/policy-rc.d"
fi

# ── 4. Android ldconfig divert ──────────────────────────────────────
# libc-bin's dpkg trigger runs /usr/sbin/ldconfig -- a static binary the
# preload cannot redirect -- so an unprivileged guest writes the host's /etc.
# The diversion lives in the rootfs's own dpkg database and the adapter is
# installed as the command, so a later `apt-get install` keeps both.
if [ "$ANDROID" = 1 ]; then
    echo "== android ldconfig divert under $ROOTFS"
    adapter=$(cd "$(dirname "$0")" && pwd -P)/ldconfig-android.sh
    [ -f "$adapter" ] || { echo "ldconfig adapter is missing: $adapter" >&2; exit 2; }
    grep -q 'bionilux-ldconfig-adapter-v1' "$adapter" \
        || { echo "not the ldconfig adapter: $adapter" >&2; exit 2; }
    command -v dpkg-divert > /dev/null 2>&1 \
        || { echo "dpkg-divert is required for --android" >&2; exit 2; }
    ldconfig=$ROOTFS/usr/sbin/ldconfig
    distrib=$ROOTFS/usr/sbin/ldconfig.distrib

    # --root makes dpkg-divert read and write the rootfs's diversions database
    # and move files inside the rootfs; the host's own dpkg state is untouched.
    owner=$(dpkg-divert --root "$ROOTFS" --listpackage /usr/sbin/ldconfig) \
        || { echo "cannot read the ldconfig diversion owner" >&2; exit 2; }
    truename=$(dpkg-divert --root "$ROOTFS" --truename /usr/sbin/ldconfig) \
        || { echo "cannot read the ldconfig diversion target" >&2; exit 2; }

    # Ownership is decided from dpkg's machine-readable answers: an empty owner
    # with the original truename means no diversion, LOCAL with our target is
    # the one this script owns, anything else belongs to a package or to
    # another local rule and must not be overridden.
    if [ "$owner" = LOCAL ] && [ "$truename" = /usr/sbin/ldconfig.distrib ]; then
        ours=1
    elif [ -n "$owner" ] || { [ -n "$truename" ] && [ "$truename" != /usr/sbin/ldconfig ]; }; then
        echo "/usr/sbin/ldconfig is already diverted to ${truename:-?} by ${owner:-an unknown owner}; leaving it alone" >&2
        exit 2
    else
        ours=0
    fi

    if [ "$VERIFY" = 1 ]; then
        [ "$ours" = 1 ] || {
            echo "NEEDS-FIX /usr/sbin/ldconfig is not diverted to /usr/sbin/ldconfig.distrib"; exit 1;
        }
        [ -x "$distrib" ] || {
            echo "NEEDS-FIX /usr/sbin/ldconfig.distrib is missing or not executable"; exit 1;
        }
        grep -q 'bionilux-ldconfig-adapter-v1' "$ldconfig" 2>/dev/null || {
            echo "NEEDS-FIX /usr/sbin/ldconfig is not the bionilux adapter"; exit 1;
        }
        echo "android ldconfig divert ok"
    elif [ "$DRY" = 1 ]; then
        [ "$ours" = 1 ] || echo "would divert /usr/sbin/ldconfig to /usr/sbin/ldconfig.distrib"
        echo "would install $adapter as /usr/sbin/ldconfig (mode 0755)"
    else
        if [ "$ours" = 0 ]; then
            [ -e "$ldconfig" ] || { echo "the rootfs has no /usr/sbin/ldconfig to divert" >&2; exit 2; }
            dpkg-divert --root "$ROOTFS" --local --rename --add /usr/sbin/ldconfig \
                || { echo "dpkg-divert failed to add the ldconfig diversion" >&2; exit 2; }
            [ -x "$distrib" ] || { echo "missing $distrib after the diversion" >&2; exit 2; }
        fi
        # The adapter is always refreshed: an existing diversion only means the
        # names are in place, not that the installed script matches this tree.
        tmp=$ROOTFS/usr/sbin/.ldconfig.adapter.$$
        cp "$adapter" "$tmp" && chmod 0755 "$tmp" \
            || { rm -f "$tmp"; echo "cannot stage the ldconfig adapter" >&2; exit 2; }
        mv -f "$tmp" "$ldconfig" \
            || { rm -f "$tmp"; echo "cannot install the ldconfig adapter" >&2; exit 2; }
        echo "installed the ldconfig adapter; the real binary is $distrib"
    fi
fi

echo "done"
