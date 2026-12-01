#!/bin/sh
# The host side of the aws-ebs adapter's forced command (docs/aws-ebs.md). Installed root-owned, mode 0755, and named
# in the adapter key's authorized_keys line:
#   restrict,from="<the adapter host's address>",command="/usr/local/sbin/ebs-ops-gate" ssh-ed25519 AAAA... ebs-ops
# Every command is named by its full path (no PATH lookup). It runs exactly one of two commands, chosen by the exact
# string the adapter sends, and refuses everything else (exit 126):
#   "df <volume id>"                        df -B1 of the mount, then "device-bytes <n>" (the device's size, sysfs)
#   "resize <volume id> <GiB> <not-after>"  resize2fs of the volume's device to exactly <GiB> GiB, through sudo
# The volume id is this host's own (VOLUME_ID below): a request for any other volume is refused, so a gate left over
# from another volume never acts for the adapter's. The device path is DERIVED from that id (there is no second
# setting to forget): on Nitro instances an EBS volume vol-0abc... appears as
# /dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_vol0abc... (udev names the link from the NVMe serial). Before either
# command the gate checks that the device behind that link reports the volume's own NVMe serial and that the
# filesystem mounted at MOUNT is ext4 on exactly that device (same major:minor); any mismatch exits 125 and runs
# nothing. A resize names its size: <GiB> must be a whole number 1..MAX_GIB (else 126), and resize2fs is given the
# serial path and "<GiB>G", so it never grows the filesystem past what the adapter checked, whatever the device's size
# is by then. <not-after> is a Unix time: a resize that reaches resize2fs after it exits 123 and runs nothing (the
# adapter checked its maintenance windows up to that time).
# resize2fs needs root. The gate runs ITSELF through sudo with two arguments, "<GiB> <not-after>" (the root step): as
# root it checks the arguments, the serial and the mount again, then reads the clock as the last thing before it
# execs resize2fs, so no wait in ssh or sudo (PAM, a slow session) starts resize2fs after the not-after time. The user
# gets ONE sudoers line, for this file (any sudo version: no regular expression):
#   ebs-ops ALL=(root) NOPASSWD: /usr/local/sbin/ebs-ops-gate
# GATE below is this file's installed path, the one the authorized_keys and sudoers lines name. Replace the mount, the
# volume id and the cap below with the site's own (the id and the cap must match the adapter's config).
MOUNT=/srv/data
VOLUME_ID=vol-0123456789abcdef0
MAX_GIB=1024
GATE=/usr/local/sbin/ebs-ops-gate
SERIAL="vol${VOLUME_ID#vol-}"
BYID="/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_$SERIAL"
SYS=/sys

# bound: the device behind BYID carries VOLUME_ID's NVMe serial and the mount is ext4 on it; sets SECTORS (512 bytes)
bound() {
	dev="$(/usr/bin/readlink -e "$BYID" 2>/dev/null)" || return 1
	[ -b "$dev" ] || return 1
	kname="${dev##*/}"
	read -r serial 2>/dev/null <"$SYS/class/block/$kname/device/serial" || return 1
	[ "$serial" = "$SERIAL" ] || return 1
	read -r majmin 2>/dev/null <"$SYS/class/block/$kname/dev" || return 1
	read -r SECTORS 2>/dev/null <"$SYS/class/block/$kname/size" || return 1
	# shellcheck disable=SC2046 # two words: MAJ:MIN and FSTYPE
	set -- $(/usr/bin/findmnt -n -o MAJ:MIN,FSTYPE --mountpoint "$MOUNT" 2>/dev/null)
	[ "$#" = 2 ] && [ "$1" = "$majmin" ] && [ "$2" = ext4 ]
}
refuse() {
	/usr/bin/logger -t ebs-ops-gate "$1 refused: $MOUNT is not ext4 on $VOLUME_ID ($BYID)"
	echo "refused: $MOUNT is not ext4 on $VOLUME_ID" >&2
	exit 125
}
unknown() {
	/usr/bin/logger -t ebs-ops-gate "refused: $(printf '%.80s' "${SSH_ORIGINAL_COMMAND:-}" | /usr/bin/tr -cd '[:print:]')"
	echo "refused" >&2
	exit 126
}
# sized GIB NOTAFTER: a whole number 1..MAX_GIB (no leading zero) and a Unix time, else 126
sized() {
	case "$1" in "" | 0* | *[!0-9]*) unknown ;; esac
	case "$2" in "" | *[!0-9]*) unknown ;; esac
	if [ "${#1}" -gt 5 ] || [ "${#2}" -gt 12 ] || [ "$1" -gt "$MAX_GIB" ]; then
		unknown
	fi
}
if [ "$#" -gt 0 ]; then
	# the root step, reached only through sudo from the resize below (sshd starts the gate with no arguments)
	{ [ "$#" = 2 ] && [ "$(/usr/bin/id -u)" = 0 ]; } || unknown
	sized "$1" "$2"
	bound || refuse resize
	now="$(/usr/bin/date +%s)" || exit 123
	if [ "$now" -gt "$2" ]; then
		/usr/bin/logger -t ebs-ops-gate "resize refused: $now is past its not-after time $2"
		echo "refused: past its not-after time" >&2
		exit 123
	fi
	exec /usr/sbin/resize2fs "$BYID" "${1}G"
fi
case "${SSH_ORIGINAL_COMMAND:-}" in
"df $VOLUME_ID")
	bound || refuse df
	/usr/bin/logger -t ebs-ops-gate "df by $(/usr/bin/id -un)"
	/usr/bin/df -B1 "$MOUNT" || exit 1
	echo "device-bytes $((SECTORS * 512))"
	;;
"resize $VOLUME_ID "*)
	args="${SSH_ORIGINAL_COMMAND#"resize $VOLUME_ID "}"
	gib="${args%% *}"
	notafter="${args#* }"
	sized "$gib" "$notafter"
	[ "$args" = "$gib $notafter" ] || unknown
	bound || refuse resize
	/usr/bin/logger -t ebs-ops-gate "resize2fs $BYID ${gib}G by $(/usr/bin/id -un)"
	exec /usr/bin/sudo -n "$GATE" "$gib" "$notafter"
	;;
*)
	unknown
	;;
esac
