#!/bin/bash
set -u
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1 (got '$2', want '$3')"; fail=$((fail+1)); fi; }
export FOILGW_STATE=$(mktemp -d)
mkdir -p /run/udev
(/lib/systemd/systemd-udevd --daemon || /usr/lib/systemd/systemd-udevd --daemon) >/dev/null 2>&1
udevadm trigger >/dev/null 2>&1; udevadm settle -t 10 >/dev/null 2>&1
DEV=$(lsblk -dn -o PATH,TYPE | awk '$2=="disk" && $1 !~ /zram|loop/ {print $1; exit}')
echo "lab disk: $DEV"
out=$(FGW_LAB_DEV=$DEV timeout 120 "$TESTBIN" --ignored --exact storage::tests::lab_drive --nocapture 2>&1)
echo "$out" | grep "^LAB "
v() { echo "$out" | grep "^LAB $1 " | head -1 | cut -d' ' -f3-; }
ok "the blank drive is offered" "$([ -n "$DEV" ] && v listed | grep -c "$DEV:")" 1
ok "the system disk is never offered" "$(v system_offered)" false
ok "the drive is prepared (ext4, with an ID)" "$(v formatted)" true
ok "prepared but not mounted is not mounted" "$(v mounted_before)" false
ok "it mounts by its ID" "$(v mounted)" true
ok "a backup is written to it" "$(v backup_written)" true
ok "only the newest two scheduled backups are kept" "$(v kept)" 2
ok "free space is read" "$(v space)" true
ok "after unmounting it is not mounted" "$(v mounted_after_unmount)" false
ok "with the drive away no backup is written" "$(v unplugged_refused)" true
ok "nothing lands on the empty mount folder" "$(v nothing_on_mountpoint)" true
ok "the backups are still there when it's back" "$(v remount_kept)" 2
ok "the drive is labeled for the gateway" "$(blkid -s LABEL -o value ${DEV}* 2>/dev/null | grep -c foilgw)" 1
echo "passed $pass, failed $fail"
