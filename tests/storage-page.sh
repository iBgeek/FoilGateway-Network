#!/bin/bash
set -u
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1 (got '$2', want '$3')"; fail=$((fail+1)); fi; }
mkdir -p /run/udev
(/lib/systemd/systemd-udevd --daemon || /usr/lib/systemd/systemd-udevd --daemon) >/dev/null 2>&1
udevadm trigger >/dev/null 2>&1; udevadm settle -t 10 >/dev/null 2>&1
ip link add eth0 type dummy; ip link add eth1 type dummy; ip link set eth0 up; ip link set eth1 up
DEV=$(lsblk -dn -o PATH,TYPE | awk '$2=="disk" && $1 !~ /zram|loop/ {print $1; exit}')
echo "lab disk: $DEV"
out=$(FOILGW_ALLOW_NO_SYSTEMD=1 FGW_LAB_DEV=$DEV timeout 200 "$TESTBIN" --ignored --exact web::tests::lab_storage_page --nocapture 2>&1)
echo "$out" | grep -E "^LAB |panicked|error" | head -60
v() { echo "$out" | grep "^LAB $1 " | head -1 | cut -d' ' -f3-; }
ok "off at first" "$(v off_state)" '"off"'
ok "logs on built-in storage when off" "$(v off_logs)" '"builtin"'
ok "turned on, it asks for a drive" "$(v choose_state)" '"choose"'
ok "the blank drive is listed" "$(v blank_listed)" true
ok "a blank drive can't be used without erasing" "$(v blank_use_refused)" true
ok "erasing shows formatting" "$(v formatting_seen)" '"formatting"'
ok "formatting shows a real percentage" "$(v format_pct_seen)" true
ok "the percentage only goes up" "$(v format_pct_rises)" true
ok "the percentage stays 0 to 100" "$(v format_pct_in_range)" true
ok "after formatting the drive is in use" "$(v in_use_state)" '"in_use"'
ok "logs move to the drive" "$(v in_use_logs)" '"drive"'
ok "backups go to the drive" "$(v in_use_backups)" '"drive"'
ok "the drive is ext4" "$(v drive_fs)" '"ext4"'
ok "space is kept for logs" "$(v reserve_set)" true
ok "space reads ok" "$(v space)" '"ok"'
ok "the log file is on the drive" "$(v log_on_drive)" true
ok "weekly with two days is refused" "$(v weekly_two_days_refused)" true
ok "a custom schedule is saved" "$(v schedule_saved)" true
ok "the next backup time is shown" "$(v schedule_next)" true
ok "backups to keep is saved" "$(v schedule_keep)" 2
ok "Back Up Now makes one backup" "$(v backup_listed)" 1
ok "it is marked made by hand" "$(v backup_kind)" '"manual"'
ok "the last backup worked" "$(v backup_last_ok)" true
ok "a restore of a file outside the backups is refused" "$(v bad_restore_refused)" true
ok "restoring the backup works" "$(v restore_state)" '"done"'
ok "restoring the backup puts router.json back" "$(v router_backup_restored)" true
ok "OK clears the restore notice" "$(v restore_cleared)" true
ok "the lab really pulled the drive" "$(v pulled_for_real)" true
ok "a pulled drive counts as missing" "$(v gone_state)" '"missing"'
ok "logs fall back to built-in storage" "$(v gone_logs)" '"builtin"'
ok "backups go to built-in storage meanwhile" "$(v gone_backup_builtin)" '"builtin"'
ok "and still work" "$(v gone_backup_ok)" true
ok "when the drive is back it's used again" "$(v back_state)" '"in_use"'
ok "logs go back to the drive" "$(v back_logs)" '"drive"'
ok "lines logged meanwhile are copied to the drive" "$(v merged_line)" 1
ok "turned off" "$(v off_again_state)" '"off"'
ok "logs come back to built-in storage" "$(v off_again_logs)" '"builtin"'
ok "and nothing logged on the drive is lost" "$(v lines_kept_after_off)" 1
echo "passed $pass, failed $fail"
