#!/bin/bash
# usage: ./tests.sh ./stripped.exe     or     ./tests.sh python3 model.py
PROG=("$@")
run() { out=$("${PROG[@]}" "$@" 2>&1); echo "$? | $* | $out"; }

for k in FREE-4FB4 FREE-4fb4 FREE-04FB4 FREE-0x4FB4 FREE-00004fb4 "FREE-  4FB4" "FREE-+4FB4"; do run A "$k"; done
for k in FREE--1 FREE--FFFF0001 FREE--1FFFFFFFF FREE-1FFFFFFFF FREE-10000 FREE-FFFF FREE--FFFFB04C; do run A "$k"; done
run A FREE-4FB5
run A FREE-
run A FREE-4FB4x
run A "FREE-4FB4 "
run A free-4FB4
run A FREE4FB4
run A GOLD-4FB4
run "$(printf 'a%.0s' $(seq 32))" FREE-0000
run A ""
run da ADMIN-32E5
run da ADMIN-132E5
run da PRO-DD90
run "" FREE-1111
run A
run
run A B C