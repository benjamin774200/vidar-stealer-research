#!/bin/zsh
# Compile-only test objects (never linked or run) + scan with the rules.
# usage: run_tests.sh [CLEAN_LIST]   (CLEAN_LIST = text file, one clean PE path per line)
H=${0:A:h}; R=$H/../vidar_core_behaviours.yar; W=$(mktemp -d)
sed 's/uint16(0) == 0x5A4D and/true and/' $R > $W/nomz.yar     # .obj files have no MZ header
for o in O1 O2 Os O0; do for c in $H/t*.c; do clang -target x86_64-pc-windows-msvc -$o -c -w $c -o $W/${c:t:r}_$o.obj; done; done
for f in $W/*.obj; do printf "%-26s %s\n" ${f:t:r} "$(yr scan $W/nomz.yar $f 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"; done | sort
[[ -n $1 ]] && { echo "clean files: $(wc -l < $1)  rule hits: $(yr scan --scan-list $R $1 2>/dev/null | wc -l)"; }
rm -rf $W
