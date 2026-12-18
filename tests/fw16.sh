#!/usr/bin/env bash
# Check a locally built Lotus image through the firmware handoff. The disk
# populates the D3cold NVMe slot; the payload never needs to read it.
set -euo pipefail
rom=${1:?usage: bash tests/fw16.sh LOTUS.rom DISK.img [femu]}
disk=${2:?supply an NVMe disk image}
femu=${3:-target/release/femu}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if ! "$femu" "$rom" --machine fw16 --cores 4 --disk "$disk" --no-trace \
    --coverage --event-log "$tmp/events" --max-instructions 500000000 \
    --expect-serial 'starting the payload' 2>"$tmp/log"; then
    grep -E 'ERROR|stopped:|femu:|FirmwareGap' "$tmp/log" >&2 || tail -20 "$tmp/log" >&2
    exit 1
fi

# A missing BootDone or a missing trained link must not produce a clean run.
failed=0
if grep ' FirmwareGap ' "$tmp/log" >&2; then failed=1; fi
if ! grep -Eq 'PSP cmd=0x06\(BOOT_DONE\).*status=0x0( |$)' "$tmp/events"; then
    echo 'No successful PSP BootDone' >&2
    exit 1
fi
if grep -Fq 'AssumedSuccess SMU.PPTable.layout' "$tmp/log"; then
    echo 'Cannot verify touchpad resume: femu does not know this SMU table layout' >&2
    exit 1
fi
if ! grep -Fq 'S0i3 EC ' "$tmp/events"; then
    echo 'No S0i3 handoff for the Lotus EC' >&2
    exit 1
fi
# On unit 00516 window 0 returns at COM1 after S0i3. The ACPI EC data
# and status ports each need another enabled route, not a particular slot.
for port in 0x62 0x66; do
    windows=$(awk -F 'windows=' -v port="S0i3 EC port=$port " 'index($0,port) {mask=$2} END {print mask}' "$tmp/events")
    if [[ ! $windows =~ ^0x[0-9a-f]+$ ]] || (( (windows & ~1) == 0 )); then
        echo "EC port $port loses decode when eSPI window 0 moves to COM1 (mask ${windows:-missing})" >&2
        failed=1
    fi
done
if ! grep -Fq 'SMU tools buffer ' "$tmp/events"; then
    echo 'Missing SMU tools DRAM for amd_pmc telemetry (SMU 0x0e)' >&2
    failed=1
fi
# Unlike the K11, Lotus powers the SSD down. MPIO cannot retrain it until
# the OS restores power. Policy is keyed by the physical lane in the ASK.
if ! grep -Eq 'S0i3 NVMe 00:02\.4 lane=[0-9]+ retrain=false$' "$tmp/events"; then
    grep -F 'S0i3 NVMe' "$tmp/events" >&2 || :
    echo 'Expected a trained NVMe link excluded from S0i3 retraining (MPIO 0x24, action 3)' >&2
    failed=1
fi
exit "$failed"
