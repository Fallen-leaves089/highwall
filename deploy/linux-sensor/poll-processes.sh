#!/bin/bash
set -euo pipefail

output="/var/tmp/highwall/linux-edr.jsonl"
state_file="/var/tmp/highwall/linux-process-state.keys"
max_events=100
max_output_bytes=52428800
include_existing=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output) output="$2"; shift 2 ;;
        --state-file) state_file="$2"; shift 2 ;;
        --max-events) max_events="$2"; shift 2 ;;
        --max-output-bytes) max_output_bytes="$2"; shift 2 ;;
        --include-existing) include_existing=1; shift ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! [[ "$max_events" =~ ^[0-9]+$ ]] || (( max_events < 1 || max_events > 1000 )); then
    echo "--max-events must be between 1 and 1000" >&2
    exit 2
fi
if ! [[ "$max_output_bytes" =~ ^[0-9]+$ ]] ||
    (( max_output_bytes < 1048576 || max_output_bytes > 1073741824 )); then
    echo "--max-output-bytes must be between 1 MiB and 1 GiB" >&2
    exit 2
fi

umask 077
output_dir="$(dirname "$output")"
state_dir="$(dirname "$state_file")"
mkdir -p "$output_dir" "$state_dir"
work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT

hash_text() {
    printf '%s' "$1" | sha256sum | awk '{print $1}'
}

safe_name() {
    local value
    value="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._+-]/_/g')"
    printf '%s' "${value:0:256}"
}

machine_source="$(hostname)"
if [[ -r /etc/machine-id ]]; then
    machine_id="$(tr -d '[:space:]' < /etc/machine-id)"
    if [[ -n "$machine_id" ]]; then
        machine_source="$machine_id"
    fi
fi
device_hash="$(hash_text "$machine_source")"
device_id="linux-${device_hash:0:16}"
asset_id="asset-linux-${device_hash:0:12}"

declare -A previous=()
declare -A current=()
declare -A names=()
declare -A ppids=()
declare -A starts=()
declare -A uids=()
declare -A command_hashes=()
has_state=0
if [[ -f "$state_file" ]]; then
    has_state=1
    while IFS= read -r key; do
        [[ -n "$key" ]] && previous["$key"]=1
    done < "$state_file"
fi

all_pids=()
for proc_dir in /proc/[0-9]*; do
    [[ -d "$proc_dir" ]] || continue
    pid="${proc_dir##*/}"
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    stat_line="$(cat "$proc_dir/stat" 2>/dev/null || true)"
    [[ -n "$stat_line" ]] || continue
    rest="${stat_line##*) }"
    read -r _ ppid _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ start _ <<< "$rest"
    [[ "$start" =~ ^[0-9]+$ ]] || continue
    key="$pid:$start"
    current["$key"]=1
    all_pids+=("$pid")
    names["$pid"]="$(safe_name "$(cat "$proc_dir/comm" 2>/dev/null || true)")"
    ppids["$pid"]="$ppid"
    starts["$pid"]="$start"
    uids["$pid"]="$(stat -c %u "$proc_dir" 2>/dev/null || printf 'unknown')"
    command_hashes["$pid"]=""
    if [[ -r "$proc_dir/cmdline" ]]; then
        command_hashes["$pid"]="$(sha256sum "$proc_dir/cmdline" 2>/dev/null | awk '{print $1}')"
    fi
done

baseline_only=0
if (( has_state == 0 && include_existing == 0 )); then
    baseline_only=1
fi

sort_reverse=0
if (( has_state == 0 && include_existing == 1 )); then
    sort_reverse=1
fi

: > "$work_dir/new-processes"
new_count=0
for pid in "${all_pids[@]}"; do
    key="$pid:${starts[$pid]}"
    if [[ -z "${previous[$key]+x}" ]]; then
        printf '%s %s\n' "${starts[$pid]}" "$pid" >> "$work_dir/new-processes"
        new_count=$((new_count + 1))
    fi
done
if (( sort_reverse == 1 )); then
    sort -k1,1nr "$work_dir/new-processes" > "$work_dir/new-sorted"
else
    sort -k1,1n "$work_dir/new-processes" > "$work_dir/new-sorted"
fi

selected_pids=()
if (( baseline_only == 0 )); then
    while read -r _start pid; do
        [[ -n "$pid" ]] || continue
        selected_pids+=("$pid")
        (( ${#selected_pids[@]} >= max_events )) && break
    done < "$work_dir/new-sorted"
fi

clk_tck="$(getconf CLK_TCK)"
boot_time="$(awk '$1 == "btime" {print $2}' /proc/stat)"
records=()
selected_keys=()
for pid in "${selected_pids[@]}"; do
    start="${starts[$pid]}"
    ppid="${ppids[$pid]}"
    selected_keys+=("$pid:$start")
    epoch=$(( boot_time + start / clk_tck ))
    observed_at="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"
    parent_name=""
    if [[ -n "${names[$ppid]+x}" ]]; then
        parent_name="${names[$ppid]}"
    fi
    uid="${uids[$pid]:-unknown}"
    user_hash="$(hash_text "$uid")"
    user_id="user-${user_hash:0:16}"
    command_hash="${command_hashes[$pid]:-}"
    source_event_id="linuxproc-${device_hash:0:12}-${pid}-${start}"
    process_name="${names[$pid]}"
    records+=("$(printf '{"source_event_id":"%s","observed_at":"%s","event_type":"process_activity","asset_id":"%s","device_id":"%s","user_id":"%s","parent_name":"%s","process_name":"%s","command_line_hash":"%s","technique_candidates":[]}' \
        "$source_event_id" "$observed_at" "$asset_id" "$device_id" "$user_id" \
        "$parent_name" "$process_name" "$command_hash")")
done

if (( ${#records[@]} > 0 )); then
    printf '%s\n' "${records[@]}" > "$work_dir/records.jsonl"
    existing_bytes=0
    if [[ -f "$output" ]]; then
        existing_bytes="$(stat -c %s "$output")"
    fi
    new_bytes="$(stat -c %s "$work_dir/records.jsonl")"
    if (( existing_bytes + new_bytes > max_output_bytes )); then
        echo "output would exceed max-output-bytes; consume and rotate $output" >&2
        exit 1
    fi
    cat "$work_dir/records.jsonl" >> "$output"
fi

declare -A selected=()
for key in "${selected_keys[@]}"; do
    selected["$key"]=1
done
next_keys=()
for key in "${!current[@]}"; do
    if (( baseline_only == 1 )) || [[ -n "${previous[$key]+x}" ]] || [[ -n "${selected[$key]+x}" ]]; then
        next_keys+=("$key")
    fi
done
: > "$work_dir/next-state"
if (( ${#next_keys[@]} > 0 )); then
    printf '%s\n' "${next_keys[@]}" | sort > "$work_dir/next-state"
fi
mv "$work_dir/next-state" "$state_file"

remaining=$(( new_count - ${#records[@]} ))
if (( baseline_only == 1 )); then
    remaining=0
fi
echo "linux_process_poll emitted=${#records[@]} remaining_new=$remaining state_keys=${#next_keys[@]}"
