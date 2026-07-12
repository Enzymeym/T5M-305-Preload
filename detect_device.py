#!/usr/bin/env python3
"""Print target_device_path and direct_root_cpu from the first adb device."""

from __future__ import annotations

import json
import re
import subprocess
import sys


def run(*args: str) -> str:
    proc = subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "command failed")
    return proc.stdout.replace("\r", "")


def first_device() -> str:
    for line in run("adb", "devices").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "device":
            return fields[0]
    raise RuntimeError("No device found.")


def shell(serial: str, command: str) -> str:
    return run("adb", "-s", serial, "shell", command).strip()


def detect_device_path(serial: str) -> str:
    command = r'''
if [ -e /dev/uinput ] && [ -r /dev/uinput ] && [ -w /dev/uinput ]; then
  echo /dev/uinput
  exit 0
fi
for entry in /sys/class/misc/*; do
  name=${entry##*/}
  path=/dev/$name
  if [ -e "$path" ] && [ -r "$path" ] && [ -w "$path" ]; then
    echo "$path"
  fi
done
'''
    candidates = [line for line in shell(serial, command).splitlines() if line]
    if not candidates:
        raise RuntimeError("Shell RW misc device node not found.")
    if candidates[0] != "/dev/uinput":
        print(
            f"warning: Auto choose {candidates[0]}",
            file=sys.stderr,
        )
    return candidates[0]


def detect_performance_cpu(serial: str) -> int:
    command = r'''
for cpu in /sys/devices/system/cpu/cpu[0-9]*; do
  id=${cpu##*cpu}
  if [ -f "$cpu/online" ] && [ "$(cat "$cpu/online")" != 1 ]; then
    continue
  fi
  freq=$(cat "$cpu/cpufreq/cpuinfo_max_freq" 2>/dev/null)
  if [ -z "$freq" ]; then
    freq=$(cat "$cpu/cpufreq/scaling_max_freq" 2>/dev/null)
  fi
  [ -n "$freq" ] && echo "$id $freq"
done
'''
    cpus: list[tuple[int, int]] = []
    for line in shell(serial, command).splitlines():
        match = re.fullmatch(r"(\d+)\s+(\d+)", line.strip())
        if match:
            cpus.append((int(match.group(1)), int(match.group(2))))
    if not cpus:
        raise RuntimeError("Failed to read CPU max freq.")
    return max(cpus, key=lambda item: (item[1], item[0]))[0]


def main() -> int:
    try:
        serial = first_device()
        result = {
            "target_device_path": detect_device_path(serial),
            "direct_root_cpu": detect_performance_cpu(serial),
        }
        print(f"ADB device: {serial}")
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, RuntimeError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
