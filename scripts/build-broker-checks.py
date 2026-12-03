#!/usr/bin/env python3
"""Compile the Android ARM64 broker checks; never install or run them."""

import argparse
import hashlib
import json
import platform
from pathlib import Path
import subprocess


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ndk_clang(ndk: Path) -> Path:
    system = platform.system()
    tags = {
        "Windows": ("windows-x86_64",),
        "Linux": ("linux-x86_64",),
        "Darwin": ("darwin-arm64", "darwin-x86_64"),
    }.get(system)
    if tags is None:
        raise ValueError(f"Unsupported build host: {system}")
    filename = "clang.exe" if system == "Windows" else "clang"
    for tag in tags:
        candidate = ndk / "toolchains" / "llvm" / "prebuilt" / tag / "bin" / filename
        if candidate.is_file():
            return candidate
    raise ValueError(f"No {system} LLVM toolchain found in NDK: {ndk}")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True, help="Android NDK root directory")
    parser.add_argument("--output", type=Path, default=root / "build" / "broker-checks",
                        help="Output directory (default: build/broker-checks)")
    args = parser.parse_args()
    try:
        clang = ndk_clang(args.ndk.resolve())
    except ValueError as error:
        parser.error(str(error))
    native = root / "native"
    tests = native / "tests" / "broker"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    common = [
        "--target=aarch64-linux-android29", "-std=c11", "-O2", "-fPIE", "-pie",
        "-pthread", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
        "-Wconversion", "-Wshadow", "-I" + str(native),
    ]
    channel_sources = [native / name for name in (
        "broker_channel.c", "broker_transport.c", "broker_scheduler.c",
        "network_broker.c", "guest_sockets.c",
    )]
    leaf_sources = [native / name for name in (
        "workspace_broker.c", "pathwalk_fast.c", "guest_landlock.c",
        "workspace_locks.c", "workspace_links.c", "workspace_links_recover.c",
        "guest_fds.c", "broker_transport.c", "broker_channel.c", "broker_scheduler.c",
        "network_broker.c", "guest_sockets.c", "dns_proxy.c", "pty_runtime.c", "pty_broker.c",
    )]
    channel_flags = [
        "-DSUCRUNE_BROKER_ACCELERATION", "-ffunction-sections", "-fdata-sections",
        "-Wl,--gc-sections",
    ]
    cases = [
        ("leaf-stat-test-arm64", [tests / "leaf_stat_test.c", *leaf_sources], [
            "-DSUCRUNE_BROKER_ACCELERATION", "-ffunction-sections", "-fdata-sections",
            "-Wl,--gc-sections", "-Wl,--wrap=fstatat", "-landroid",
        ]),
        # The production default and optional AUTO link identical real modules
        # and run the same fixture. Retain the historical AUTO binary name.
        ("channel-blocking-test-arm64", [tests / "channel_test.c", *channel_sources],
         channel_flags),
        ("channel-test-arm64", [tests / "channel_test.c", *channel_sources],
         [*channel_flags, "-DSUCRUNE_BROKER_SCHEDULER_AUTO"]),
        # scheduler_test includes the actual C module with deterministic OS hooks.
        ("scheduler-test-arm64", [tests / "scheduler_test.c"], []),
        ("scheduler-real-arm64", [tests / "scheduler_real.c", native / "broker_scheduler.c"], []),
    ]
    # Hash the same inputs before and after both variants compile. A receipt
    # must not associate binaries with source edited midway through the build.
    inputs = {path for _, sources, _ in cases for path in sources}
    inputs.update(path for path in native.iterdir() if path.suffix in (".h", ".inc"))
    inputs.add(Path(__file__).resolve())
    source_hashes = {path.relative_to(root).as_posix(): sha256(path) for path in sorted(inputs)}
    binaries = []
    for name, sources, flags in cases:
        binary = output / name
        pending = output / (name + ".partial")
        command = [str(clang), *common, *flags, *map(str, sources), "-o", str(pending)]
        subprocess.run(command, check=True)
        pending.replace(binary)
        row = {"binary": str(binary), "binary_sha256": sha256(binary),
               "argv": ["<owned absolute temporary parent>"] if name == "leaf-stat-test-arm64" else [],
               "sources": [path.relative_to(root).as_posix() for path in sources],
               "compile_command": command}
        if name.startswith("channel-"):
            row["features"] = {
                "shared_channel": True,
                "scheduler_auto": "-DSUCRUNE_BROKER_SCHEDULER_AUTO" in flags,
                "affinity": False,
            }
        binaries.append(row)
        print(f"{name}  {row['binary_sha256']}")

    # Include implementation headers/inc files as well as direct inputs. This is
    # a build receipt, not a claim that the newly compiled binaries ran on a phone.
    if source_hashes != {path.relative_to(root).as_posix(): sha256(path) for path in sorted(inputs)}:
        raise RuntimeError("Source changed during broker-check compilation; rebuild before validation")
    manifest = {
        "status": "compiled_not_device_executed", "target": "aarch64-linux-android29",
        "compiler": str(clang),
        "compiler_version": subprocess.check_output([str(clang), "--version"], text=True).strip(),
        "binaries": binaries,
        "source_sha256": source_hashes,
        "sources_unchanged_during_build": True,
        "scope": "Native filesystem/protocol/scheduler checks. Shell UID results do not establish App/isolated UID admission or Linux guest compatibility.",
    }
    manifest_path = output / "build.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Build receipt: {manifest_path}")


if __name__ == "__main__":
    main()
