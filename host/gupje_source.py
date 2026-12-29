"""Finds the Gupje sources and builds the debugger from them."""
import os
import subprocess
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1]
URL = "https://github.com/EljakimHerrewijnen/Gupje.git"
COMMIT = "2322b4ea55155f2383129b4d38dfeec9250023bf"


def gupje_root():
    """$GUPJE, or the Gupje checkout that we are in (devices/NAME), or a download in ~/.cache."""
    if "GUPJE" in os.environ:
        return Path(os.environ["GUPJE"]).resolve()
    checkout = TARGET.parents[1]
    if (checkout / "debugger.c").exists():
        return checkout
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "gupje_checkm8" / COMMIT[:12]
    if not (cache / "debugger.c").exists():
        print("downloading the Gupje sources to", cache)
        for command in (["init", "-q"], ["fetch", "-q", "--depth", "1", URL, COMMIT], ["checkout", "-q", "FETCH_HEAD"]):
            cache.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", *command], cwd=cache, check=True)
    return cache


def build_debugger(device_dir, name, base, storage, stack):
    """Link debugger.c and arm64_stub.S at `base`. Returns (image, symbols)."""
    root = gupje_root()
    out = root / "bin" / TARGET.name / device_dir.name / name
    out.mkdir(parents=True, exist_ok=True)
    cflags = ["--target=aarch64-linux-gnu", "-Os", "-Werror", "-Wno-unused-variable",
              "-ffreestanding", "-fno-common", "-fno-builtin", "-fno-stack-protector",
              "-fno-asynchronous-unwind-tables", "-fno-pic", "-nostdlib",
              "-mgeneral-regs-only",
              f"-I{device_dir}", "-DGUPJE_BLOCK_SIZE=0x40", "-DGUPJE_X15_IN_TPIDR_EL0=0"]
    script = out / "debugger.ld"
    script.write_text(f"""
        debugger_storage = {storage:#x};
        debugger_stack = {stack:#x};
        SECTIONS {{
            . = {base:#x};
            .all : {{ *(.text*) *(.init*) *(.rodata*) *(.data*) *(.bss*) *(COMMON) }}
            ASSERT(. <= {storage:#x}, "debugger overlaps its storage")
        }}""")
    for source, obj in (("debugger.c", "debugger.o"), ("debugger_archs/arm64_stub.S", "stub.o")):
        subprocess.run(["clang", *cflags, "-c", source, "-o", out / obj], cwd=root, check=True)
    subprocess.run(["aarch64-linux-gnu-ld", "--no-warn-rwx-segments", "-T", script, "-e", "debugger_main",
                    out / "debugger.o", out / "stub.o", "-o", out / "debugger.elf"], check=True)
    subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary",
                    out / "debugger.elf", out / "debugger.bin"], check=True)
    nm = subprocess.run(["aarch64-linux-gnu-nm", out / "debugger.elf"],
                        check=True, capture_output=True, text=True).stdout
    symbols = {name: int(address, 16) for address, _, name in map(str.split, nm.splitlines())}
    return (out / "debugger.bin").read_bytes(), symbols
