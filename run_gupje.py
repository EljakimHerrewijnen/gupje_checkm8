"""checkm8, and Gupje next to the ROM, on an S8000 (iPhone 6s, 6s Plus, SE) in DFU mode.

    python3 run_gupje.py pwn     only checkm8
    python3 run_gupje.py load    start the debugger on a pwned phone
    python3 run_gupje.py all     both (default)
    python3 run_gupje.py play    both, then read some memory
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "host"))
import gupje_s8000


def playground(dbg):
    """Try things here. `dbg` is the ghidra_assistant debugger."""
    for address in (0x100000000, 0x100000200, 0x100000280):
        print(f"{address:#x}: {bytes(dbg.memdump_region(address, 0x40))}")


def main():
    stage = sys.argv[1] if len(sys.argv) > 1 else "all"
    if stage not in ("pwn", "load", "all", "play"):
        sys.exit(__doc__)
    if stage == "load":
        serial, pwned = gupje_s8000.wait_for_dfu()
        if not pwned:
            sys.exit("the phone is not pwned, run `pwn` first")
    else:
        serial = gupje_s8000.stage_pwn()
    print("pwned:", serial.split(" ECID")[0])
    if stage != "pwn":
        with gupje_s8000.stage_load(serial) as link:
            if stage == "play":
                playground(gupje_s8000.debugger(link))


if __name__ == "__main__":
    main()
