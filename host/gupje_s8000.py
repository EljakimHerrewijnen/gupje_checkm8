"""checkm8 and the ROM-stage Gupje debugger on an S8000 (iPhone 6s, 6s Plus, SE) in DFU mode."""
import time

import usb.core
import usb.util

import checkm8
from dfu import DFU, DFU_PRODUCT_ID, DFU_VENDOR_ID
from ghidra_assistant.utils.debugger.debugger_archs.ga_arm64 import GA_arm64_debugger
from gupje_source import TARGET, build_debugger
from gupje_usb import BANNER, PONG, GupjeUSB, RawUSBExec

# In SRAM that the ROM does not use. The stack grows down from the storage.
DEBUGGER = 0x1801F2000
STORAGE = 0x1801F5000

ROM_FLUSH = (0x10000042C, 0x100000438, 0x100000408)     # dc civac; dmb sy; ic iallu
CACHE_LINE = 0x40
S8000_SERIAL_MARKER = "CPID:8000 CPRV:20"


def log(message):
    print(f"[*] {message}", flush=True)


def warn(message):
    print(f"[!] {message}", flush=True)


def read_state():
    """(serial number, pwned), or None if there is no readable device."""
    if usb.core.find(idVendor=DFU_VENDOR_ID, idProduct=DFU_PRODUCT_ID) is None:
        return None
    dfu = DFU()
    try:
        if not dfu.acquire_device(silent=True):
            return None
        return dfu.serial_number, dfu.is_exploited()
    except (usb.core.USBError, ValueError):     # just after it came back on the bus
        return None
    finally:
        dfu.release_device()


def usb_cold_start():
    """Drop USB handles that are still open."""
    for device in usb.core.find(find_all=True, idVendor=DFU_VENDOR_ID, idProduct=DFU_PRODUCT_ID) or []:
        usb.util.dispose_resources(device)


def wait_for_dfu(timeout=20.0, settle=0.5, marker=S8000_SERIAL_MARKER):
    """Wait for the phone. Returns (serial number, pwned)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = read_state()
        if state is not None:
            if marker not in state[0]:
                raise RuntimeError(f"expected {marker}, found {state[0].split(' ECID')[0]}")
            time.sleep(settle)
            return state
        time.sleep(0.25)
    raise RuntimeError(f"no device in DFU mode within {timeout:.0f} s")


def stage_pwn(attempts=5, reset=None, marker=S8000_SERIAL_MARKER):
    """Run checkm8 until it works. `reset` puts the phone back in DFU mode between attempts."""
    usb_cold_start()
    serial, pwned = wait_for_dfu(marker=marker)
    for attempt in range(1, attempts + 1):
        if pwned:
            return serial
        log(f"checkm8 attempt {attempt}/{attempts}")
        try:
            checkm8.checkm8_a8_a9()
        except Exception as error:
            warn(f"failed: {error}")
        try:
            serial, pwned = wait_for_dfu(marker=marker)
        except RuntimeError as error:
            warn(error)
            pwned = False
        if not pwned and reset is not None and attempt < attempts:
            try:
                reset()
                serial, pwned = wait_for_dfu(marker=marker)
            except Exception as error:
                warn(f"reset failed: {error}")
    if pwned:
        return serial
    raise RuntimeError("checkm8 did not work, put the phone in DFU mode again and retry")


def flush_code_range(usbexec, address, length, gadgets=ROM_FLUSH):
    """Make new code visible to the instruction fetch."""
    dc_civac, dmb_sy, ic_iallu = gadgets
    for line in range(address & ~(CACHE_LINE - 1), address + length, CACHE_LINE):
        usbexec.call(dc_civac, line)
    usbexec.call(dmb_sy)
    usbexec.call(ic_iallu)


def stage_load(serial):
    """Start the debugger. Returns the open GupjeUSB."""
    image, symbols = build_debugger(TARGET / "socs" / "s8000", "rom", DEBUGGER, STORAGE, STORAGE)
    usbexec = RawUSBExec(serial)
    usbexec.write_memory(STORAGE, bytes(0x1000))
    usbexec.write_memory(DEBUGGER, image)
    assert usbexec.read_memory(DEBUGGER, len(image)) == image, "the debugger did not read back"
    flush_code_range(usbexec, DEBUGGER, len(image))
    usbexec.launch(symbols["start"])
    link = GupjeUSB(serial).open()
    if link.banner() != BANNER or link.ping() != PONG:
        link.close()
        raise RuntimeError("the debugger did not answer")
    log("Gupje is running")
    return link


def debugger(link):
    """The ghidra_assistant debugger on this link."""
    dbg = GA_arm64_debugger(0, DEBUGGER, STORAGE)
    dbg.read, dbg.write = link.read, link.write
    dbg.transmission_size = 0x40
    return dbg
