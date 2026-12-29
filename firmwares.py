"""Addresses per chip and per firmware, for continue_boot.py.

The method needs boot code that starts at EL3, so an A7, A8 or A9. From the A10 on there is no EL3.
To add a firmware, copy an entry and look up its addresses in the decrypted images. Each patch
names the instruction it replaces, so a wrong address stops the script before anything runs.
"""

SMC_HOOK = 0x4700       # SMC in EL1 (or EL3) code
SVC_HOOK = 0x4701       # SVC in EL0 code
FORWARD = 0x47FF        # SMC in a stage's EL1 vector slot, replaces `msr spsel, #0`
FORWARD_HALT = 0x47FE   # SMC in its halt slot

CHIPS = {
    0x8000: {
        "name": "s8000",                    # directory in socs/
        "serial": "CPID:8000 CPRV:20",
        "sram": (0x180000000, 0x180400000),
        "dram": (0x800000000, 0x880000000),
        "devices": (0x200000000, 0x240000000),
        "usb": 0x20C100000,
        "l2": {"sets": 4096, "ways": 12, "way_shift": 28},
        "rom_flush": (0x10000042C, 0x100000438, 0x100000408),   # dc civac; dmb sy; ic iallu
        # What the ROM sets before it starts the next stage.
        "fuse_lock": 0x2102BC004,
        "rom_lock": 0x2102D0010,
        # What the ROM uses: 16K pages, cacheable SRAM (attribute 1), nGnRE devices (attribute 0).
        "sctlr_el3": 0x30C5183D,
        "tcr_el3": 0x8081A51B,
        "mair_el3": 0xFF04,
    },
}

# name: (instruction in the boot code, ours)
PATCHES = {
    # Exceptions in the stage's EL1 vectors go to EL3.
    "vector_el1_sp0": ("msr spsel, #0", f"smc #{FORWARD}"),
    "vector_el0": ("msr spsel, #0", f"smc #{FORWARD}"),
    "vector_el1_spx": ("hint #0x45", f"smc #{FORWARD_HALT}"),
    # The USB PHY is our connection: do not reset it or power it down.
    "usb_tidy_up": ("stp x29, x30, [sp, #-16]!", "ret"),
    "usb_init": ("tbnz w8, #0, #0xa8", "b #0xa8"),
    "usb_init_9c": ("tbnz w8, #0, #0x9c", "b #0x9c"),                          # iOS 12
    "usb_init_8c": ("tbnz w8, #0, #0x8c", "b #0x8c"),                          # iOS 13.7
    "usb_shut_down": ("stp x20, x19, [sp, #-32]!", "ret"),
    "usb_cable_detect": ("b.ne #0x10", "nop"),
    # Charger detection switches D+ and D- to an ADC. Report type 3, "usb host", instead.
    "charger_type": ("mov w0, #0", "mov w19, #3; b #0xf8"),
    "charger_type_f4": ("mov w0, #0", "mov w19, #3; b #0xf4"),                 # iOS 12
    "charger_type_e4": ("tbz w0, #0, #0xc", "mov w20, #3; b #0xe4"),           # iOS 13.7
    # The phone is held in DFU. Boot from flash anyway.
    "is_dfu_forced": ("cset w0, ne", "mov w0, #0"),
    # At its handoff a stage clears TTBR0_EL3 and VBAR_EL3, which are ours. Its own SMC handler
    # clears TTBR1_EL1, but ours replaces that.
    "clear_ttbr0_el3": ("msr ttbr0_el3, x1", "msr ttbr1_el1, x1"),
    "clear_vbar_el3": ("msr vbar_el3, x1", "nop"),
    # All flash writes go through here: report the block count as written, write nothing.
    "flash_write": ("orr w5, wzr, #1", "mov w0, w4; ret"),
    "flash_write_movz": ("movz w5, #1", "mov w0, w4; ret"),                    # iOS 13.7, same instruction
    # Changes the memory controller, and the monitor in SRAM does not survive it.
    "sram_off": ("mov x8, #0x780", "ret"),
    # Whatever happens to the handoff SMC, the kernel does not start.
    "after_handoff_smc": ("mov x3, #0", "b ."),
}

# (board, iBoot version), as in the image itself. Hooks are (address, exception level, meaning).
# "tested": this entry ran on a phone.
FIRMWARES = {
    ("n71", "iBoot-5540.0.129"): {          # iPhone 6s
        "chip": 0x8000,
        "tested": True,
        "llb": {
            "base": 0x180380000,
            "vbar_el3": (0x1803803C8, 0x1803E8000),     # literal, its value
            "patches": {
                "vector_el1_sp0": 0x180380800,
                "vector_el1_spx": 0x180380A00,
                "vector_el0": 0x180380C00,
                "usb_tidy_up": 0x180382CC8,
                "usb_init": 0x180382D80,
                "usb_shut_down": 0x180382E64,
                "usb_cable_detect": 0x180382F30,
                "charger_type": 0x180399BDC,
                "is_dfu_forced": 0x18039A760,
                "clear_ttbr0_el3": 0x18039234C,
                "clear_vbar_el3": 0x180392354,
            },
            "hooks": [
                (0x180380060, 3, "crt0, after the LLB moved itself"),
                (0x18038177C, 3, "main"),
                (0x1803803D0, 1, "first instruction at EL1"),
                (0x1803803E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x18038178C, 0, "first instruction at EL0"),
                (0x1803817B0, 0, "main body"),
            ],
            "handoff": 0x1803E8818,         # return address of its SMC #0
        },
        "iboot": {
            "base": 0x870000000,
            "size": 0x626C0,
            "memory": (0x870000000, 0x870180000),       # image, data, stacks
            "staged": 0x87EC00000,          # where the LLB loads it
            "vbar_el3": (0x8700003C8, 0x87017C000),
            "patches": {
                "vector_el1_sp0": 0x870000800,
                "vector_el1_spx": 0x870000A00,
                "vector_el0": 0x870000C00,
                "usb_tidy_up": 0x870005B2C,
                "usb_init": 0x870005BE4,
                "usb_shut_down": 0x870005CC8,
                "usb_cable_detect": 0x870005D94,
                "charger_type": 0x87001B620,
                "is_dfu_forced": 0x87001D0F0,
                "clear_ttbr0_el3": 0x87001474C,
                "clear_vbar_el3": 0x870014754,
                "flash_write": 0x87000A53C,
                "sram_off": 0x870015754,
                "after_handoff_smc": 0x8700145F8,
            },
            "hooks": [
                (0x870000060, 3, "crt0, after iBoot moved itself"),
                (0x870002A28, 3, "main"),
                (0x8700003D0, 1, "first instruction at EL1"),
                (0x8700003E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x870002A38, 0, "first instruction at EL0"),
                (0x870002A48, 0, "main body"),
                (0x870002BB4, 0, "boot task"),
                (0x870003264, 0, "autoboot"),
                (0x87000347C, 0, "boot command chosen, function in x0"),
                (0x87000201C, 0, "boot file system mounted"),
                (0x870002048, 0, "Secure Enclave firmware loaded"),
                (0x8700020C4, 0, "device tree loaded"),
                (0x870002180, 0, "kernelcache loaded"),
                (0x870001980, 0, "prepare it: x0 = image, x1 = size"),
                (0x870018150, 0, "next stage: x1 = entry, x2 = argument"),
                (0x870018208, 1, "handoff routine in x0"),
            ],
            "next_stage": 0x870018150,      # every boot path ends here
            "handoff": 0x87017C7F8,         # return address of its SMC #0, in the copy that runs
        },
        # Offsets in Apple's kernel monitor, which iBoot starts at EL3.
        "kpp": {"entry": 0x2814, "eret": 0x2A24, "free": 0x3000},
    },
    ("n69u", "iBoot-5540.0.117.3"): {      # iPhone SE, first generation, iOS 13.0
        "chip": 0x8000,
        "tested": False,
        "llb": {
            "base": 0x180380000,
            "vbar_el3": (0x1803803C8, 0x1803E8000),
            "patches": {
                "vector_el1_sp0": 0x180380800,
                "vector_el1_spx": 0x180380A00,
                "vector_el0": 0x180380C00,
                "usb_tidy_up": 0x180382CC8,
                "usb_init": 0x180382D80,
                "usb_shut_down": 0x180382E64,
                "usb_cable_detect": 0x180382F30,
                "charger_type": 0x1803999F8,
                "is_dfu_forced": 0x18039A57C,
                "clear_ttbr0_el3": 0x1803921CC,
                "clear_vbar_el3": 0x1803921D4,
            },
            "hooks": [
                (0x180380060, 3, "crt0, after the LLB moved itself"),
                (0x18038177C, 3, "main"),
                (0x1803803D0, 1, "first instruction at EL1"),
                (0x1803803E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x18038178C, 0, "first instruction at EL0"),
                (0x1803817B0, 0, "main body"),
            ],
            "handoff": 0x1803E8818,
        },
        "iboot": {
            "base": 0x870000000,
            "size": 0x62680,
            "memory": (0x870000000, 0x870180000),
            "staged": 0x87EC00000,
            "vbar_el3": (0x8700003C8, 0x87017C000),
            "patches": {
                "vector_el1_sp0": 0x870000800,
                "vector_el1_spx": 0x870000A00,
                "vector_el0": 0x870000C00,
                "usb_tidy_up": 0x870005B00,
                "usb_init": 0x870005BB8,
                "usb_shut_down": 0x870005C9C,
                "usb_cable_detect": 0x870005D68,
                "charger_type": 0x87001B290,
                "is_dfu_forced": 0x87001CD60,
                "clear_ttbr0_el3": 0x87001464C,
                "clear_vbar_el3": 0x870014654,
                "flash_write": 0x87000A498,
                "sram_off": 0x870015654,
                "after_handoff_smc": 0x8700144F8,
            },
            "hooks": [
                (0x870000060, 3, "crt0, after iBoot moved itself"),
                (0x870002A28, 3, "main"),
                (0x8700003D0, 1, "first instruction at EL1"),
                (0x8700003E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x870002A38, 0, "first instruction at EL0"),
                (0x870002A48, 0, "main body"),
                (0x870002BB4, 0, "boot task"),
                (0x870003264, 0, "autoboot"),
                (0x87000347C, 0, "boot command chosen, function in x0"),
                (0x87000201C, 0, "boot file system mounted"),
                (0x870002048, 0, "Secure Enclave firmware loaded"),
                (0x8700020C4, 0, "device tree loaded"),
                (0x870002180, 0, "kernelcache loaded"),
                (0x870001980, 0, "prepare it: x0 = image, x1 = size"),
                (0x870018050, 0, "next stage: x1 = entry, x2 = argument"),
                (0x870018108, 1, "handoff routine in x0"),
            ],
            "next_stage": 0x870018050,
            "handoff": 0x87017C7F8,
        },
    },
    ("n71", "iBoot-5540.140.12"): {      # iPhone 6s, iOS 13.7
        "chip": 0x8000,
        "tested": False,
        "llb": {
            "base": 0x180380000,
            "vbar_el3": (0x1803803C8, 0x1803E8000),
            "patches": {
                "vector_el1_sp0": 0x180380800,
                "vector_el1_spx": 0x180380A00,
                "vector_el0": 0x180380C00,
                "usb_tidy_up": 0x180382BD0,
                "usb_init_8c": 0x180382C74,
                "usb_shut_down": 0x180382D3C,
                "usb_cable_detect": 0x180382DFC,
                "charger_type_e4": 0x18039868C,
                "is_dfu_forced": 0x1803991D4,
                "clear_ttbr0_el3": 0x18039154C,
                "clear_vbar_el3": 0x180391554,
            },
            "hooks": [
                (0x180380060, 3, "crt0, after the LLB moved itself"),
                (0x180381770, 3, "main"),
                (0x1803803D0, 1, "first instruction at EL1"),
                (0x1803803E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x180381780, 0, "first instruction at EL0"),
                (0x1803817A4, 0, "main body"),
            ],
            "handoff": 0x1803E8818,
        },
        "iboot": {
            "base": 0x870000000,
            "size": 0x5E6C0,
            "memory": (0x870000000, 0x870180000),
            "staged": 0x87EC00000,
            "vbar_el3": (0x8700003C8, 0x87017C000),
            "patches": {
                "vector_el1_sp0": 0x870000800,
                "vector_el1_spx": 0x870000A00,
                "vector_el0": 0x870000C00,
                "usb_tidy_up": 0x870005A68,
                "usb_init_8c": 0x870005B0C,
                "usb_shut_down": 0x870005BD4,
                "usb_cable_detect": 0x870005C94,
                "charger_type_e4": 0x87001A1F8,
                "is_dfu_forced": 0x87001BBB0,
                "clear_ttbr0_el3": 0x87001384C,
                "clear_vbar_el3": 0x870013854,
                "flash_write_movz": 0x870009FE4,
                "sram_off": 0x870014744,
                "after_handoff_smc": 0x8700136F8,
            },
            "hooks": [
                (0x870000060, 3, "crt0, after iBoot moved itself"),
                (0x8700029CC, 3, "main"),
                (0x8700003D0, 1, "first instruction at EL1"),
                (0x8700003E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x8700029DC, 0, "first instruction at EL0"),
                (0x8700029EC, 0, "main body"),
                (0x870002B38, 0, "boot task"),
                (0x870003110, 0, "autoboot"),
                (0x870003304, 0, "boot command chosen, function in x0"),
                (0x870001F8C, 0, "Secure Enclave firmware loaded"),
                (0x870001FF0, 0, "device tree loaded"),
                (0x870002174, 0, "kernelcache loaded"),
                (0x870001918, 0, "prepare it: x0 = image, x1 = size"),
                (0x870016EE8, 0, "next stage: x1 = entry, x2 = argument"),
                (0x870016FA0, 1, "handoff routine in x0"),
            ],
            "next_stage": 0x870016EE8,
            "handoff": 0x87017C7F8,
        },
    },
    ("n71", "iBoot-4513.270.14"): {      # iPhone 6s, iOS 12.4
        "chip": 0x8000,
        "tested": False,
        "llb": {
            "base": 0x180380000,
            "vbar_el3": (0x1803803C8, 0x1803E8000),
            "patches": {
                "vector_el1_sp0": 0x180380800,
                "vector_el1_spx": 0x180380A00,
                "vector_el0": 0x180380C00,
                "usb_tidy_up": 0x180383758,
                "usb_init_9c": 0x180383548,
                "usb_shut_down": 0x180383620,
                "usb_cable_detect": 0x1803836E0,
                "charger_type_f4": 0x18039A464,
                "is_dfu_forced": 0x18039AE34,
                "clear_ttbr0_el3": 0x1803925AC,
                "clear_vbar_el3": 0x1803925B4,
            },
            "hooks": [
                (0x180380060, 3, "crt0, after the LLB moved itself"),
                (0x1803820BC, 3, "main"),
                (0x1803803D0, 1, "first instruction at EL1"),
                (0x1803803E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x1803820CC, 0, "first instruction at EL0"),
                (0x1803820EC, 0, "main body"),
            ],
            "handoff": 0x1803E87F8,
        },
        "iboot": {
            "base": 0x870000000,
            "size": 0x5DC40,
            "memory": (0x870000000, 0x870180000),
            "staged": 0x87EC00000,
            "vbar_el3": (0x8700003C8, 0x87017C000),
            "patches": {
                "vector_el1_sp0": 0x870000800,
                "vector_el1_spx": 0x870000A00,
                "vector_el0": 0x870000C00,
                "usb_tidy_up": 0x870006138,
                "usb_init_9c": 0x870005F24,
                "usb_shut_down": 0x870005FFC,
                "usb_cable_detect": 0x8700060BC,
                "charger_type_f4": 0x87001B830,
                "is_dfu_forced": 0x87001D210,
                "clear_ttbr0_el3": 0x8700143AC,
                "clear_vbar_el3": 0x8700143B4,
                "flash_write": 0x87000A9E8,
                "sram_off": 0x870015334,
                "after_handoff_smc": 0x870014278,
            },
            "hooks": [
                (0x870000060, 3, "crt0, after iBoot moved itself"),
                (0x87000311C, 3, "main"),
                (0x8700003D0, 1, "first instruction at EL1"),
                (0x8700003E4, 1, "interrupts and CPU set up, EL1 MMU still off"),
                (0x87000312C, 0, "first instruction at EL0"),
                (0x87000313C, 0, "main body"),
                (0x8700032B0, 0, "boot task"),
                (0x870003864, 0, "autoboot"),
                (0x870002880, 0, "boot file system mounted"),
                (0x8700028FC, 0, "device tree loaded"),
                (0x8700029A4, 0, "kernelcache loaded"),
                (0x87000225C, 0, "prepare it: x0 = image, x1 = size"),
                (0x870017D9C, 0, "next stage: x1 = entry, x2 = argument"),
                (0x870017E50, 1, "handoff routine in x0"),
            ],
            "next_stage": 0x870017D9C,
            "handoff": 0x87017C7F8,
        },
    },
}

# The same code at the same addresses. "kpp" is left out: it is part of the kernelcache.
_IOS13 = {k: v for k, v in FIRMWARES["n71", "iBoot-5540.0.129"].items() if k != "kpp"}
_IOS13["tested"] = False
FIRMWARES["n71", "iBoot-5540.0.117.3"] = _IOS13         # iPhone 6s, iOS 13.0
FIRMWARES["n66", "iBoot-5540.0.117.3"] = {              # iPhone 6s Plus, iOS 13.0
    **_IOS13, "llb": {**_IOS13["llb"], "patches": {**_IOS13["llb"]["patches"],
                                                   "charger_type": 0x180399BE0,
                                                   "is_dfu_forced": 0x18039A764}}}


def identify(image):
    """(board, version) of a decrypted LLB or iBoot."""
    def text(offset):
        return image[offset:offset + 0x40].split(b"\0")[0].decode("ascii", "replace")
    banner = text(0x200)
    if " for " not in banner:
        raise ValueError("not a decrypted LLB or iBoot")
    return banner.split(" for ")[1].split(",")[0], text(0x280)


def find(image):
    """The firmware entry for a decrypted image, with its chip."""
    key = identify(image)
    if key not in FIRMWARES:
        known = ", ".join(" ".join(k) for k in FIRMWARES)
        raise KeyError(f"no addresses for {' '.join(key)}, firmwares.py has: {known}")
    firmware = FIRMWARES[key]
    return {**firmware, "name": " ".join(key), "chip": CHIPS[firmware["chip"]]}
