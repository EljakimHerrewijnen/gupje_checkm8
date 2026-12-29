"""Boot an iPhone from its ROM to the iOS kernel with Gupje resident at EL3.

    python3 continue_boot.py                   walk the LLB and iBoot, stop before the kernel
    python3 continue_boot.py ADDRESS:EL ..     walk these hooks instead
    python3 continue_boot.py --kernel          also run KPP, stop at the kernel's first instruction
    python3 continue_boot.py --images DIR ..   llb.dec and iboot.dec for another firmware

The phone must be in DFU mode. firmwares.py has the addresses for each chip and firmware.

A hook is one replaced instruction in the boot code:

   EL0  LLB main body        EL1  LLB kernel              EL3  monitor (this file)
   ------------------        -----------------------      ----------------------------

                             <insn> -> SMC #0x4700 -----> vector
                                                            |
   <insn> -> SVC #0x4701 --> LLB vector slot                |
                             <insn> -> SMC #0x47FF -----> vector
                                                            |
                                       LLB's own SVC? ------+----> replay the slot's insn,
                                       (not a hook)         |      ERET into the LLB handler
                                                            v
                                                          save x0-x30, SPs, sysregs
                                                          own MMU on, flush L1 and L2
                                                          debugger_main() <==USB==> host
                                                            |
                                                            |  host puts <insn> back,
                                                            |  sets PC to the hook address,
                                                            |  plants the next hook
                                                            v
   <insn> runs  <----------- <insn> runs  <-------------- resume: flush, MMU off, load it all, ERET

The LLB and iBoot hand over with their own SMC #0, so that stops here as well.
EL3 code can be hooked with SMC too, but not between `msr elr_el3/spsr_el3` and
`eret`: the trap overwrites both registers.

   0x180200000  vectors, entry, resume     0x180210000  saved registers (Gupje storage)
   0x180202000  debugger.c                 0x180211000  why we stopped (INFO)
   0x180220000  EL3 page tables            0x180218000  stack, grows down
   0x180280000  staged LLB
"""
import argparse
import struct
import sys
import time
from collections import namedtuple
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "host")]

import firmwares
from firmwares import FORWARD, FORWARD_HALT, SMC_HOOK, SVC_HOOK
from gupje_source import build_debugger
from ghidra_assistant.utils.archs.arm64.asm_arm64 import ShellcodeCrafterARM64
from ghidra_assistant.utils.debugger.debugger_archs.ga_arm64 import GA_arm64_debugger

IMAGES = Path("images")                     # decrypted llb.dec and iboot.dec

# Our own layout, in SRAM that the boot stages leave alone.
MONITOR = 0x180200000
DEBUGGER = 0x180202000
STORAGE = 0x180210000
INFO = 0x180211000
STACK = 0x180218000
PAGE_TABLES = 0x180220000
STAGED_LLB = 0x180280000
FLUSH_STUB = 0x1801F8000

# Offsets in the Gupje storage.
X0, X1, X30, SP = 0, 8, 240, 248
ELR_EL3, SP_EL1, SPSR_EL3, NZCV = 352, 384, 400, 0x1C8
# Offsets in INFO.
VECTOR, ESR_EL3, ESR_EL1, FAR_EL1, FAR_EL3, SP_EL3, PARKED = range(0, 56, 8)
FAULT_COUNT, FAULT_ESR, FAULT_ELR, FAULT_FAR = range(64, 96, 8)
INFO_SIZE = 96
FLUSH_RANGES = INFO + INFO_SIZE             # (start, end) pairs that the host adds to SRAM
FLUSH_RANGE_COUNT = 4

NORMAL_MEMORY = 0x625                       # descriptor bits: cacheable, accessed, valid block
DEVICE_MEMORY = 0x60000000000421
EL3_MASKED = 0x3CD                          # SPSR: EL3, interrupts masked

crafter = ShellcodeCrafterARM64(None, None)
asm = crafter.assemble


# ---------------------------------------------------------------------------
# Device side
# ---------------------------------------------------------------------------

def build_page_tables(chip):
    """Identity map of SRAM and the device registers for EL3."""
    level2, level3, level1 = PAGE_TABLES, PAGE_TABLES + 0x4000, PAGE_TABLES + 0x8000
    sram, sram_end = chip["sram"]
    l2, l3 = [0] * 2048, [0] * 2048
    l2[sram >> 25] = level3 | 3
    for block in range(*chip["devices"], 1 << 25):
        l2[block >> 25] = block | DEVICE_MEMORY
    for page in range(sram, sram_end, 1 << 14):
        l3[(page >> 14) & 0x7FF] = page | NORMAL_MEMORY | 2
    return struct.pack("<4098Q", *l2, *l3, level2 | 3, 0), level1


def flush_caches(chip):
    """`dc civac` stops at L1 on this SoC: L2 is flushed by set and way, as the LLB does. Without it,
    code that runs with its MMU off does not see our writes and we do not see its writes."""
    l2 = chip["l2"]
    return f"""
        dsb  sy
        ldr  x3, ={chip["sram"][0]}
        ldr  x4, ={chip["sram"][1]}
        ldr  x5, ={FLUSH_RANGES}
        mov  x6, #{FLUSH_RANGE_COUNT + 1}
    flush_l1:
        cmp  x3, x4
        b.hs flush_l1_next
        dc   civac, x3
        add  x3, x3, #64
        b    flush_l1
    flush_l1_next:
        ldp  x3, x4, [x5], #16
        subs x6, x6, #1
        b.ne flush_l1
        dsb  sy
        mov  x3, #2                         // level 2
        mov  x5, #{l2["ways"]}
        mov  x6, #{1 << l2["way_shift"]}
    flush_l2_way:
        mov  x4, #{l2["sets"]}
    flush_l2_set:
        dc   cisw, x3
        add  x3, x3, #64
        subs x4, x4, #1
        b.ne flush_l2_set
        sub  x3, x3, #{l2["sets"] * 64}
        add  x3, x3, x6
        subs x5, x5, #1
        b.ne flush_l2_way
        dsb  sy
        ic   iallu
        dsb  sy
        isb
    """


def vector_slot(index):
    return f"""
    .balign 0x80
        msr  tpidr_el3, x0
        ldr  x0, ={INFO}
        ldr  x0, [x0, #{PARKED}]
        cbnz x0, debugger_fault
        ldr  x0, ={STORAGE}
        str  x1, [x0, #{X1}]
        mov  x1, #{index}
        b    entry
    """


def build_monitor(symbols, level1_table, chip):
    """Vector table at MONITOR, followed by entry. Resume is a separate block."""
    flush = flush_caches(chip)
    x2_to_x30 = [(n, n + 1) for n in range(2, 30, 2)]
    save_rest = "\n".join(f"stp x{a}, x{b}, [x0, #{a * 8}]" for a, b in x2_to_x30[2:])
    load_rest = "\n".join(f"ldp x{a}, x{b}, [x0, #{a * 8}]" for a, b in x2_to_x30)

    vectors_and_entry = "".join(vector_slot(i) for i in range(16)) + f"""
    .balign 0x80
    entry:                                  // x0 = storage, x1 = vector index
        stp  x2, x3, [x0, #16]
        stp  x4, x5, [x0, #32]
        mrs  x2, tpidr_el3
        str  x2, [x0, #{X0}]

        mrs  x2, esr_el3
        and  x3, x2, #0xffff
        lsr  x4, x2, #26
        cmp  x4, #0x17                      // SMC
        b.ne stop
        mov  x4, #{FORWARD_HALT}
        cmp  x3, x4
        b.eq from_llb_vector
        mov  x4, #{FORWARD}
        cmp  x3, x4
        b.ne stop

        mrs  x3, esr_el1
        lsr  x4, x3, #26
        cmp  x4, #0x15                      // SVC
        b.ne from_llb_vector
        and  x3, x3, #0xffff
        mov  x4, #{SVC_HOOK}
        cmp  x3, x4
        b.eq from_llb_vector

        mrs  x2, spsr_el3                   // the LLB's own SVC: replay `msr spsel, #0`
        bic  x2, x2, #1
        msr  spsr_el3, x2
        ldp  x2, x3, [x0, #16]
        ldp  x4, x5, [x0, #32]
        ldp  x0, x1, [x0, #{X0}]
        eret

    from_llb_vector:                        // report where the LLB was, not its vector
        mrs  x3, elr_el1
        msr  elr_el3, x3
        mrs  x3, spsr_el1
        msr  spsr_el3, x3

    stop:                                   // the LLB runs with the EL3 MMU off, we do not
        ldr  x3, ={chip["sctlr_el3"]}
        msr  sctlr_el3, x3
        isb
        {save_rest}
        str  x30, [x0, #{X30}]

        ldr  x19, ={INFO}
        stp  x1, x2, [x19, #{VECTOR}]
        mrs  x3, esr_el1
        mrs  x4, far_el1
        stp  x3, x4, [x19, #{ESR_EL1}]
        mrs  x3, far_el3
        mov  x4, sp
        stp  x3, x4, [x19, #{FAR_EL3}]

        mrs  x5, sp_el1
        mrs  x6, sp_el0
        stp  x5, x6, [x0, #{SP_EL1}]
        mrs  x7, spsr_el3
        and  x8, x7, #0xf0000000
        str  x8, [x0, #{NZCV}]
        tst  x7, #8                         // sp = SP_EL3, SP_EL1 or SP_EL0
        csel x4, x4, x5, ne
        tst  x7, #1
        csel x4, x4, x6, ne
        str  x4, [x0, #{SP}]

        {flush}
        mov  x3, #1
        str  x3, [x19, #{PARKED}]
        ldr  x3, ={STACK}
        mov  sp, x3
        mov  x29, #0
        ldr  x3, ={symbols["dump_special_regs"]}
        blr  x3

    serve:                                  // take EP0, unless it is still set up as we left it
        ldr  x0, ={chip["usb"]}
        ldr  w1, [x0, #0x81c]               // DAINTMSK
        mov  w2, #0x10001
        cmp  w1, w2
        ldr  w1, [x0, #0x008]               // GAHBCFG bit 0: interrupts on, so not ours
        b.ne take_ep0
        tbz  w1, #0, command_loop
    take_ep0:
        and  w1, w1, #0xfffffffe
        str  w1, [x0, #0x008]
        mov  w1, #0xffffffff
        str  w1, [x0, #0x014]               // GINTSTS
        mov  w1, #0xd
        str  w1, [x0, #0x810]               // DIEPMSK
        str  w1, [x0, #0x814]               // DOEPMSK
        mov  w1, #0x10001
        str  w1, [x0, #0x81c]               // DAINTMSK
        ldr  w1, =0x20080040
        str  w1, [x0, #0xb10]               // DOEPTSIZ0: 1 SETUP, 1 packet, 64 bytes
        ldr  w1, ={symbols["g_setup"] & 0xFFFFFFFF}
        str  w1, [x0, #0xb14]               // DOEPDMA0
        dsb  sy
        ldr  w1, [x0, #0xb00]
        ldr  w2, =0x84008000
        orr  w1, w1, w2
        str  w1, [x0, #0xb00]               // DOEPCTL0: enable, clear NAK
        dsb  sy
    command_loop:
        ldr  x3, ={symbols["debugger_main"]}
        br   x3

    debugger_fault:                         // a debugger command faulted: keep the LLB's state
        ldr  x0, ={INFO}
        ldr  x1, [x0, #{FAULT_COUNT}]
        add  x1, x1, #1
        mrs  x2, esr_el3
        stp  x1, x2, [x0, #{FAULT_COUNT}]
        mrs  x1, elr_el3
        mrs  x2, far_el3
        stp  x1, x2, [x0, #{FAULT_ELR}]
        ldr  x1, ={STACK}
        mov  sp, x1
        b    serve
    """

    resume = f"""
        ldr  x0, ={STORAGE}
        ldr  x1, ={INFO}
        str  xzr, [x1, #{PARKED}]
        {flush}
        msr  sctlr_el3, xzr
        isb

        ldr  x2, [x0, #{ELR_EL3}]
        msr  elr_el3, x2
        ldr  x2, [x0, #{SPSR_EL3}]
        msr  spsr_el3, x2
        ldp  x3, x4, [x0, #{SP_EL1}]
        msr  sp_el1, x3
        msr  sp_el0, x4
        ldr  x3, [x1, #{SP_EL3}]
        mov  sp, x3

        ldr  x30, [x0, #{X30}]
        {load_rest}
        ldp  x0, x1, [x0, #{X0}]
        eret
    """

    # The same steps as the ROM's own handoff (0x100009000 and the calls before it): fuse lock,
    # caches flushed, EL3 MMU off, ROM lock, registers zero. The locks last until reset, and
    # the LLB panics without them. Only VBAR, MAIR, TCR and TTBR0 are ours.
    zero_registers = "\n".join(f"mov x{n}, #0" for n in range(30))
    launch = f"""
        msr  daifset, #0xf
        ldr  x9, ={MONITOR}
        msr  vbar_el3, x9
        ldr  x9, ={chip["fuse_lock"]}
        ldr  w10, [x9]
        orr  w10, w10, #0x80000000
        str  w10, [x9]
        {flush}
        msr  sctlr_el3, xzr
        isb
        ldr  x9, ={chip["rom_lock"]}
        ldr  w10, [x9]
        orr  w10, w10, #1
        str  w10, [x9]
        str  wzr, [x9, #4]
        ldr  x9, ={chip["mair_el3"]}
        msr  mair_el3, x9
        ldr  x9, ={chip["tcr_el3"]}
        msr  tcr_el3, x9
        ldr  x9, ={level1_table}
        msr  ttbr0_el3, x9
        dsb  sy
        isb
        tlbi alle3
        dsb  sy
        isb
        {zero_registers}
        ldr  x30, ={STAGED_LLB}
        ret
    """

    image, entry_points = b"", {}
    for name, source in (("vectors", vectors_and_entry), ("resume", resume), ("launch", launch)):
        image += b"\0" * (-len(image) % 16)
        entry_points[name] = MONITOR + len(image)
        image += asm(source, entry_points[name])
    assert MONITOR + len(image) <= DEBUGGER, "monitor overlaps debugger.c"
    return image, entry_points


def build_kpp_exit(address, level1_table, chip):
    """Replaces KPP's last ERET, into the kernel. KPP has its own MMU setup and vectors by then:
    put ours back first. All registers are zero there, except x0 = boot arguments."""
    return asm(f"""
        ldr  x1, ={address + 8:#x}          // KPP runs from an alias: go to the physical address
        br   x1
        dsb  sy
        msr  sctlr_el3, xzr
        isb
        ldr  x1, ={MONITOR}
        msr  vbar_el3, x1
        ldr  x1, ={chip["mair_el3"]}
        msr  mair_el3, x1
        ldr  x1, ={chip["tcr_el3"]}
        msr  tcr_el3, x1
        ldr  x1, ={level1_table}
        msr  ttbr0_el3, x1
        mrs  x1, scr_el3
        bic  x1, x1, #0x200                 // SIF: no EL3 code from memory mapped as non-secure
        msr  scr_el3, x1
        dsb  sy
        isb
        tlbi alle3
        ic   iallu
        dsb  sy
        isb
        mrs  x1, elr_el3                    // without the hook the kernel would run: hang instead
        ldr  w1, [x1]
        ldr  w2, ={int.from_bytes(hook_instruction(1), "little"):#x}
    no_hook:
        cmp  w1, w2
        b.ne no_hook
        mov  x1, xzr
        mov  x2, xzr
        eret
    """, address)


class Image:
    """A boot stage (LLB or iBoot) with our changes in it."""

    def __init__(self, data, stage):
        self.data = bytearray(data)
        self.base = stage["base"]
        self.changed = {}       # offset -> new bytes
        self.originals = {}
        address, value = stage["vbar_el3"]
        self.patch(address, struct.pack("<Q", MONITOR), struct.pack("<Q", value))
        for name, address in stage["patches"].items():
            theirs, ours = firmwares.PATCHES[name]
            self.patch(address, asm(ours), asm(theirs))

    def patch(self, address, new, expect):
        offset = address - self.base
        assert self.data[offset:offset + len(expect)] == expect, f"unexpected bytes at {address:#x}"
        self.data[offset:offset + len(new)] = new
        self.changed[offset] = new

    def hook_first_instruction(self):
        """Stop before the LLB runs at all. It still runs from the staged address then."""
        self.originals[STAGED_LLB] = bytes(self.data[:4])
        self.data[:4] = hook_instruction(3)


def hook_instruction(el):
    return asm(f"svc #{SVC_HOOK}" if el == 0 else f"smc #{SMC_HOOK}")


# ---------------------------------------------------------------------------
# Host side
# ---------------------------------------------------------------------------

Stop = namedtuple("Stop", "kind pc el regs info")


class Monitor:
    """Talks to the parked debugger. `link` has read(n), write(data), wait_banner(timeout)."""

    def __init__(self, link, firmware, originals, entry_points):
        self.link = link
        self.firmware = firmware
        self.chip = firmware["chip"]
        self.handoffs = {firmware["llb"]["handoff"]: "iboot handoff",
                         firmware["iboot"]["handoff"]: "kernel handoff"}
        self.originals = originals
        self.resume_address = entry_points["resume"]
        self.iboot = None                       # its Image, once we are in it
        self.kernel = None                      # (entry, boot arguments), once known
        self.moving = (firmware["llb"]["base"], STAGED_LLB)    # (link address, where it is now)
        self.dbg = GA_arm64_debugger(MONITOR, DEBUGGER, STORAGE)
        self.dbg.read, self.dbg.write = link.read, link.write
        self.dbg.transmission_size = 0x40

    def wait(self, timeout=15):
        """Wait for a stop. A hook we planted is removed and its PC rewound."""
        self.link.wait_banner(timeout)
        # 0x1F0 and INFO_SIZE are not multiples of the packet size, which would cost a timeout.
        saved = struct.unpack("<62Q", self.dbg.memdump_region(STORAGE, 0x1F0))
        info = struct.unpack(f"<{INFO_SIZE // 8}Q", self.dbg.memdump_region(INFO, INFO_SIZE))
        pc, spsr = saved[ELR_EL3 // 8], saved[SPSR_EL3 // 8]
        esr = info[ESR_EL3 // 8]
        if esr & 0xFFFF in (FORWARD, FORWARD_HALT) and esr >> 26 == 0x17:
            esr = info[ESR_EL1 // 8]

        kind = f"exception {esr:#x}"
        if (esr >> 26, esr & 0xFFFF) in ((0x17, SMC_HOOK), (0x15, SVC_HOOK)):
            pc -= 4
            kind = "hook"
            self.dbg.memwrite_region(pc, self.originals.pop(pc))
            self.set_pc(pc)
        elif (esr >> 26, esr & 0xFFFF) == (0x17, 0) and pc in self.handoffs:
            kind = self.handoffs[pc]
        if self.moving and self.moving[0] <= pc < self.moving[0] + 0x100000:
            self.moving = None
        return Stop(kind, pc, (spsr >> 2) & 3, saved, info)

    def set_pc(self, pc):
        self.dbg.memwrite_region(STORAGE + ELR_EL3, struct.pack("<Q", pc))

    def hook(self, address, el):
        # Until a stage has copied itself, plant in the staged image: the hook is copied along.
        plant = address
        if self.moving and self.moving[0] <= address < self.moving[0] + 0x100000:
            plant = address - self.moving[0] + self.moving[1]
        if address in self.originals:
            return
        self.originals[address] = self.dbg.memdump_region(plant, 4)
        self.dbg.memwrite_region(plant, hook_instruction(el))

    def map_dram(self):
        """Only once the LLB has set up DRAM: speculative reads must not reach it earlier."""
        dram, dram_end = self.chip["dram"]
        blocks = range(dram, dram_end, 1 << 25)
        self.dbg.memwrite_region(PAGE_TABLES + (dram >> 25) * 8,
                                 struct.pack(f"<{len(blocks)}Q", *(b | NORMAL_MEMORY for b in blocks)))

    def enter_iboot(self, stop, timeout=15):
        """From the handoff stop to iBoot's first instruction. The LLB continues at EL3."""
        iboot = self.firmware["iboot"]
        staged = iboot["staged"]
        assert (stop.kind, stop.regs[27]) == ("iboot handoff", staged), stop.kind
        self.map_dram()
        self.dbg.memwrite_region(FLUSH_RANGES, struct.pack(
            "<4Q", *iboot["memory"], staged, staged + iboot["size"]))
        dump, self.iboot = iboot_image(self.firmware)
        for offset, new in self.iboot.changed.items():
            found = self.dbg.memdump_region(staged + offset, len(new))
            assert found == dump[offset:offset + len(new)], f"another iBoot: differs at {offset:#x}"
            self.dbg.memwrite_region(staged + offset, new)
        self.moving = (iboot["base"], staged)
        self.hook(iboot["next_stage"], 0)       # always stop before the kernel, whatever is hooked
        self.dbg.memwrite_region(STORAGE + SPSR_EL3, struct.pack("<Q", EL3_MASKED))
        return self.run_to(staged, 3, timeout)

    def catch_kernel(self, stop):
        """At iBoot's jump routine, before iBoot locks KPP's memory. Returns the kernel's entry."""
        kpp = self.firmware["kpp"]
        assert stop.pc == self.firmware["iboot"]["next_stage"], hex(stop.pc)
        entry, argument = stop.regs[1:3]
        base, size, boot_args, kernel = struct.unpack(
            "<4Q", self.dbg.memdump_region(argument + 0x10, 0x20))
        assert entry == base + kpp["entry"], f"another next stage: {entry:#x}, base {base:#x}"
        assert self.dbg.memdump_region(base + kpp["eret"], 4) == crafter.eret_ins
        kpp_exit = build_kpp_exit(base + kpp["free"], build_page_tables(self.chip)[1], self.chip)
        assert not any(self.dbg.memdump_region(base + kpp["free"], len(kpp_exit)))
        self.dbg.memwrite_region(base + kpp["free"], kpp_exit)
        self.dbg.memwrite_region(base + kpp["eret"], crafter.branch_patch(base + kpp["eret"], base + kpp["free"]))
        page = kernel & ~0x3FFF
        self.dbg.memwrite_region(FLUSH_RANGES + 32, struct.pack("<4Q", page, page + 0x4000, base, base + size))
        self.hook(kernel, 1)
        self.kernel = kernel, boot_args
        return self.kernel

    def enter_kernel(self, stop, timeout=30):
        """From iBoot's handoff through KPP to the kernel's first instruction."""
        assert stop.kind == "kernel handoff", stop.kind
        self.dbg.memwrite_region(FLUSH_RANGES + 48, bytes(16))      # KPP's memory is locked now
        self.dbg.memwrite_region(self.firmware["iboot"]["handoff"],
                                 asm(firmwares.PATCHES["after_handoff_smc"][0]))
        self.dbg.memwrite_region(STORAGE + SPSR_EL3, struct.pack("<Q", EL3_MASKED))
        self.resume()
        return self.wait(timeout)

    def resume(self):
        self.dbg.jump_to(self.resume_address)

    def run_to(self, address, el, timeout=15):
        self.hook(address, el)
        self.resume()
        return self.wait(timeout)


def show(stop, meaning=""):
    print(f"[{stop.kind}] pc={stop.pc:#x} EL{stop.el} sp={stop.regs[SP // 8]:#x} "
          f"spsr={stop.regs[SPSR_EL3 // 8]:#x}  {meaning}".rstrip())
    if stop.kind.startswith("exception"):
        print(f"    far_el1={stop.info[FAR_EL1 // 8]:#x} far_el3={stop.info[FAR_EL3 // 8]:#x} "
              f"vector={stop.info[VECTOR // 8]}")
    for i in range(0, 31, 4):
        print("    " + "  ".join(f"x{n:<2}={stop.regs[n]:#018x}" for n in range(i, min(i + 4, 31))))


def load_firmware(images=IMAGES):
    """The entry in firmwares.py that belongs to the images in this directory."""
    images = Path(images)
    return {**firmwares.find((images / "llb.dec").read_bytes()), "images": images}


def iboot_image(firmware):
    """(original bytes, patched Image) of iBoot."""
    data = (firmware["images"] / "iboot.dec").read_bytes()[:firmware["iboot"]["size"]]
    return data, Image(data, firmware["iboot"])


def prepare(firmware, device_dir=None, name="el3"):
    """Returns ([(address, bytes)] to upload, Image, entry points)."""
    chip = firmware["chip"]
    debugger, symbols = build_debugger(
        device_dir or HERE / "socs" / chip["name"], name, DEBUGGER, STORAGE, STACK)
    page_tables, level1_table = build_page_tables(chip)
    monitor, entry_points = build_monitor(symbols, level1_table, chip)
    image = Image((firmware["images"] / "llb.dec").read_bytes(), firmware["llb"])
    image.hook_first_instruction()
    iboot_image(firmware)       # so a wrong address shows before we touch the phone
    regions = [(MONITOR, monitor), (DEBUGGER, debugger), (PAGE_TABLES, page_tables),
               (STORAGE, bytes(0x1000)), (INFO, bytes(INFO_SIZE + 16 * FLUSH_RANGE_COUNT))]
    return regions, image, entry_points


class UsbLink:
    def __init__(self, serial):
        from gupje_usb import BANNER, GupjeUSB
        self.banner = BANNER
        self.usb = GupjeUSB(serial)
        self.read, self.write = self.usb.read, self.usb.write

    def wait_banner(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if self.usb.open().banner() == self.banner:
                    return
            except Exception:
                self.usb.close()
            time.sleep(0.3)
        raise TimeoutError("the debugger did not answer")


def launch(serial, firmware):
    """Upload everything to a pwned device and start the LLB."""
    import gupje_s8000
    from gupje_usb import RawUSBExec
    regions, image, entry_points = prepare(firmware)
    usb = RawUSBExec(serial)
    flush = asm("""                             // x0 = address, x1 = length
            add  x1, x0, x1
            bic  x0, x0, #0x3f
        line:
            dc   civac, x0
            add  x0, x0, #0x40
            cmp  x0, x1
            b.lo line
            dsb  sy
            ic   iallu
            dsb  sy
            isb
            mov  x0, #0
            ret
    """)
    usb.write_memory(FLUSH_STUB, flush)
    gupje_s8000.flush_code_range(usb, FLUSH_STUB, len(flush), firmware["chip"]["rom_flush"])
    for address, data in regions + [(STAGED_LLB, bytes(image.data))]:
        usb.write_memory(address, data)
        usb.call(FLUSH_STUB, address, len(data))
        assert usb.read_memory(address, len(data)) == data, f"readback mismatch at {address:#x}"
    usb.launch(entry_points["launch"], firmware["llb"]["base"], 0, 0, 0, 0)
    return Monitor(UsbLink(serial), firmware, image.originals, entry_points)


def pwned_serial(firmware):
    """Use the device if it is already in pwned DFU, otherwise run checkm8 on it."""
    import gupje_s8000
    wanted = firmware["chip"]["serial"]
    state = gupje_s8000.read_state()
    if state and wanted not in state[0]:
        sys.exit(f"{firmware['name']} is for {wanted}, this phone is {state[0].split(' ECID')[0]}")
    if state and state[1]:
        return state[0]
    try:
        from reset_board import reset           # optional: a board that can reset the phone
        reset()
    except ImportError:
        reset = None
    return gupje_s8000.stage_pwn(attempts=20 if reset else 1, reset=reset, marker=wanted)


def main():
    parser = argparse.ArgumentParser(description="Boot an iPhone with Gupje resident at EL3.")
    parser.add_argument("hooks", nargs="*", metavar="ADDRESS:EL")
    parser.add_argument("--kernel", action="store_true", help="go on to the kernel's first instruction")
    parser.add_argument("--images", default=IMAGES, help="directory with llb.dec and iboot.dec")
    parser.add_argument("--untested", action="store_true", help="allow an entry that never ran on a phone")
    args = parser.parse_args()
    if args.hooks and args.kernel:
        parser.error("--kernel walks its own hooks")

    missing = [name for name in ("llb.dec", "iboot.dec") if not (Path(args.images) / name).exists()]
    if missing:
        sys.exit(f"{' and '.join(missing)} not found in {args.images}, see the README")
    firmware = load_firmware(args.images)
    print("firmware", firmware["name"])
    if not firmware["tested"] and not args.untested:
        sys.exit("this entry never ran on a phone, --untested runs it anyway")
    if args.kernel and "kpp" not in firmware:
        sys.exit("--kernel needs the kernel monitor's offsets, this entry has none")
    iboot = firmware["iboot"]
    in_llb, in_iboot = firmware["llb"]["hooks"], iboot["hooks"]
    if args.hooks:
        hooks = [(int(a, 16), int(el), "") for a, el in (arg.split(":") for arg in args.hooks)]
        in_llb = [h for h in hooks if h[0] < iboot["base"]]
        in_iboot = [h for h in hooks if h[0] >= iboot["base"]]

    monitor = launch(pwned_serial(firmware), firmware)
    show(monitor.wait(), "first instruction of the LLB")

    def walk(hooks):
        for address, el, meaning in hooks:
            stop = monitor.run_to(address, el)
            show(stop, meaning)
            if stop.kind != "hook":
                sys.exit("stopped somewhere else")
            if args.kernel and address == iboot["next_stage"]:
                print("kernel entry {:#x}, boot arguments {:#x}".format(*monitor.catch_kernel(stop)))

    walk(in_llb)
    monitor.resume()
    stop = monitor.wait(timeout=20)
    show(stop)
    show(monitor.enter_iboot(stop), "first instruction of iBoot")
    walk(in_iboot)
    if not args.hooks:
        monitor.resume()
        stop = monitor.wait(timeout=20)
        show(stop)
    if args.kernel:
        stop = monitor.enter_kernel(stop)
        show(stop, "first instruction of the kernel")
        if (stop.kind, stop.el, stop.pc, stop.regs[0]) != ("hook", 1, *monitor.kernel):
            sys.exit("not the kernel's first instruction")
        print("stopped at the kernel's first instruction; it has not run")


if __name__ == "__main__":
    main()
