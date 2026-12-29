# gupje_checkm8

Debug the boot of an iPhone, from the boot ROM to the first instruction of the iOS kernel, with
[Gupje](https://github.com/EljakimHerrewijnen/Gupje).

[checkm8](https://github.com/axi0mX/ipwndfu) gives us the phone before its first boot stage runs. We
put one copy of Gupje in memory at the highest exception level, EL3. It stays there while the LLB,
iBoot and Apple's kernel monitor (KPP) come and go, and stops them where you want.

![Each boot stage by exception level, with one copy of Gupje that catches every stop](assets/levels.drawio.svg)

## Devices

| Device | Firmware | Status |
| --- | --- | --- |
| iPhone 6s | iBoot-5540.0.129 | works on the phone, up to the kernel's first instruction |
| iPhone 6s | iOS 12.4, 13.0, 13.7 | not tested on a phone |
| iPhone 6s Plus | iOS 13.0 | not tested on a phone |
| iPhone SE (1st generation) | iOS 13.0 | not tested on a phone |

Versions that are not tested need `--untested`. The method needs EL3, so it does not fit the A10 and later.

## Install

You need Linux, Python 3.12, `git`, `clang`, the `aarch64-linux-gnu` binutils and libusb.

```bash
sudo apt install git clang binutils-aarch64-linux-gnu libusb-1.0-0
python3 -m venv venv && source venv/bin/activate
pip install git+https://github.com/EljakimHerrewijnen/gupje_checkm8.git
```

This also installs [ghidra_assistant](https://github.com/EljakimHerrewijnen/ghidra_assistant), the host
side of the debugger. The first run downloads the Gupje sources. To use your own copy, set `GUPJE` to
its directory, or clone this repository into Gupje's `devices/`.

Your user needs access to USB device `05ac:1227`, through a udev rule or `sudo`.

## Firmware

Apple's firmware is not included. Put the decrypted LLB and iBoot of the phone's firmware in the
directory where you run the commands, as `images/llb.dec` and `images/iboot.dec`.

The script reads the version from `llb.dec` and takes the addresses from `firmwares.py`. For another
version, add an entry there. Each patch names the instruction that it replaces, so the script stops if
an address is wrong.

## Use

Put the phone in DFU mode:

1. Hold Home and the power button for about eight seconds.
2. Release the power button and keep holding Home until `lsusb` shows `05ac:1227`.

```bash
gupje-checkm8-rom play               # start Gupje next to the ROM and read some memory
gupje-checkm8                        # stop at each hook, up to the end of iBoot
gupje-checkm8 ADDRESS:EL             # stop at your own address and exception level
gupje-checkm8 --kernel               # go on to the kernel's first instruction
```

`gupje-checkm8-rom` does not need the firmware files. checkm8 often misses: put the phone in DFU mode
again and retry. Each stop prints the registers:

```text
[hook] pc=0x... EL0 sp=0x... spsr=0x60000100  kernelcache loaded
```

All changes are in memory, so a reset undoes them. **Do not let the kernel run**: only iBoot's flash
writes are blocked.

## How it works

![A hook goes from EL0 through EL1 to Gupje at EL3 and the host, and back to the original instruction](assets/one-hook.drawio.svg)

A hook replaces one instruction with `SMC`, or with `SVC` in EL0 code. Gupje saves the registers and
waits for the host. The host puts the instruction back, plants the next hook and resumes.

### What Gupje needs here

Next to the ROM, Gupje works as it is: `debugger.c` and `arm64_stub.S` are not changed. As on every
target, it needs a `device.h` with a way to send and receive. Here that is a USB driver
(`dwc2_ep0_transport.h`), because the ROM's own driver needs interrupts.

To stay alive during the boot it needs more, in `continue_boot.py`:

- **Its own exception vectors.** The stub is entered by a jump. A hook is an exception, so the old PC,
  flags and stack pointer are in system registers and `ERET` has to restore them.
- **Its own page tables.** The boot stages turn the MMU off and replace their tables.
- **A cache flush at each stop.** Otherwise code that runs without MMU does not see our changes.
- **Patches in the boot stages.** They would reset USB and overwrite the vectors.

| File | Contents |
| --- | --- |
| `continue_boot.py` | the EL3 monitor and the boot walk |
| `firmwares.py` | the addresses for each chip and firmware |
| `run_gupje.py` | Gupje next to the ROM |
| `dwc2_ep0_transport.h`, `socs/` | the USB driver, and its settings for each chip |
| `host/`, `shellcode/` | checkm8 and memory access over USB |

The [Gupje documentation](https://eljakimherrewijnen.github.io/Gupje/) explains the debugger itself.

## Credits

- **axi0mX** found and published checkm8 in [ipwndfu](https://github.com/axi0mX/ipwndfu).
- **pgarba** ported it to the A9 in [King](https://github.com/pgarba/King). The code in `host/` and
  `shellcode/` is based on both.
- **xerub** [documented KPP](https://xerub.github.io/ios/kpp/2017/04/13/tick-tock.html).

## License

[GPL-3.0](LICENSE), as `ipwndfu`.
