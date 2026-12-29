"""USB access to a pwned phone (RawUSBExec) and to a running Gupje debugger (GupjeUSB)."""
import struct

import usb.core
import usb.util

from dfu import DFU, DFU_PRODUCT_ID, DFU_VENDOR_ID, MAX_PACKET_SIZE, _usb_log

EXEC_MAGIC = 0x6578656365786563         # "execexec"
MEMC_MAGIC = 0x6D656D636D656D63         # "memcmemc"
READ_LIMIT = 0xFF0
TIMEOUT = 5000

SEND_REQUEST = 0xB0     # bRequest: device to host, on 0xA1
RECV_REQUEST = 0xB1     # bRequest: host to device, on 0x21
BANNER = b"GiAs"
PONG = b"PONG"


def acquire(serial_number):
    """Claim the device without reading its string descriptors."""
    dfu = DFU()
    device = usb.core.find(idVendor=DFU_VENDOR_ID, idProduct=DFU_PRODUCT_ID)
    if device is None:
        raise RuntimeError("Could not find device in DFU mode")
    try:
        if device.is_kernel_driver_active(0):
            device.detach_kernel_driver(0)
    except (usb.core.USBError, NotImplementedError):
        pass
    try:
        usb.util.claim_interface(device, 0)
    except usb.core.USBError:
        device.set_configuration()
        usb.util.claim_interface(device, 0)
    dfu._device = device
    dfu._serial_number = serial_number
    return dfu


def release(dfu):
    if dfu._device is None:
        return
    try:
        usb.util.release_interface(dfu._device, 0)
    except (usb.core.USBError, ValueError, NotImplementedError):
        pass
    dfu.release_device()


def control(dfu, request_type, request, value, data_or_length, timeout, stage):
    """A control transfer that raises on errors."""
    length = len(data_or_length) if isinstance(data_or_length, (bytes, bytearray)) else data_or_length
    _usb_log("ctrl", request_type, request, value, 0, data_or_length, length)
    try:
        return bytes(dfu._device.ctrl_transfer(request_type, request, value, 0, data_or_length, timeout=timeout))
    except usb.core.USBError as error:
        raise RuntimeError(f"{stage}: control transfer {request_type:#x} {request:#x}, "
                           f"{length:#x} bytes: {error}") from error


class RawUSBExec:
    """Memory access and calls through the USB handler that checkm8 installs."""

    load_base = 0x180380000         # A8 and A9: where the ROM puts our request

    def __init__(self, serial_number):
        self.serial_number = serial_number

    def _send(self, dfu, data):
        for offset in range(0, len(data), MAX_PACKET_SIZE):
            control(dfu, 0x21, 1, 0, data[offset:offset + MAX_PACKET_SIZE], 5000, "usbexec request")

    def _request(self, dfu, data):
        self._send(dfu, bytes(16))
        control(dfu, 0x21, 1, 0, 0, 100, "usbexec start")
        control(dfu, 0xA1, 3, 0, 6, 100, "usbexec status")
        control(dfu, 0xA1, 3, 0, 6, 100, "usbexec status")
        self._send(dfu, data)

    def command(self, request_data, response_length):
        dfu = acquire(self.serial_number)
        try:
            self._request(dfu, request_data)
            return control(dfu, 0xA1, 2, 0xFFFF, response_length or 1, TIMEOUT, "usbexec response")
        finally:
            release(dfu)

    def _copy(self, destination, source, length):
        return struct.pack("<5Q", MEMC_MAGIC, 0, destination, source, length)

    def read_memory(self, address, length):
        data = b""
        while len(data) < length:
            size = min(length - len(data), READ_LIMIT - 16)
            answer = self.command(self._copy(self.load_base + 16, address + len(data), size), 16 + size)
            if len(answer) != 16 + size:
                raise RuntimeError(f"short read at {address + len(data):#x}")
            data += answer[16:]
        return data

    def write_memory(self, address, data):
        self.command(self._copy(address, self.load_base + 40, len(data)) + data, 0)

    def _exec(self, function, args):
        return struct.pack(f"<{2 + len(args)}Q", EXEC_MAGIC, function, *args)

    def call(self, function, *args):
        """Call a function on the phone and wait until it returns."""
        self.command(self._exec(function, args), 16)

    def launch(self, function, *args):
        """Call a function that does not return."""
        dfu = acquire(self.serial_number)
        try:
            self._request(dfu, self._exec(function, args))
            try:
                control(dfu, 0xA1, 2, 0xFFFF, 1, 200, "usbexec launch")
            except RuntimeError:
                pass
        finally:
            release(dfu)


class GupjeUSB:
    """The debugger's send() and recv(), as control transfers. Same order as in debugger.c."""

    def __init__(self, serial_number, timeout=TIMEOUT):
        self.serial_number = serial_number
        self.timeout = timeout
        self._dfu = None

    def open(self):
        if self._dfu is None:
            self._dfu = acquire(self.serial_number)
        return self

    def close(self):
        if self._dfu is not None:
            release(self._dfu)
            self._dfu = None

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()

    def read(self, length, stage="debugger send"):
        return control(self._dfu, 0xA1, SEND_REQUEST, 0, length, self.timeout, stage)[:length]

    def write(self, data, stage="debugger recv"):
        control(self._dfu, 0x21, RECV_REQUEST, 0, data, self.timeout, stage)

    def banner(self):
        """The first thing that the debugger sends."""
        return self.read(len(BANNER), "banner")

    def ping(self):
        self.write(b"PING", "ping")
        return self.read(len(PONG), "ping")
