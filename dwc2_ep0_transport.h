/*
 * USB transport for debugger.c: polls endpoint 0 of the Synopsys DWC2 controller.
 * Included by socs/NAME/device.h, which sets:
 *   DWC2_BASE              address of the controller
 *   DWC2_EP0_SETUP_SUPCNT  SETUP packets per transfer, 1 to 3
 *   DWC2_CTRL_OUT_RESYNC   1: reset endpoint 0 after each recv(), the S8000 hangs without it
 *
 *   send(N)  the host reads:  bmRequestType 0xA1, bRequest 0xB0, wLength N
 *   recv(N)  the host writes: bmRequestType 0x21, bRequest 0xB1, wLength N
 */
#ifndef GUPJE_DWC2_EP0_TRANSPORT_H
#define GUPJE_DWC2_EP0_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#ifndef DWC2_BASE
#error "socs/<soc>/device.h must #define DWC2_BASE before including dwc2_ep0_transport.h"
#endif
#ifndef DWC2_EP0_SETUP_SUPCNT
#error "socs/<soc>/device.h must #define DWC2_EP0_SETUP_SUPCNT"
#endif
#ifndef DWC2_CTRL_OUT_RESYNC
#error "socs/<soc>/device.h must #define DWC2_CTRL_OUT_RESYNC (0 or 1)"
#endif

/* ---- DWC2 register map (offsets from DWC2_BASE) -------------------------- */
#define DWC2_REG(off)    (*(volatile uint32_t *)(DWC2_BASE + (off)))

#define GAHBCFG          0x008      /* bit0 GBLINTRMSK = global IRQ enable     */
#define GINTSTS          0x014      /* W1C interrupt status                    */
#define GINTMSK          0x018
#define GINTSTS_GOUTNAKEFF (1u << 7)  /* global OUT NAK effective              */
#define GRSTCTL          0x010      /* core reset / FIFO flush                 */
#define GRSTCTL_RXFFLSH  (1u << 4)
#define GRSTCTL_TXFFLSH  (1u << 5)
#define GRSTCTL_TXFNUM_ALL (0x10u << 6)
#define DCFG             0x800
#define DCTL             0x804
#define DCTL_CGNAK       (1u << 8)   /* clear global IN NAK                     */
#define DCTL_SGOUTNAK    (1u << 9)   /* set global OUT NAK                      */
#define DCTL_CGOUTNAK    (1u << 10)  /* clear global OUT NAK                    */
#define DIEPCTL0         0x900
#define DIEPINT0         0x908
#define DIEPTSIZ0        0x910
#define DIEPDMA0         0x914
#define DOEPCTL0         0xB00
#define DOEPINT0         0xB08
#define DOEPTSIZ0        0xB10
#define DOEPDMA0         0xB14

/* EPCTL bits */
#define EPENA            (1u << 31)
#define EPDIS            (1u << 30)
#define SNAK             (1u << 27)
#define CNAK             (1u << 26)
#define USBACTEP         (1u << 15)
#define NAKSTS           (1u << 17)

/* GINTSTS bits */
#define GINTSTS_OEPINT   (1u << 19)
#define GINTSTS_IEPINT   (1u << 18)

/* DOEPINT / DIEPINT bits (standard DWC2) */
#define EPINT_XFERCOMPL  (1u << 0)
#define EPINT_EPDISABLED (1u << 1)
#define DOEPINT_SETUP    (1u << 3)
#define DOEPINT_STSPHSERCVD (1u << 5)  /* control-write status phase received */

/* DOEPTSIZ0 / DIEPTSIZ0 fields */
#define DOEPTSIZ_SUPCNT(n) ((uint32_t)(n) << 29)
#define DOEPTSIZ_PKTCNT1   (1u << 19)
#define DIEPTSIZ_PKTCNT1   (1u << 19)

#define EP0_MPS          64

/* The DMA registers take the low 32 bits of an SRAM address. */
#define DWC2_DMA(p)      ((uint32_t)((uint64_t)(p) & 0xFFFFFFFFu))

/* EP0 DMA scratch buffers (aligned; in the Gupje SRAM band). */
static volatile uint8_t g_setup[8]    __attribute__((aligned(64)));
static volatile uint8_t g_ep0buf[64]  __attribute__((aligned(64)));

static inline void dwc2_barrier(void) {
    __asm__ __volatile__("dsb sy" ::: "memory");
}

/* A new buffer is ignored while the endpoint is enabled: disable it first, as the ROM does. */
static void dwc2_disable_out(void) {
    if (!(DWC2_REG(DOEPCTL0) & EPENA)) {
        return;                                      /* already idle             */
    }
    DWC2_REG(DCTL)    = DWC2_REG(DCTL) | DCTL_SGOUTNAK;
    dwc2_barrier();
    while (!(DWC2_REG(GINTSTS) & GINTSTS_GOUTNAKEFF)) {
        dwc2_barrier();
    }
    DWC2_REG(DOEPCTL0) = DWC2_REG(DOEPCTL0) | EPDIS | SNAK;
    dwc2_barrier();
    while (!(DWC2_REG(DOEPINT0) & EPINT_EPDISABLED)) {
        dwc2_barrier();
    }
    DWC2_REG(DOEPINT0) = DWC2_REG(DOEPINT0);          /* W1C EPDisabled           */
    DWC2_REG(DCTL)     = DWC2_REG(DCTL) | DCTL_CGOUTNAK;
    dwc2_barrier();
}

/* Wait for a SETUP or data packet in `buf`, which must hold 64 bytes. */
static void dwc2_arm_out(volatile void *buf) {
    dwc2_disable_out();                              /* ensure core released EP0-OUT */
    DWC2_REG(DOEPINT0)  = DWC2_REG(DOEPINT0);        /* clear stale (W1C)        */
    DWC2_REG(DOEPDMA0)  = DWC2_DMA(buf);
    DWC2_REG(DOEPTSIZ0) = DOEPTSIZ_SUPCNT(DWC2_EP0_SETUP_SUPCNT) | DOEPTSIZ_PKTCNT1 | EP0_MPS;
    dwc2_barrier();
    DWC2_REG(DOEPCTL0) |= USBACTEP | EPENA | CNAK;
    dwc2_barrier();
}

/* Arm EP0-OUT to latch the next SETUP packet into g_setup. */
static void dwc2_arm_setup(void) {
    dwc2_arm_out(g_setup);
}

/* Block until a SETUP packet arrives, leaving it in g_setup. */
static void dwc2_wait_setup(void) {
    while (1) {
        uint32_t gi = DWC2_REG(GINTSTS);
        if (gi & GINTSTS_OEPINT) {
            uint32_t di = DWC2_REG(DOEPINT0);
            DWC2_REG(DOEPINT0) = di;                 /* W1C */
            DWC2_REG(GINTSTS)  = GINTSTS_OEPINT;      /* W1C */
            if (di & DOEPINT_SETUP) {
                return;
            }
        }
        dwc2_barrier();
    }
}

/* DMA drops the low two address bits and always targets 0x1xxxxxxxx (SRAM). */
#define DWC2_NEEDS_BOUNCE(p) (((uint64_t)(p) & 3) || ((uint64_t)(p) >> 32) != 1)

/* Deliver `len` bytes from `buf` on EP0-IN (the data stage of a control-IN). */
static void dwc2_ep0_in(const void *buf, uint32_t len) {
    if (DWC2_NEEDS_BOUNCE(buf) && len <= sizeof(g_ep0buf)) {
        for (uint32_t i = 0; i < len; i++) {
            g_ep0buf[i] = ((const volatile uint8_t *)buf)[i];
        }
        buf = (const void *)g_ep0buf;
    }
    DWC2_REG(DIEPDMA0)  = DWC2_DMA(buf);
    DWC2_REG(DIEPTSIZ0) = DIEPTSIZ_PKTCNT1 | (len & 0x7F);
    dwc2_barrier();
    DWC2_REG(DIEPCTL0)  = USBACTEP | EPENA | CNAK;
    dwc2_barrier();
    while (DWC2_REG(DIEPCTL0) & EPENA) {              /* HW clears EPENA on done */
        dwc2_barrier();
    }
    DWC2_REG(DIEPINT0) = DWC2_REG(DIEPINT0);          /* W1C */
}

/* Receive one packet, returns its length. */
static uint32_t dwc2_ep0_out(void *buf, uint32_t len) {
    int bounce = DWC2_NEEDS_BOUNCE(buf);
    dwc2_arm_out(bounce ? (volatile void *)g_ep0buf : buf);
    while (!(DWC2_REG(DOEPINT0) & EPINT_XFERCOMPL)) {
        dwc2_barrier();
    }
    uint32_t remaining = DWC2_REG(DOEPTSIZ0) & 0x7F;
    DWC2_REG(DOEPINT0)  = DWC2_REG(DOEPINT0);         /* W1C                      */
    uint32_t got = EP0_MPS - remaining;
    for (uint32_t i = 0; bounce && i < got && i < len; i++) {
        ((volatile uint8_t *)buf)[i] = g_ep0buf[i];
    }
    return got;
}

/* Control-IN status: a 0-length OUT we receive, then re-arm for the next SETUP. */
static void dwc2_status_out(void) { dwc2_ep0_out((void *)g_ep0buf, 0); dwc2_arm_setup(); }

#if DWC2_CTRL_OUT_RESYNC
/* Clear the NAKs, flush both FIFOs, clear old interrupts, arm again. */
static void dwc2_ep0_resync_once(void) {
    DWC2_REG(DCTL) = DWC2_REG(DCTL) | DCTL_CGNAK | DCTL_CGOUTNAK;
    dwc2_barrier();
    DWC2_REG(GRSTCTL) = GRSTCTL_TXFNUM_ALL | GRSTCTL_TXFFLSH | GRSTCTL_RXFFLSH;
    dwc2_barrier();
    while (DWC2_REG(GRSTCTL) & (GRSTCTL_TXFFLSH | GRSTCTL_RXFFLSH)) {
        dwc2_barrier();
    }
    DWC2_REG(DIEPINT0) = DWC2_REG(DIEPINT0);
    DWC2_REG(DOEPINT0) = DWC2_REG(DOEPINT0);
    DWC2_REG(GINTSTS)  = 0xFFFFFFFFu;
    dwc2_barrier();
    dwc2_arm_setup();
}

/* Without the first arm, the second one has no effect. */
static void dwc2_ep0_resync(void) {
    dwc2_arm_setup();
    dwc2_ep0_resync_once();
}
#endif /* DWC2_CTRL_OUT_RESYNC */

/* Status stage of a recv(): an empty packet to the host. The wait is bounded, the event can be missing. */
static void dwc2_status_in(void) {
#if DWC2_CTRL_OUT_RESYNC
    for (uint32_t spin = 0; spin < 0x800; spin++) {
        if (DWC2_REG(DOEPINT0) & DOEPINT_STSPHSERCVD) {
            break;
        }
        dwc2_barrier();
    }
    DWC2_REG(DOEPINT0) = DOEPINT_STSPHSERCVD;   /* W1C */
    dwc2_ep0_in((const void *)g_ep0buf, 0);
    dwc2_ep0_resync();
#else
    dwc2_ep0_in((const void *)g_ep0buf, 0);
    dwc2_arm_setup();
#endif
}

/* ---- Take the controller over from the ROM ------------------------------- */
/* The ROM has already enumerated the device (address set, EP0 active). We just
 * stop the ROM's interrupt-driven servicing and drive EP0 ourselves. The ROM's
 * GBLINTRMSK bit doubles as our "already taken over" flag (no .bss needed): the
 * ROM leaves it set, and once we clear it nothing re-sets it. */
static void usb_ensure(void) {
    if (DWC2_REG(GAHBCFG) & 1u) {          /* ROM still owns the controller    */
        DWC2_REG(GAHBCFG) &= ~1u;          /* clear GBLINTRMSK: ROM IRQ stops  */
        dwc2_barrier();
        DWC2_REG(GINTSTS) = 0xFFFFFFFFu;   /* clear pending status (W1C)        */
        dwc2_arm_setup();                  /* re-arm EP0-OUT for SETUP          */
    }
}

/* ---- debugger.c transport interface ------------------------------------- */
void send(void *buffer, uint32_t size, uint32_t *num_xfer) {
    usb_ensure();
    dwc2_wait_setup();                 /* host control-IN SETUP                */
    dwc2_ep0_in(buffer, size);
    dwc2_status_out();
    if (num_xfer != NULL) {
        *num_xfer = size;
    }
}

int recv(void *buffer, uint32_t size, uint32_t *num_xfer) {
    usb_ensure();
    dwc2_wait_setup();                 /* host control-OUT SETUP               */
    uint32_t got = dwc2_ep0_out(buffer, size);
    dwc2_status_in();
    if (num_xfer != NULL) {
        *num_xfer = got;
    }
    return 0;
}

void recv_data(void *data, uint32_t len) {
    uint32_t xfer = 0;
    while (1) {
        recv(data, len, &xfer);
        if (xfer >= len) {
            break;
        }
    }
}

int mystrlen(char *data) {
    int index = 0;
    while (1) {
        if (data[index++] == '\0') {
            break;
        }
    }
    return index - 1;
}

void usb_log(char *msg, uint32_t *error) {
    send(msg, mystrlen(msg), error);
}

void concrete_main(uint64_t debugger) {
    (void)debugger;
}

#endif /* GUPJE_DWC2_EP0_TRANSPORT_H */
