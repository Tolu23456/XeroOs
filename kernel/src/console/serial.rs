use crate::arch::x86_64::port::{inb, outb};

const COM1: u16 = 0x3F8;

/// 16550-compatible UART on COM1, polled.
pub struct Serial;

impl Serial {
    pub const fn new() -> Self {
        Self
    }

    /// 115200 baud, 8N1, FIFO enabled, interrupts disabled.
    pub fn init(&self) {
        // SAFETY: fixed COM1 I/O ports; no other driver owns them yet.
        unsafe {
            outb(COM1 + 1, 0x00); // disable interrupts
            outb(COM1 + 3, 0x80); // enable DLAB
            outb(COM1 + 0, 0x01); // divisor low: 1 -> 115200 baud
            outb(COM1 + 1, 0x00); // divisor high
            outb(COM1 + 3, 0x03); // 8 bits, no parity, one stop bit
            outb(COM1 + 2, 0xC7); // enable + clear FIFOs, 14-byte threshold
            outb(COM1 + 4, 0x03); // DTR + RTS
        }
    }

    pub fn write_byte(&self, byte: u8) {
        // SAFETY: fixed COM1 ports.
        unsafe {
            while inb(COM1 + 5) & 0x20 == 0 {
                core::hint::spin_loop();
            }
            outb(COM1, byte);
        }
    }

    pub fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
    }

    pub fn write_str_raw(&self, s: &str) {
        self.write_bytes(s.as_bytes());
    }
}

impl core::fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.write_str_raw(s);
        Ok(())
    }
}
