//! Ring-3 virtio-blk driver and sector service.
//!
//! The kernel validates the function's modern virtio capabilities, maps a
//! five-page memory object, and writes this layout into page 0:
//!
//! ```text
//! [0]  common capability:  bar << 32 | offset
//! [1]  notify capability:  multiplier << 32 | offset
//! [2]  ISR offset
//! [3]  device-config offset
//! [4]  device-config length
//! [5]  driver scratch (notify address)
//! [6]  reserved
//! [7]  magic "VIRTBLK", written last
//! ```
//!
//! Pages 1..4 are the descriptor table, available ring, used ring, and a
//! payload page. At startup the driver negotiates `VIRTIO_F_VERSION_1` and
//! `VIRTIO_BLK_F_FLUSH`, installs the queue in the device's IOMMU domain, and
//! proves both DMA directions: it reads the host's sector-0 signature, writes
//! and flushes sector 1, and reads the pattern back.
//!
//! After the proof it keeps running as a sector service. Each filesystem
//! server that owns durable storage receives one endpoint handle at boot and
//! sends it a two-page memory object. The driver maps that object writable,
//! installs it in the IOMMU, and performs bounded read/write/flush requests
//! against the sector stored in the client's window. The driver owns the only
//! device capability, so storage authority is delegated to one process.
//!
//! A request is four words: `[op, sector, count, 0]`. A reply is
//! `[status, 0, 0, 0]`; status 0 is success. The window is the data buffer, so
//! no sector-byte copies happen in this process.

#![no_std]
#![no_main]

use core::sync::atomic::{fence, Ordering};
use libxero::{
    close, dma_map, dma_unmap, exit, irq_wait, map, mmio_map, recv, send, unmap, write, BootInfo,
};

/// Where the kernel's five-page virtqueue object is mapped.
const OBJ: usize = 0x3000_0000;
/// Where the device's control BAR is mapped.
const BAR: usize = 0x4000_0000;
/// First client window mapping. Channel `n` maps at `WINDOW_BASE + n * 0x4000`.
const WINDOW_BASE: usize = 0x5000_0000;
const WINDOW_STRIDE: usize = 0x4000;
/// Pages in one client window: 16 sectors, 8192 bytes.
const WINDOW_PAGES: usize = 2;
/// Client endpoint handles after the device and memory handles.
const MAX_CHANNELS: usize = 4;
const MAX_SECTORS: usize = WINDOW_PAGES * 8;

const DESC: usize = OBJ + 0x1000;
const AVAIL: usize = OBJ + 0x2000;
const USED: usize = OBJ + 0x3000;
const PAYLOAD: usize = OBJ + 0x4000;

const STAGE_WORD: usize = 64;
const WRITE_WORD: usize = 80;
const REQUESTS_WORD: usize = 88;
const READ0_PROOF: usize = 96;
const READ1_PROOF: usize = 112;
const FAILURE_WORD: usize = 72;

const REQ_HEADER: usize = 0;
const REQ_STATUS: usize = 32;
const REQ_DATA: usize = 64;

const BLK_T_IN: u32 = 0;
const BLK_T_OUT: u32 = 1;
const BLK_T_FLUSH: u32 = 4;

const CC_DEV_FEATURE_SELECT: usize = 0x00;
const CC_DEV_FEATURE: usize = 0x04;
const CC_DRV_FEATURE_SELECT: usize = 0x08;
const CC_DRV_FEATURE: usize = 0x0c;
const CC_NUM_QUEUES: usize = 0x12;
const CC_DEVICE_STATUS: usize = 0x14;
const CC_QUEUE_SELECT: usize = 0x16;
const CC_QUEUE_SIZE: usize = 0x18;
const CC_QUEUE_ENABLE: usize = 0x1c;
const CC_QUEUE_NOTIFY_OFF: usize = 0x1e;
const CC_QUEUE_DESC: usize = 0x20;
const CC_QUEUE_DRIVER: usize = 0x28;
const CC_QUEUE_DEVICE: usize = 0x30;

const VQ_DESC_F_NEXT: u16 = 1;
const VQ_DESC_F_WRITE: u16 = 2;
const WRITE_SIGNATURE: &[u8; 16] = b"XERO-BLK-WRITE1\n";

/// Client protocol.
const OP_READ: u64 = 1;
const OP_WRITE: u64 = 2;
const OP_REGISTER: u64 = 3;
const OP_FLUSH: u64 = 4;
const REPLY_OK: u64 = 0;
const REPLY_EINVAL: u64 = 1;
const REPLY_EIO: u64 = 2;

/// One registered client window.
#[derive(Clone, Copy)]
struct Channel {
    cap: u64,
    iova: u64,
    pages: u64,
    mapped: bool,
}

const FREE_CHANNEL: Channel = Channel {
    cap: 0,
    iova: 0,
    pages: 0,
    mapped: false,
};

struct Driver {
    device: u64,
    common: usize,
    notify: usize,
    isr: usize,
    iova: u64,
    queue_size: usize,
    avail: u16,
    channels: [Channel; MAX_CHANNELS],
}

impl Driver {
    // SAFETY: all register and ring addresses are inside the mapped BAR or
    // the kernel-owned DMA object, and only this thread touches them.
    unsafe fn common8(&self, offset: usize) -> u8 {
        unsafe { core::ptr::read_volatile((self.common + offset) as *const u8) }
    }

    unsafe fn common16(&self, offset: usize) -> u16 {
        unsafe { core::ptr::read_volatile((self.common + offset) as *const u16) }
    }

    unsafe fn common32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.common + offset) as *const u32) }
    }

    unsafe fn write_common8(&self, offset: usize, value: u8) {
        unsafe { core::ptr::write_volatile((self.common + offset) as *mut u8, value) }
    }

    unsafe fn write_common16(&self, offset: usize, value: u16) {
        unsafe { core::ptr::write_volatile((self.common + offset) as *mut u16, value) }
    }

    unsafe fn write_common32(&self, offset: usize, value: u32) {
        unsafe { core::ptr::write_volatile((self.common + offset) as *mut u32, value) }
    }

    unsafe fn write_common64(&self, offset: usize, value: u64) {
        unsafe { core::ptr::write_volatile((self.common + offset) as *mut u64, value) }
    }

    fn notify_queue(&self) {
        // SAFETY: the notify region belongs to the BAR mapped in `init`.
        unsafe { core::ptr::write_volatile(self.notify as *mut u16, 0) }
    }

    /// Install one descriptor.
    ///
    /// # Safety
    ///
    /// `index < 256` and `address`/`length` describe a live DMA buffer.
    unsafe fn set_desc(&self, index: usize, address: u64, length: u32, flags: u16, next: u16) {
        let base = DESC + index * 16;
        // SAFETY: the descriptor page is mapped and the caller bounds the
        // buffer it names.
        unsafe {
            core::ptr::write_volatile(base as *mut u64, address);
            core::ptr::write_volatile((base + 8) as *mut u32, length);
            core::ptr::write_volatile((base + 12) as *mut u16, flags);
            core::ptr::write_volatile((base + 14) as *mut u16, next);
        }
    }

    /// Submit one request and wait for its used-ring entry.
    ///
    /// `data` is `Some((iova, bytes, device_writes))` for read/write requests
    /// and `None` for a flush. Returns the virtio status byte, or `None` on a
    /// timeout.
    ///
    /// # Safety
    ///
    /// `data` must describe a buffer installed in this device's IOMMU domain.
    unsafe fn submit(
        &mut self,
        kind: u32,
        sector: u64,
        data: Option<(u64, u32, bool)>,
    ) -> Result<u8, u8> {
        let header_iova = self.iova + 0x3000;
        let status_iova = header_iova + REQ_STATUS as u64;
        // SAFETY: the payload page is DMA-mapped and only this thread uses it.
        unsafe {
            core::ptr::write_volatile((PAYLOAD + REQ_HEADER) as *mut u32, kind);
            core::ptr::write_volatile((PAYLOAD + REQ_HEADER + 4) as *mut u32, 0);
            core::ptr::write_volatile((PAYLOAD + REQ_HEADER + 8) as *mut u64, sector);
            core::ptr::write_volatile((PAYLOAD + REQ_STATUS) as *mut u8, 0xff);
            self.set_desc(0, header_iova, 16, VQ_DESC_F_NEXT, 1);
            match data {
                Some((iova, bytes, device_writes)) => {
                    let mut flags = VQ_DESC_F_NEXT;
                    if device_writes {
                        flags |= VQ_DESC_F_WRITE;
                    }
                    self.set_desc(1, iova, bytes, flags, 2);
                    self.set_desc(2, status_iova, 1, VQ_DESC_F_WRITE, 0);
                }
                None => {
                    self.set_desc(1, status_iova, 1, VQ_DESC_F_WRITE, 0);
                }
            }
        }

        // Publish the descriptor head, then ring the doorbell.
        let index = self.avail;
        self.avail = self.avail.wrapping_add(1);
        let target = self.avail;
        // SAFETY: the available ring is mapped with `queue_size` entries and
        // requests are serialized, so this index cannot alias a live one.
        unsafe {
            core::ptr::write_volatile(
                (AVAIL + 4 + (index as usize % self.queue_size) * 2) as *mut u16,
                0,
            );
            fence(Ordering::SeqCst);
            core::ptr::write_volatile((AVAIL + 2) as *mut u16, self.avail);
            fence(Ordering::SeqCst);
        }
        self.notify_queue();

        for _ in 0..100 {
            // SAFETY: the device handle owns this line.
            let _ = irq_wait(self.device, 20);
            // SAFETY: the used ring is mapped; read the current index.
            let used = unsafe { core::ptr::read_volatile((USED + 2) as *const u16) };
            if used.wrapping_sub(target) < 0x8000 {
                let entry = (index as usize % self.queue_size) * 8;
                // SAFETY: one entry per used index.
                let id = unsafe { core::ptr::read_volatile((USED + 4 + entry) as *const u32) };
                if id != 0 {
                    return Err(REPLY_EIO as u8);
                }
                // SAFETY: the status byte is in the DMA payload page.
                let status = unsafe { core::ptr::read_volatile((PAYLOAD + REQ_STATUS) as *const u8) };
                return Ok(status);
            }
            // Consume the ISR so the next wait can observe a new interrupt.
            // SAFETY: the ISR byte is in the BAR.
            unsafe {
                let _ = core::ptr::read_volatile(self.isr as *const u8);
            }
        }
        Err(REPLY_EIO as u8)
    }

    /// Keep the boot proof exactly where earlier kernels and the host check
    /// expect it.
    fn record_proof(&self, read0: &[u8], read1: &[u8], requests: u64) {
        // SAFETY: the layout page is mapped and this thread owns its fields.
        unsafe {
            let base = OBJ as *mut u8;
            core::ptr::copy_nonoverlapping(read0.as_ptr(), base.add(READ0_PROOF), 16);
            core::ptr::copy_nonoverlapping(read1.as_ptr(), base.add(READ1_PROOF), 16);
            core::ptr::write_volatile((OBJ + WRITE_WORD) as *mut u64, 1);
            core::ptr::write_volatile((OBJ + REQUESTS_WORD) as *mut u64, requests);
            fence(Ordering::SeqCst);
            core::ptr::write_volatile((OBJ + STAGE_WORD) as *mut u64, 1);
            fence(Ordering::SeqCst);
        }
    }

    unsafe fn register(&mut self, slot: usize, cap: u64, pages: u64) -> u64 {
        if cap == 0 || pages == 0 || pages as usize > WINDOW_PAGES {
            return REPLY_EINVAL;
        }
        let address = WINDOW_BASE + slot * WINDOW_STRIDE;
        let old = self.channels[slot];
        if old.mapped {
            let _ = unmap(address as u64, WINDOW_PAGES as u64);
            let _ = dma_unmap(self.device, old.iova, old.pages);
            let _ = close(old.cap);
        }
        if map(cap, address as u64, true, false).is_err() {
            let _ = close(cap);
            return REPLY_EIO;
        }
        let iova = match dma_map(self.device, cap, 0, pages, true) {
            Ok(iova) => iova,
            Err(_) => {
                let _ = unmap(address as u64, WINDOW_PAGES as u64);
                let _ = close(cap);
                return REPLY_EIO;
            }
        };
        self.channels[slot] = Channel {
            cap,
            iova,
            pages,
            mapped: true,
        };
        REPLY_OK
    }

    unsafe fn service(&mut self, channels: &[(u64, u64)]) -> ! {
        loop {
            for (slot, &(request, reply)) in channels.iter().enumerate() {
                if slot >= MAX_CHANNELS {
                    break;
                }
                let Ok(message) = recv(request, 2) else {
                    continue;
                };
                let op = message.words[0];
                let status = match op {
                    OP_REGISTER => {
                        // SAFETY: the caller supplies a live handle; the
                        // registration path checks pages and maps it.
                        unsafe { self.register(slot, message.cap, message.words[1]) }
                    }
                    OP_READ | OP_WRITE => {
                        let channel = self.channels[slot];
                        let count = message.words[2] as usize;
                        if !channel.mapped {
                            REPLY_EIO
                        } else if count == 0
                            || count > MAX_SECTORS
                            || count > channel.pages as usize * 8
                        {
                            REPLY_EINVAL
                        } else {
                            let device_writes = op == OP_READ;
                            let data = (channel.iova, (count * 512) as u32, device_writes);
                            // SAFETY: the client window is IOMMU-mapped for the
                            // registered page count and the request is bounded.
                            match unsafe { self.submit(op as u32 - 1, message.words[1], Some(data)) } {
                                Ok(0) => REPLY_OK,
                                _ => REPLY_EIO,
                            }
                        }
                    }
                    OP_FLUSH => {
                        // SAFETY: only the driver's own payload/status page is
                        // referenced, and it is IOMMU-mapped.
                        match unsafe { self.submit(BLK_T_FLUSH, 0, None) } {
                            Ok(0) => REPLY_OK,
                            _ => REPLY_EIO,
                        }
                    }
                    _ => REPLY_EINVAL,
                };
                // A dead client must not kill the only disk owner. Echo the
                // request sector so the client can reject a late reply. The
                // reply queue is private to this channel, so the server cannot
                // dequeue its own request while it waits here.
                let _ = send(reply, [status, message.words[1], 0, 0], 5_000);
            }
        }
    }
}

fn fail(code: u64) -> ! {
    // SAFETY: the layout page is mapped.
    unsafe {
        core::ptr::write_volatile((OBJ + FAILURE_WORD) as *mut u64, code);
    }
    let _ = write(b"xero: virtio block failed\n");
    exit(1)
}

fn main(boot: &BootInfo) -> i32 {
    let Some(device) = boot.handle(0) else {
        return 1;
    };
    let Some(memory) = boot.handle(1) else {
        return 2;
    };
    // Handles are `device`, `memory`, then one `(request, reply)` pair per
    // durable-capable mount slot.
    let mut channels = [(0u64, 0u64); MAX_CHANNELS];
    let mut channel_count = 0;
    let mut index = 2;
    while index + 1 < boot.handle_count() {
        let (Some(request), Some(reply)) = (boot.handle(index), boot.handle(index + 1)) else {
            return 3;
        };
        if channel_count < MAX_CHANNELS {
            channels[channel_count] = (request, reply);
            channel_count += 1;
        }
        index += 2;
    }

    if map(memory, OBJ as u64, true, false).is_err() {
        return 4;
    }
    // SAFETY: `OBJ` is now mapped for the whole five-page object.
    let layout = unsafe { (OBJ as *const u64).read_volatile() };
    // SAFETY: as above; the kernel wrote page 0 before starting this thread.
    let magic = unsafe { ((OBJ + 56) as *const u64).read_volatile() };
    if magic != 0x004b_4c42_5452_4956 {
        return 5;
    }
    let common_bar = (layout >> 32) as u64;
    let common_offset = (layout & 0xffff_ffff) as usize;
    // SAFETY: the notify word was written by the kernel.
    let notify_layout = unsafe { ((OBJ + 8) as *const u64).read_volatile() };
    let notify_offset = (notify_layout & 0xffff_ffff) as usize;
    let notify_multiplier = (notify_layout >> 32) as usize;
    // SAFETY: ISR and device-config offsets follow the notify word.
    let isr_offset = unsafe { ((OBJ + 16) as *const u64).read_volatile() } as usize;

    if mmio_map(device, common_bar, BAR as u64, true).is_err() {
        return 6;
    }
    let common = BAR + common_offset;
    let mut driver = Driver {
        device,
        common,
        notify: 0,
        isr: BAR + isr_offset,
        iova: 0,
        queue_size: 1,
        avail: 0,
        channels: [FREE_CHANNEL; MAX_CHANNELS],
    };

    // SAFETY: the BAR is mapped read/write; this thread is the only user.
    unsafe {
        driver.write_common8(CC_DEVICE_STATUS, 0);
        driver.write_common8(CC_DEVICE_STATUS, 1);
        driver.write_common8(CC_DEVICE_STATUS, 3);
        driver.write_common32(CC_DEV_FEATURE_SELECT, 0);
        let features_low = driver.common32(CC_DEV_FEATURE);
        driver.write_common32(CC_DEV_FEATURE_SELECT, 1);
        let features_high = driver.common32(CC_DEV_FEATURE);
        if features_high & 1 == 0 {
            fail(13);
        }
        if features_low & (1 << 9) == 0 {
            fail(23);
        }
        driver.write_common32(CC_DRV_FEATURE_SELECT, 0);
        driver.write_common32(CC_DRV_FEATURE, 1 << 9);
        let mut high = 1u32;
        if features_high & 2 != 0 {
            high |= 2;
        }
        driver.write_common32(CC_DRV_FEATURE_SELECT, 1);
        driver.write_common32(CC_DRV_FEATURE, high);
        driver.write_common8(CC_DEVICE_STATUS, 0x0b);
        if driver.common8(CC_DEVICE_STATUS) & 8 == 0 {
            fail(14);
        }
        if driver.common16(CC_NUM_QUEUES) == 0 {
            fail(15);
        }
        driver.write_common16(CC_QUEUE_SELECT, 0);
        let offered = driver.common16(CC_QUEUE_SIZE) as usize;
        if offered == 0 {
            fail(16);
        }
        let queue_size = offered.min(256) as u16;
        driver.write_common16(CC_QUEUE_SIZE, queue_size);
        driver.queue_size = queue_size as usize;
        driver.avail = 0;

        let iova = match dma_map(device, memory, 1, 4, true) {
            Ok(iova) => iova,
            Err(_) => fail(17),
        };
        driver.iova = iova;
        driver.write_common64(CC_QUEUE_DESC, iova);
        driver.write_common64(CC_QUEUE_DRIVER, iova + 0x1000);
        driver.write_common64(CC_QUEUE_DEVICE, iova + 0x2000);
        driver.write_common16(CC_QUEUE_ENABLE, 1);
        let notify_off = driver.common16(CC_QUEUE_NOTIFY_OFF) as usize;
        driver.notify = BAR + notify_offset + notify_multiplier * notify_off;

        core::ptr::write_volatile((AVAIL + 0) as *mut u16, 0);
        core::ptr::write_volatile((AVAIL + 2) as *mut u16, 0);
        core::ptr::write_volatile((USED + 0) as *mut u16, 0);
        core::ptr::write_volatile((USED + 2) as *mut u16, 0);
    }

    // Arm the line before the device can assert it.
    let _ = irq_wait(device, 1);
    // SAFETY: the BAR is mapped; enter the driver state.
    unsafe {
        driver.write_common8(CC_DEVICE_STATUS, 0x0f);
    }
    fence(Ordering::SeqCst);

    // Boot proof: read the host's sector 0, write sector 1, flush, read back.
    let mut read0 = [0u8; 16];
    let mut read1 = [0u8; 16];
    let data_iova = driver.iova + 0x3000 + REQ_DATA as u64;
    // SAFETY: the proof buffer is inside the DMA payload page.
    unsafe {
        for byte in core::slice::from_raw_parts_mut(
            (PAYLOAD + REQ_DATA) as *mut u8,
            512,
        ) {
            *byte = 0;
        }
    }
    // SAFETY: the payload page and descriptors are DMA-mapped.
    if unsafe { driver.submit(BLK_T_IN, 0, Some((data_iova, 512, true))) } != Ok(0) {
        fail(30);
    }
    // SAFETY: the device wrote 512 bytes to the proof buffer.
    unsafe {
        for (index, byte) in read0.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile((PAYLOAD + REQ_DATA + index) as *const u8);
        }
    }

    // SAFETY: the proof buffer is writable and DMA-mapped.
    unsafe {
        let buffer = core::slice::from_raw_parts_mut((PAYLOAD + REQ_DATA) as *mut u8, 512);
        for byte in buffer.iter_mut() {
            *byte = 0;
        }
        buffer[..WRITE_SIGNATURE.len()].copy_from_slice(WRITE_SIGNATURE);
    }
    if unsafe { driver.submit(BLK_T_OUT, 1, Some((data_iova, 512, false))) } != Ok(0) {
        fail(31);
    }
    if unsafe { driver.submit(BLK_T_FLUSH, 0, None) } != Ok(0) {
        fail(32);
    }
    if unsafe { driver.submit(BLK_T_IN, 1, Some((data_iova, 512, true))) } != Ok(0) {
        fail(33);
    }
    // SAFETY: the device wrote 512 bytes to the proof buffer.
    unsafe {
        for (index, byte) in read1.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile((PAYLOAD + REQ_DATA + index) as *const u8);
        }
    }
    if &read1 != WRITE_SIGNATURE {
        fail(34);
    }
    if &read0 != b"XERO-BLK-SECTOR0" {
        fail(35);
    }
    // Keep both proofs readable by the monitor after the data buffer is reused
    // for service requests.
    driver.record_proof(&read0, &read1, 4);
    let _ = write(b"xero: virtio block ok\n");

    // SAFETY: the driver owns the device and every registered window.
    unsafe { driver.service(&channels[..channel_count]) }
}

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    main(boot)
}
