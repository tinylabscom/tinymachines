//! A hostile or cooperative arm64 guest assembled in the test: straight-line
//! MMIO and PSCI instructions, with its virtqueues prepared in the initramfs.
//! This drives the real VMM exit handling and device models without Linux.

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Guest address of the initramfs, where the shared virtqueue memory lives.
const SHARED: u64 = 0x4080_0000;
pub const SHARED_BYTES: usize = 0x30000;
pub const VSOCK: u64 = 0x0a00_0000;
pub const BASE_DISK: u64 = 0x0a00_1000;
pub const SCRATCH_DISK: u64 = 0x0a00_2000;
pub const UART: u64 = 0x0900_0000;
const UNMAPPED: u64 = 0x1000_0000;
const RING: u16 = 8;

pub const REQUEST: u16 = 1;
pub const SHUTDOWN: u16 = 4;
pub const RW: u16 = 5;

pub const PSCI_VERSION: u64 = 0x8400_0000;
pub const PSCI_FEATURES: u64 = 0x8400_000a;
pub const SYSTEM_OFF: u64 = 0x8400_0008;
pub const SYSTEM_RESET: u64 = 0x8400_0009;

/// A device tree the diagnostic entry accepts; this guest never reads it.
pub fn device_tree() -> [u8; 40] {
    let mut tree = [0; 40];
    tree[..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
    tree
}

pub struct Guest {
    code: Vec<u32>,
    /// The initramfs bytes handed to the VMM.
    pub shared: Vec<u8>,
    sent: u16,
}

impl Guest {
    pub fn new() -> Self {
        Self {
            code: Vec::new(),
            shared: vec![0; SHARED_BYTES],
            sent: 0,
        }
    }

    /// An uncompressed arm64 Image whose entry branches over its header.
    pub fn image(&self) -> Vec<u8> {
        let mut image = vec![0; 64];
        image[..4].copy_from_slice(&0x1400_0010_u32.to_le_bytes());
        image[56..60].copy_from_slice(b"ARM\x64");
        for word in &self.code {
            image.extend_from_slice(&word.to_le_bytes());
        }
        let len = image.len() as u64;
        image[16..24].copy_from_slice(&len.to_le_bytes());
        image
    }

    fn load(&mut self, register: u32, value: u64) {
        for half in 0..4_u32 {
            let opcode: u32 = if half == 0 { 0xd280_0000 } else { 0xf280_0000 };
            let bits = ((value >> (16 * half)) & 0xffff) as u32;
            self.code.push(opcode | half << 21 | bits << 5 | register);
        }
    }

    pub fn raw(&mut self, instruction: u32) {
        self.code.push(instruction);
    }

    /// 32-bit store of `value` to `address`.
    pub fn write(&mut self, address: u64, value: u32) {
        self.load(1, address);
        self.load(2, u64::from(value));
        self.raw(0xb900_0022); // str w2, [x1]
    }

    /// 8-bit store, which no virtio register accepts.
    pub fn write_byte(&mut self, address: u64, value: u8) {
        self.load(1, address);
        self.load(2, u64::from(value));
        self.raw(0x3900_0022); // strb w2, [x1]
    }

    /// Leave an unmistakable VM exit unless x2 equals `expected`.
    fn expect_x2(&mut self, expected: u64) {
        self.load(4, expected);
        self.raw(0xeb04_005f); // cmp x2, x4
        self.raw(0x5400_00c0); // b.eq past the trap
        self.fault();
    }

    pub fn expect_read(&mut self, address: u64, expected: u32) {
        self.load(1, address);
        self.raw(0xb940_0022); // ldr w2, [x1]
        self.expect_x2(u64::from(expected));
    }

    /// Copy `len` bytes of guest RAM. Offsets are into the shared memory.
    #[allow(dead_code, reason = "used by tm-build, which includes this module")]
    pub fn copy(&mut self, from: usize, to: usize, len: u32) {
        self.load(1, SHARED + from as u64);
        self.load(3, SHARED + to as u64);
        for index in 0..len {
            self.raw(0x3940_0022 | index << 10); // ldrb w2, [x1, #index]
            self.raw(0x3900_0062 | index << 10); // strb w2, [x3, #index]
        }
    }

    /// A store outside RAM and every device.
    pub fn fault(&mut self) {
        self.load(3, UNMAPPED);
        self.raw(0xb900_007f); // str wzr, [x3]
    }

    pub fn call(&mut self, function: u64, argument: u64) {
        self.load(0, function);
        self.load(1, argument);
        self.raw(0xd400_0002); // hvc #0
    }

    pub fn call_expecting(&mut self, function: u64, argument: u64, reply: u64) {
        self.call(function, argument);
        self.raw(0xaa00_03e2); // mov x2, x0
        self.expect_x2(reply);
    }

    pub fn power_off(&mut self) {
        self.call(SYSTEM_OFF, 0);
        self.hang();
    }

    pub fn hang(&mut self) {
        self.raw(0x1400_0000); // b .
    }

    /// Compute for a while without exiting.
    pub fn delay(&mut self, iterations: u64) {
        self.load(5, iterations);
        self.raw(0xf100_04a5); // subs x5, x5, #1
        self.raw(0x54ff_ffe1); // b.ne -4
    }

    fn rings(device: u64, queue: usize) -> [usize; 3] {
        let base = (device - VSOCK) as usize * 4 + (queue + 1) * 0x1000;
        [base, base + 0x100, base + 0x200]
    }

    fn descriptor(&mut self, table: usize, index: usize, at: usize, len: usize, flags: u16) {
        let entry = table + index * 16;
        self.shared[entry..entry + 8].copy_from_slice(&(SHARED + at as u64).to_le_bytes());
        self.shared[entry + 8..entry + 12].copy_from_slice(&(len as u32).to_le_bytes());
        self.shared[entry + 12..entry + 14].copy_from_slice(&flags.to_le_bytes());
        self.shared[entry + 14..entry + 16].copy_from_slice(&(index as u16 + 1).to_le_bytes());
    }

    fn queue_registers(&mut self, device: u64, queue: usize) {
        let [desc, avail, used] = Self::rings(device, queue);
        for (offset, value) in [
            (0x30, queue as u64),
            (0x38, u64::from(RING)),
            (0x80, SHARED + desc as u64),
            (0x90, SHARED + avail as u64),
            (0xa0, SHARED + used as u64),
            (0x44, 1),
        ] {
            self.write(device + offset, value as u32);
        }
    }

    /// Negotiate the three vsock queues and offer six receive buffers.
    pub fn open_vsock(&mut self) {
        for (offset, value) in [(0x70, 1), (0x70, 3), (0x24, 1), (0x20, 1), (0x70, 11)] {
            self.write(VSOCK + offset, value);
        }
        let [desc, avail, _] = Self::rings(VSOCK, 0);
        for index in 0..6 {
            self.descriptor(desc, index, 0x10000 + index * 0x1000, 0x1000, 2);
            self.shared[avail + 4 + index * 2] = index as u8;
        }
        self.shared[avail + 2] = 6;
        // The transmit queue asks for no completion interrupts.
        self.shared[Self::rings(VSOCK, 1)[1]] = 1;
        for queue in 0..3 {
            self.queue_registers(VSOCK, queue);
        }
        self.write(VSOCK + 0x70, 15);
    }

    /// Publish one vsock packet and notify the device.
    pub fn send(&mut self, op: u16, flags: u32, data: &[u8]) {
        let index = usize::from(self.sent);
        self.sent += 1;
        let at = 0x20000 + index * 0x1000;
        let mut packet = Vec::new();
        packet.extend_from_slice(&3_u64.to_le_bytes());
        packet.extend_from_slice(&2_u64.to_le_bytes());
        for word in [7777, 4050, data.len() as u32] {
            packet.extend_from_slice(&word.to_le_bytes());
        }
        packet.extend_from_slice(&1_u16.to_le_bytes());
        packet.extend_from_slice(&op.to_le_bytes());
        for word in [flags, 4096, 0] {
            packet.extend_from_slice(&word.to_le_bytes());
        }
        packet.extend_from_slice(data);
        self.shared[at..at + packet.len()].copy_from_slice(&packet);
        let [desc, avail, _] = Self::rings(VSOCK, 1);
        self.descriptor(desc, index, at, packet.len(), 0);
        self.shared[avail + 4 + index * 2] = index as u8;
        self.load(1, SHARED + avail as u64 + 2);
        self.load(2, u64::from(self.sent));
        self.raw(0x7900_0022); // strh w2, [x1]
        // Acknowledge earlier receive interrupts before notifying.
        self.write(VSOCK + 0x64, 1);
        self.write(VSOCK + 0x50, 1);
    }

    /// One block request: header, 512 data bytes unless flushing, status.
    pub fn block_request(&mut self, device: u64, kind: u32, fill: u8) {
        let features = if device == SCRATCH_DISK {
            1 << 9
        } else {
            1 << 5
        };
        self.request(device, features, kind, fill);
    }

    /// Read a block of a read-only disk, whichever slot it is in.
    pub fn read_only_request(&mut self, device: u64) {
        self.request(device, 1 << 5, 0, 0);
    }

    fn request(&mut self, device: u64, features: u32, kind: u32, fill: u8) {
        for (offset, value) in [(0x70, 1), (0x70, 3), (0x20, features), (0x24, 1), (0x20, 1)] {
            self.write(device + offset, value);
        }
        self.write(device + 0x70, 11);
        let [desc, avail, _] = Self::rings(device, 0);
        let area = desc + 0x400;
        self.shared[area..area + 4].copy_from_slice(&kind.to_le_bytes());
        self.shared[area + 0x40..area + 0x240].fill(fill);
        self.descriptor(desc, 0, area, 16, 1);
        let data_flags = if kind == 1 { 1 } else { 3 };
        self.descriptor(desc, 1, area + 0x40, 512, data_flags);
        self.descriptor(desc, 2, area + 0x300, 1, 2);
        self.shared[avail + 2] = 1;
        self.queue_registers(device, 0);
        self.write(device + 0x70, 15);
        self.write(device + 0x50, 0);
        self.write(device + 0x64, 1);
    }
}

/// Re-run `test` in an entitled copy of this test executable. Returns true
/// only inside that copy, where the caller does the native work.
pub fn entitled_child(test: &str) -> bool {
    const CHILD: &str = "TM_NATIVE_GUEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("tm-guest-{test}-{id}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("private directory");
    let binary: PathBuf = dir.join("native-guest");
    fs::copy(std::env::current_exe().expect("test binary"), &binary).expect("copy");
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tm-vmm/examples/hvf.entitlements"
        ))
        .arg(&binary)
        .output()
        .expect("codesign");
    assert!(signed.status.success(), "{signed:?}");
    let ran = Command::new(binary)
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .output();
    let _ = fs::remove_dir_all(&dir);
    let ran = ran.expect("entitled child");
    assert!(
        ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("1 passed"),
        "{ran:?}"
    );
    false
}
