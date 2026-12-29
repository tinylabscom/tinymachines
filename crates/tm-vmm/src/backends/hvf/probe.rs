//! Native HVF ownership. Raw Apple APIs do not cross this module.

#![expect(
    unsafe_code,
    reason = "Apple Hypervisor.framework and Darwin clock FFI and guest RAM ownership"
)]

use std::arch::{aarch64::vreinterpretq_u8_p128, asm};
use std::ffi::c_void;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use crate::ProbeError;

// Apple's VM instance is process-wide, and the vCPU must stay on its creating thread.
static VM_SLOT: Mutex<()> = Mutex::new(());
pub(super) const CODE: u64 = 0x4000_0000;
const GICD: u64 = 0x0800_0000;
const GICR: u64 = 0x080a_0000;
pub(super) const X0: u32 = 0;
pub(super) const PC: u32 = 31;
pub(super) const CPSR: u32 = 34;
pub(super) const EL1H_MASKED: u64 = 0x3c5;
const PROBE_VALUE: u64 = 0x544d;
const PROBE_CODE: [u32; 2] = [0xd28a_89a0, 0xd42a_89a0]; // mov x0, #0x544d; brk #0x544d

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VcpuExit {
    pub(super) reason: u32,
    pub(super) syndrome: u64,
    virtual_address: u64,
    pub(super) physical_address: u64,
}

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    fn hv_vm_get_max_vcpu_count(count: *mut u32) -> i32;
    fn hv_vm_create(config: *mut c_void) -> i32;
    fn hv_vm_destroy() -> i32;
    fn hv_vm_map(address: *mut c_void, ipa: u64, size: usize, flags: u64) -> i32;
    fn hv_gic_config_create() -> *mut c_void;
    fn hv_gic_get_distributor_base_alignment(alignment: *mut usize) -> i32;
    fn hv_gic_get_redistributor_base_alignment(alignment: *mut usize) -> i32;
    fn hv_gic_config_set_distributor_base(config: *mut c_void, address: u64) -> i32;
    fn hv_gic_config_set_redistributor_base(config: *mut c_void, address: u64) -> i32;
    fn hv_gic_create(config: *mut c_void) -> i32;
    fn hv_gic_get_spi_interrupt_range(base: *mut u32, count: *mut u32) -> i32;
    fn hv_gic_set_spi(intid: u32, level: bool) -> i32;
    fn hv_vcpu_create(cpu: *mut u64, exit: *mut *mut VcpuExit, config: *mut c_void) -> i32;
    fn hv_vcpu_destroy(cpu: u64) -> i32;
    fn hv_vcpu_set_reg(cpu: u64, register: u32, value: u64) -> i32;
    fn hv_vcpu_get_reg(cpu: u64, register: u32, value: *mut u64) -> i32;
    fn hv_vcpu_get_vtimer_offset(cpu: u64, offset: *mut u64) -> i32;
    fn hv_vcpu_set_sys_reg(cpu: u64, register: u16, value: u64) -> i32;
    fn hv_vcpu_get_sys_reg(cpu: u64, register: u16, value: *mut u64) -> i32;
    fn hv_vcpu_get_simd_fp_reg(cpu: u64, register: u32, value: *mut u128) -> i32;
    fn hv_vcpu_set_simd_fp_reg();
    fn hv_vcpu_set_vtimer_offset(cpu: u64, offset: u64) -> i32;
    fn hv_gic_get_icc_reg(cpu: u64, register: u16, value: *mut u64) -> i32;
    fn hv_gic_set_icc_reg(cpu: u64, register: u16, value: u64) -> i32;
    fn hv_gic_state_create() -> *mut c_void;
    fn hv_gic_state_get_size(state: *mut c_void, size: *mut usize) -> i32;
    fn hv_gic_state_get_data(state: *mut c_void, data: *mut c_void) -> i32;
    fn hv_gic_set_state(data: *const c_void, size: usize) -> i32;
    fn hv_vcpu_set_trap_debug_exceptions(cpu: u64, enabled: bool) -> i32;
    fn hv_vcpu_run(cpu: u64) -> i32;
    fn hv_vcpus_exit(cpus: *mut u64, count: u32) -> i32;
    fn os_release(object: *mut c_void);
}

fn status(operation: &'static str, code: i32) -> Result<(), ProbeError> {
    if code == 0 {
        Ok(())
    } else {
        Err(ProbeError {
            operation: operation.into(),
            status: Some(code),
        })
    }
}

pub(super) fn host_entropy<const N: usize>() -> Result<[u8; N], ProbeError> {
    let mut seed = [0_u8; N];
    // SAFETY: getentropy writes at most the provided writable bytes and
    // accepts buffers up to 256 bytes. No seed is exposed in diagnostics.
    if unsafe { libc::getentropy(seed.as_mut_ptr().cast(), seed.len()) } != 0 {
        return Err(failure("host entropy unavailable"));
    }
    Ok(seed)
}

pub(super) fn failure(operation: &'static str) -> ProbeError {
    ProbeError::new(operation)
}

pub(super) fn check_host() -> Result<(), ProbeError> {
    let mut count = 0;
    // SAFETY: an availability query before VM creation and a writable count.
    status("query HVF maximum vCPU count", unsafe {
        hv_vm_get_max_vcpu_count(&mut count)
    })?;
    if count == 0 {
        return Err(failure("HVF has no available vCPUs"));
    }
    Ok(())
}

pub(super) struct Ram {
    ptr: NonNull<c_void>,
    size: usize,
}

impl Ram {
    fn code() -> Result<Self, ProbeError> {
        let size = crate::host_page::host_page_size()
            .filter(|size| *size >= size_of_val(&PROBE_CODE))
            .ok_or_else(|| failure("host page size unavailable"))?;
        let mut ram = Self::allocate(size)?;
        for (offset, word) in PROBE_CODE.iter().enumerate() {
            ram.load(offset * size_of::<u32>(), &word.to_le_bytes())?;
        }
        Ok(ram)
    }

    pub(super) fn allocate(size: usize) -> Result<Self, ProbeError> {
        Self::map(size, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1)
    }

    /// Map the RAM at the start of `saved` copy-on-write: guest writes never
    /// reach the file. The caller has checked that the file holds `size` bytes.
    pub(super) fn copy_on_write(saved: &File, size: usize) -> Result<Self, ProbeError> {
        Self::map(size, libc::MAP_PRIVATE, saved.as_raw_fd())
    }

    pub(super) fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping holds `size` readable bytes for as long as `self`,
        // and no VM has it until `Machine::create` takes it over.
        unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>().as_ptr(), self.size) }
    }

    fn map(size: usize, flags: i32, fd: i32) -> Result<Self, ProbeError> {
        // SAFETY: a new private mapping at an address the kernel chooses. A file
        // mapping keeps its own reference to the file after the call.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(failure("could not allocate guest RAM"));
        }
        Ok(Self {
            ptr: NonNull::new(ptr).ok_or_else(|| failure("guest RAM mapped at address zero"))?,
            size,
        })
    }

    pub(super) fn load(&mut self, offset: usize, bytes: &[u8]) -> Result<(), ProbeError> {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.size)
        {
            return Err(failure("boot bytes do not fit in guest RAM"));
        }
        // SAFETY: exclusive, bounds-checked write before the RAM is mapped to a VM.
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.ptr.cast::<u8>().as_ptr().add(offset),
                bytes.len(),
            )
        };
        Ok(())
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        // SAFETY: the mapping was allocated by mmap and no VM retains it at this point.
        unsafe { libc::munmap(self.ptr.as_ptr(), self.size) };
    }
}

pub(super) struct Machine {
    ram: Option<Ram>,
    live: bool,
    _slot: MutexGuard<'static, ()>,
}

impl Machine {
    pub(super) fn create(ram: Ram, writable: bool) -> Result<Self, ProbeError> {
        let slot = VM_SLOT
            .try_lock()
            .map_err(|_| failure("process HVF VM slot unavailable"))?;
        // SAFETY: caller holds the process slot and uses the default Apple VM configuration.
        status("create HVF VM", unsafe { hv_vm_create(ptr::null_mut()) })?;
        let machine = Self {
            ram: Some(ram),
            live: true,
            _slot: slot,
        };
        let ram = machine
            .ram
            .as_ref()
            .ok_or_else(|| failure("guest RAM unavailable"))?;
        // SAFETY: RAM remains allocated until hv_vm_destroy succeeds. No host references
        // to the contents are exposed while HVF can access it.
        status("map HVF guest RAM", unsafe {
            hv_vm_map(
                ram.ptr.as_ptr(),
                CODE,
                ram.size,
                if writable { 0b111 } else { 0b101 },
            )
        })?;
        machine.gic()?;
        Ok(machine)
    }

    fn gic(&self) -> Result<(), ProbeError> {
        let mut dist_alignment = 0usize;
        let mut redist_alignment = 0usize;
        // SAFETY: the native VM exists; Apple writes sizes into these live usize outputs.
        status("query GIC distributor alignment", unsafe {
            hv_gic_get_distributor_base_alignment(&mut dist_alignment)
        })?;
        // SAFETY: as above, for the redistributor.
        status("query GIC redistributor alignment", unsafe {
            hv_gic_get_redistributor_base_alignment(&mut redist_alignment)
        })?;
        if !dist_alignment.is_power_of_two()
            || !redist_alignment.is_power_of_two()
            || GICD & (dist_alignment as u64 - 1) != 0
            || GICR & (redist_alignment as u64 - 1) != 0
        {
            return Err(failure("native GIC does not fit the probe address layout"));
        }
        // SAFETY: Apple returns an owned OS object, released after all GIC calls below.
        let config = NonNull::new(unsafe { hv_gic_config_create() })
            .ok_or_else(|| failure("allocate native GIC configuration"))?;
        let result = (|| {
            // SAFETY: config remains alive and both addresses have been checked for alignment.
            status("set GIC distributor base", unsafe {
                hv_gic_config_set_distributor_base(config.as_ptr(), GICD)
            })?;
            // SAFETY: same live configuration and validated layout.
            status("set GIC redistributor base", unsafe {
                hv_gic_config_set_redistributor_base(config.as_ptr(), GICR)
            })?;
            // SAFETY: called after creating the VM and before creating a vCPU.
            status("create native GIC", unsafe {
                hv_gic_create(config.as_ptr())
            })
        })();
        // SAFETY: release the single reference returned by hv_gic_config_create.
        unsafe { os_release(config.as_ptr()) };
        result
    }

    pub(super) fn destroy(&mut self) -> Result<(), ProbeError> {
        if self.live {
            // SAFETY: this is the only owner of the process VM and it has no running vCPU.
            status("destroy HVF VM", unsafe { hv_vm_destroy() })?;
            self.live = false;
        }
        Ok(())
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if self.destroy().is_err()
            && let Some(ram) = self.ram.take()
        {
            // An uncertain native mapping may still point at RAM. Keep it until process exit.
            std::mem::forget(ram);
        }
    }
}

pub(super) struct Vcpu {
    id: u64,
    exit: *mut VcpuExit,
    machine: Machine,
    live: bool,
}

impl Vcpu {
    pub(super) fn create(machine: Machine) -> Result<Self, ProbeError> {
        let mut id = 0;
        let mut exit = ptr::null_mut();
        // SAFETY: VM and GIC already exist; the output locations are valid until the call returns.
        status("create HVF vCPU", unsafe {
            hv_vcpu_create(&mut id, &mut exit, ptr::null_mut())
        })?;
        Ok(Self {
            id,
            exit,
            machine,
            live: true,
        })
    }

    fn execute_probe(&mut self) -> Result<(), ProbeError> {
        for (register, value) in [(PC, CODE), (CPSR, EL1H_MASKED), (X0, 0)] {
            self.set_reg(register, value)?;
        }
        // SAFETY: only this thread configures and enters the vCPU. BRK must exit to the host.
        status("enable HVF debug trap", unsafe {
            hv_vcpu_set_trap_debug_exceptions(self.id, true)
        })?;
        let exit = self.with_deadline(Duration::from_secs(1), |cpu| cpu.run())?;
        if exit.reason != 1 || exit.syndrome >> 26 != 0x3c || exit.syndrome & 0xffff != PROBE_VALUE
        {
            return Err(failure(
                "HVF vCPU did not report the expected guest breakpoint",
            ));
        }
        if self.reg(X0)? != PROBE_VALUE {
            return Err(failure("HVF guest did not write the expected value"));
        }
        Ok(())
    }

    pub(super) fn set_reg(&mut self, register: u32, value: u64) -> Result<(), ProbeError> {
        // SAFETY: this thread owns the live vCPU; register IDs are checked by the framework.
        status("set HVF vCPU register", unsafe {
            hv_vcpu_set_reg(self.id, register, value)
        })
    }

    pub(super) fn set_sys(&mut self, register: u16, value: u64) -> Result<(), ProbeError> {
        // SAFETY: this thread owns the live vCPU; register IDs are checked by the framework.
        status("set HVF vCPU system register", unsafe {
            hv_vcpu_set_sys_reg(self.id, register, value)
        })
    }

    pub(super) fn reg(&self, register: u32) -> Result<u64, ProbeError> {
        let mut value = 0;
        // SAFETY: read a live vCPU's register into a writable local on the owning thread.
        status("read HVF vCPU register", unsafe {
            hv_vcpu_get_reg(self.id, register, &mut value)
        })?;
        Ok(value)
    }

    pub(super) fn vtimer_offset(&self) -> Result<u64, ProbeError> {
        let mut offset = 0;
        // SAFETY: this thread owns the live vCPU and the result points to
        // writable local storage.
        status("query HVF virtual timer offset", unsafe {
            hv_vcpu_get_vtimer_offset(self.id, &mut offset)
        })?;
        Ok(offset)
    }

    pub(super) fn set_vtimer_offset(&mut self, offset: u64) -> Result<(), ProbeError> {
        // SAFETY: this thread owns the live vCPU.
        status("set HVF virtual timer offset", unsafe {
            hv_vcpu_set_vtimer_offset(self.id, offset)
        })
    }

    pub(super) fn sys(&self, register: u16) -> Result<u64, ProbeError> {
        let mut value = 0;
        // SAFETY: read a live vCPU's register into a writable local on the owning thread.
        status("read HVF vCPU system register", unsafe {
            hv_vcpu_get_sys_reg(self.id, register, &mut value)
        })?;
        Ok(value)
    }

    pub(super) fn simd(&self, register: u32) -> Result<u128, ProbeError> {
        let mut value = 0;
        // SAFETY: a u128 has the size and alignment of the vector Apple writes,
        // and this thread owns the live vCPU.
        status("read HVF vCPU vector register", unsafe {
            hv_vcpu_get_simd_fp_reg(self.id, register, &mut value)
        })?;
        Ok(value)
    }

    pub(super) fn set_simd(&mut self, register: u32, value: u128) -> Result<(), ProbeError> {
        let mut result = self.id;
        // SAFETY: the C call takes the vector in v0, which stable Rust cannot
        // declare. Every register the C ABI lets it change is marked, and this
        // thread owns the live vCPU.
        unsafe {
            asm!(
                "blr {call}",
                call = in(reg) hv_vcpu_set_simd_fp_reg as *const (),
                inout("x0") result,
                in("w1") register,
                in("v0") vreinterpretq_u8_p128(value),
                clobber_abi("C"),
            );
        }
        status("set HVF vCPU vector register", result as i32)
    }

    pub(super) fn icc(&self, register: u16) -> Result<u64, ProbeError> {
        let mut value = 0;
        // SAFETY: the GIC exists; read into a writable local on the owning thread.
        status("read HVF GIC CPU register", unsafe {
            hv_gic_get_icc_reg(self.id, register, &mut value)
        })?;
        Ok(value)
    }

    pub(super) fn set_icc(&mut self, register: u16, value: u64) -> Result<(), ProbeError> {
        // SAFETY: the GIC exists and this thread owns the live vCPU.
        status("set HVF GIC CPU register", unsafe {
            hv_gic_set_icc_reg(self.id, register, value)
        })
    }

    /// Apple's opaque interrupt controller state, without its CPU registers.
    pub(super) fn gic_state(&self) -> Result<Vec<u8>, ProbeError> {
        // SAFETY: the only vCPU is not running. Returns one owned object or null.
        let state = NonNull::new(unsafe { hv_gic_state_create() })
            .ok_or_else(|| failure("HVF GIC state cannot be saved"))?;
        let result = (|| {
            let mut size = 0;
            // SAFETY: the state object is live and the size is a writable local.
            status("query HVF GIC state size", unsafe {
                hv_gic_state_get_size(state.as_ptr(), &mut size)
            })?;
            let mut data = vec![0; size];
            // SAFETY: the buffer has exactly the size Apple asked for.
            status("read HVF GIC state", unsafe {
                hv_gic_state_get_data(state.as_ptr(), data.as_mut_ptr().cast())
            })?;
            Ok(data)
        })();
        // SAFETY: release the single reference returned by hv_gic_state_create.
        unsafe { os_release(state.as_ptr()) };
        result
    }

    /// Must follow vCPU creation and precede its first run.
    pub(super) fn set_gic_state(&mut self, state: &[u8]) -> Result<(), ProbeError> {
        // SAFETY: Apple reads `state.len()` borrowed bytes and checks their version.
        status("restore HVF GIC state", unsafe {
            hv_gic_set_state(state.as_ptr().cast(), state.len())
        })
    }

    pub(super) fn with_deadline<T>(
        &mut self,
        timeout: Duration,
        operation: impl FnOnce(&mut Self) -> Result<T, ProbeError>,
    ) -> Result<T, ProbeError> {
        let id = self.id;
        let start = std::time::Instant::now();
        std::thread::scope(|scope| {
            let (done, stop) = std::sync::mpsc::channel();
            let watchdog = std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    if matches!(
                        stop.recv_timeout(timeout.saturating_sub(start.elapsed())),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        let mut id = id;
                        // SAFETY: cross-thread cancellation is allowed for a live vCPU ID.
                        // The owner joins before destroying the vCPU. HVF also latches
                        // cancellation for the next run if no run is active at this instant.
                        status("cancel native HVF vCPU", unsafe {
                            hv_vcpus_exit(&mut id, 1)
                        })?;
                    }
                    Ok(())
                })
                .map_err(|_| failure("could not start HVF probe watchdog"))?;
            let result = operation(self);
            let _ = done.send(());
            let watchdog_result = watchdog
                .join()
                .map_err(|_| failure("HVF probe watchdog failed"))?;
            result.and_then(|value| watchdog_result.map(|()| value))
        })
    }

    pub(super) fn run(&mut self) -> Result<VcpuExit, ProbeError> {
        // SAFETY: vCPU is live on this thread. No host code touches guest RAM concurrently.
        status("run native HVF vCPU", unsafe { hv_vcpu_run(self.id) })?;
        // SAFETY: Apple owns the exit record for this live vCPU; no further run is active.
        unsafe { self.exit.as_ref() }
            .copied()
            .ok_or_else(|| failure("HVF exit unavailable"))
    }

    pub(super) fn ram(&mut self) -> Result<&mut [u8], ProbeError> {
        let ram = self
            .machine
            .ram
            .as_mut()
            .ok_or_else(|| failure("HVF guest RAM unavailable"))?;
        // SAFETY: the one vCPU is not running and the mutable borrow prevents using
        // `run` until this borrow ends. The mapping has no other device or host accessor.
        Ok(unsafe { std::slice::from_raw_parts_mut(ram.ptr.cast::<u8>().as_ptr(), ram.size) })
    }

    pub(super) fn check_spi(&self, intid: u32) -> Result<(), ProbeError> {
        let (mut base, mut count) = (0, 0);
        // SAFETY: the GIC exists and both outputs are writable u32 locals.
        status("query HVF GIC SPI range", unsafe {
            hv_gic_get_spi_interrupt_range(&mut base, &mut count)
        })?;
        if intid.checked_sub(base).is_none_or(|offset| offset >= count) {
            return Err(failure("virtio interrupt outside the HVF GIC range"));
        }
        Ok(())
    }

    pub(super) fn set_spi(&self, intid: u32, level: bool) -> Result<(), ProbeError> {
        // SAFETY: the GIC exists and the vCPU is stopped on this thread. No MSI range is configured.
        status("set HVF GIC SPI level", unsafe {
            hv_gic_set_spi(intid, level)
        })
    }

    fn destroy_cpu(&mut self) -> Result<(), ProbeError> {
        if self.live {
            // SAFETY: this thread owns the vCPU and execute_probe joined the cancellation thread.
            status("destroy HVF vCPU", unsafe { hv_vcpu_destroy(self.id) })?;
            self.live = false;
        }
        Ok(())
    }

    pub(super) fn destroy(&mut self) -> Result<(), ProbeError> {
        self.destroy_cpu()?;
        self.machine.destroy()
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        let _ = self.destroy();
    }
}

pub(super) fn probe() -> Result<(), ProbeError> {
    let mut cpu = Vcpu::create(Machine::create(Ram::code()?, false)?)?;
    let result = cpu.execute_probe();
    cpu.destroy()?;
    result
}

#[cfg(test)]
#[test]
fn guest_ram_refuses_unmappable_sizes_and_out_of_range_loads() {
    let refusal = |error: ProbeError| error.operation;
    assert_eq!(
        Ram::allocate(usize::MAX).map(drop).map_err(refusal),
        Err("could not allocate guest RAM".into())
    );
    let mut ram = Ram::allocate(4096).expect("one page");
    assert!(ram.load(4094, &[1, 2]).is_ok());
    for offset in [4095, usize::MAX] {
        assert_eq!(
            ram.load(offset, &[1, 2]).map_err(refusal),
            Err("boot bytes do not fit in guest RAM".into())
        );
    }
}

#[repr(C)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

unsafe extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

/// Read the Darwin monotonic counter in the virtual timer's tick units.
pub fn host_ticks() -> u64 {
    // SAFETY: reads the system counter without arguments or writable memory.
    unsafe { mach_absolute_time() }
}

/// Convert elapsed Darwin counter ticks to nanoseconds.
///
/// # Errors
/// Refuses an unavailable timebase or a duration exceeding `u64` nanoseconds.
pub fn ticks_to_nanos(ticks: u64) -> std::io::Result<u64> {
    let mut scale = MachTimebase { numer: 0, denom: 0 };
    // SAFETY: `scale` is writable storage matching the Darwin ABI.
    let result = unsafe { mach_timebase_info(&mut scale) };
    if result != 0 || scale.numer == 0 || scale.denom == 0 {
        return Err(std::io::Error::other("native timebase unavailable"));
    }
    u64::try_from(u128::from(ticks) * u128::from(scale.numer) / u128::from(scale.denom))
        .map_err(std::io::Error::other)
}
