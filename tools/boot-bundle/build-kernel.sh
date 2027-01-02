#!/usr/bin/env bash
# Build only the upstream Linux Image; signing the TinyMachines boot bundle is separate.
set -euo pipefail
export LC_ALL=C TZ=UTC

usage() {
    echo "usage on x86_64 or aarch64 Linux: bash $0 SOURCE.tar.xz SOURCE.tar.sign TRUSTED_KEYRING NEW_OUTPUT_DIR [--builder|--image] [--arch arm64|x86_64]" >&2
    exit 2
}
host=$(uname -m)
[[ $# -ge 4 && $(uname -s) == Linux && ( $host == x86_64 || $host == aarch64 ) ]] || usage
arch=arm64
profile=workload
case $#:${5:-} in
    4:) ;;
    5:--builder | 5:--image) profile=${5#--} ;;
    6:--arch) arch=$6 ;;
    7:--builder | 7:--image) [[ $6 == --arch ]] || usage; profile=${5#--} arch=$7 ;;
    *) usage ;;
esac
case $arch:$host in
    arm64:*) target=Image built=arch/arm64/boot/Image ;;
    x86_64:x86_64) target=vmlinux built=vmlinux ;;
    x86_64:*) echo "the x86_64 kernel builds only on an x86_64 host" >&2; exit 2 ;;
    *) usage ;;
esac

source_tar=$(realpath -e -- "$1")
signature=$(realpath -e -- "$2")
keyring=$(realpath -e -- "$3")
output=$(realpath -m -- "$4")
# Read reviewed release data, not shell code. The detached signature and the
# caller's keyring do not get to select or change the expected signer.
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
pins=$script_dir/pins.txt # a build VM gets it beside this script
[[ -f $pins ]] || pins=$script_dir/../pins.txt
mapfile -t kernel_pin < <(grep '^linux ' "$pins")
if (( ${#kernel_pin[@]} != 1 )) ||
   [[ ! ${kernel_pin[0]} =~ ^linux\ ([0-9]+\.[0-9]+\.[0-9]+)\ sha256:([a-f0-9]{64})\ ([A-F0-9]{40})$ ]]; then
    echo "invalid Linux kernel pin: expected version, SHA-256 and signer fingerprint" >&2
    exit 2
fi
version=${BASH_REMATCH[1]}
source_sha256=${BASH_REMATCH[2]}
signer=${BASH_REMATCH[3]}
jobs=${JOBS:-$(nproc)}
[[ $jobs =~ ^[1-9][0-9]*$ ]] || { echo "JOBS must be a positive integer" >&2; exit 2; }

mkdir -- "$output"
mkdir -- "$output/source" "$output/kbuild" "$output/gpg"
chmod 700 "$output/gpg"
printf '%s  %s\n' "$source_sha256" "$source_tar" | sha256sum -c -

# Upstream signs the uncompressed tar stream, not the transport encoding.
xz -dc -- "$source_tar" | gpgv --homedir "$output/gpg" --keyring "$keyring" \
    --status-fd 1 "$signature" - > "$output/source-signature.txt"
grep -Fq "[GNUPG:] VALIDSIG $signer " "$output/source-signature.txt" || {
    echo "kernel release signer does not match the independently pinned fingerprint" >&2
    exit 1
}
tar -xJf "$source_tar" --no-same-owner --no-same-permissions \
    --strip-components=1 -C "$output/source"

# An x86_64 host uses Debian's pinned GCC 12, cross-compiling for arm64; an
# aarch64 host builds arm64 natively.
export ARCH=$arch
cc=gcc-12
ld=ld
if [[ $arch:$host == arm64:x86_64 ]]; then
    export CROSS_COMPILE=aarch64-linux-gnu-
    cc=aarch64-linux-gnu-gcc-12
    ld=aarch64-linux-gnu-ld
elif [[ $host == aarch64 ]]; then
    cc=gcc
fi
export SOURCE_DATE_EPOCH=1796515677
export KBUILD_BUILD_USER=tinymachines KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
KBUILD_BUILD_TIMESTAMP=$(date -u -d "@$SOURCE_DATE_EPOCH")
export KBUILD_BUILD_TIMESTAMP
build=(make --no-print-directory -C "$output/source" "O=$output/kbuild" CC=$cc)
config=("$output/source/scripts/config" --file "$output/kbuild/.config")

"${build[@]}" tinyconfig
# The pinned Linux networking core fails to link without INET. Keep its loopback
# stack, but disable NETDEVICES; the HVF machine must still not expose a NIC.
required=(BINFMT_ELF BINFMT_SCRIPT BLK_DEV_INITRD BLOCK DEVTMPFS
    CRYPTO CRYPTO_SHA512 CRYPTO_USER_API_HASH INET MEMFD_CREATE MULTIUSER NET
    PRINTK PROC_FS SHMEM SYSFS TMPFS TTY
    VSOCKETS VIRTIO VIRTIO_MENU VIRTIO_MMIO VIRTIO_VSOCKETS VIRTIO_BLK)
# The init refuses to run an app it cannot filter.
required+=(SECCOMP SECCOMP_FILTER)
# Ordinary programs make Unix sockets and socket pairs for their own use.
required+=(UNIX)
# A Firecracker guest checks its own software disks: the kernel builds the
# dm-verity devices from the command line and mounts their ext4.
required+=(MD BLK_DEV_DM DM_INIT DM_VERITY EXT4_FS)
# A volume is ext4 on dm-crypt with AES-XTS, so the host holds only ciphertext.
required+=(DM_CRYPT CRYPTO_AES CRYPTO_XTS)
# The guest hashes the app before it runs it. Each branch adds that CPU's own SHA-512
# code, which also does SHA-384, because the generic C is much slower at -Os.
if [[ $arch == arm64 ]]; then
    required+=(ARM_GIC_V3 ARM_ARCH_TIMER CRYPTO_SHA512_ARM64_CE CRYPTO_AES_ARM64_CE_BLK)
    console=SERIAL_AMBA_PL011_CONSOLE
    optional=(BLK_DEV SERIAL_AMBA_PL011)
    unused=()
else
    # Firecracker describes its virtio-mmio devices through ACPI, which Linux
    # only initializes with PCI support built in. No PCI bus is exposed.
    required+=(64BIT HYPERVISOR_GUEST PARAVIRT KVM_GUEST ACPI PCI CRYPTO_SHA512_SSSE3 CRYPTO_AES_NI_INTEL)
    console=SERIAL_8250_CONSOLE
    optional=(BLK_DEV SERIAL_8250)
    # ACPI and PCI turn these on by default. Table upgrade would also let an
    # initramfs replace the host's ACPI tables.
    unused=(ACPI_PROCESSOR ACPI_AC ACPI_BATTERY ACPI_BUTTON ACPI_FAN ACPI_THERMAL
        ACPI_TABLE_UPGRADE PCIEASPM PCI_QUIRKS)
fi
if [[ $profile == builder ]]; then
    # The base is an ext4 block device (enabled above). Local Unix sockets and Linux
    # namespaces are needed by the isolated builder toolchain, not workloads.
    required+=(NAMESPACES USER_NS PID_NS UTS_NS IPC_NS NET_NS SYSVIPC
        ADVISE_SYSCALLS EPOLL EVENTFD FILE_LOCKING FUTEX INOTIFY_USER
        MEMBARRIER OVERLAY_FS POSIX_TIMERS SIGNALFD TIMERFD TMPFS_XATTR)
elif [[ $profile == image ]]; then
    # A program that runs on a container image's filesystem gets what ordinary
    # Linux programs expect, but no user or network namespaces.
    required+=(NAMESPACES PID_NS IPC_NS SYSVIPC ADVISE_SYSCALLS EPOLL EVENTFD FILE_LOCKING
        FUTEX INOTIFY_USER MEMBARRIER OVERLAY_FS POSIX_TIMERS SIGNALFD TIMERFD TMPFS_XATTR)
fi
for symbol in "${required[@]}" "${optional[@]}" "$console"; do
    "${config[@]}" --enable "$symbol"
done
for symbol in MODULES NETDEVICES IPV6 DEBUG_INFO DEBUG_INFO_BTF PM SWAP WIRELESS INPUT VT HID "${unused[@]}"; do
    "${config[@]}" --disable "$symbol"
done
[[ $profile != image ]] || "${config[@]}" --disable USER_NS --disable NET_NS
"${build[@]}" olddefconfig
for symbol in "${required[@]}" "$console"; do
    grep -qxF "CONFIG_${symbol}=y" "$output/kbuild/.config" || {
        echo "required built-in CONFIG_${symbol} was not selected" >&2
        exit 1
    }
done
# Nothing a headless VM does not use may be built in. Add to this list, never
# remove from it, when a feature is found that these machines cannot need.
denied='MODULES|NETDEVICES|IPV6|WLAN|WIRELESS|CFG80211|BT|USB_SUPPORT|USB|SOUND|DRM|FB|VT|INPUT|HID|SCSI|ATA|NVME|MMC|SPI|I2C|GPIO|PM|CPU_FREQ|CPU_IDLE|SWAP|KPROBES|FTRACE|PROFILING|KALLSYMS|SUSPEND|HIBERNATION'
# DEBUG_KERNEL is not listed: EXPERT selects it and it only reveals menu entries;
# the debugging features themselves (DEBUG_FS, KPROBES, FTRACE, ...) are denied.
denied+='|NETFILTER|XFRM|RFKILL|BPF_SYSCALL|SECURITY|AUDIT|KEXEC|CRASH_DUMP|MAGIC_SYSRQ|DEBUG_FS|IKCONFIG|CGROUPS'
denied+='|WATCHDOG|RTC_CLASS|HW_RANDOM|NFS_FS|FUSE_FS|VFAT_FS|ISO9660_FS'
# x86_64 needs ACPI and PCI for device discovery, and its Kconfig always selects
# PERF_EVENTS. It must still leave out what it disabled above.
if [[ $arch == arm64 ]]; then
    denied+='|PCI|ACPI|PERF_EVENTS'
else
    denied+=$(printf '|%s' "${unused[@]}")
fi
[[ $profile != image ]] || denied+='|USER_NS|NET_NS'
if grep -Eq "^CONFIG_($denied)=[ym]\$" "$output/kbuild/.config"; then
    echo "kernel enables a feature these machines must not have" >&2
    grep -E "^CONFIG_($denied)=[ym]\$" "$output/kbuild/.config" >&2
    exit 1
fi

"${build[@]}" -j "$jobs" "$target"
install -m 0644 "$output/kbuild/$built" "$output/$target"
install -m 0644 "$output/kbuild/.config" "$output/kernel.config"
{
    printf 'source=https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-%s.tar.xz\n' "$version"
    printf 'source_sha256=%s\nsource_signer=%s\nsource_date_epoch=%s\n' \
        "$source_sha256" "$signer" "$SOURCE_DATE_EPOCH"
    if [[ $profile != workload ]]; then printf 'profile=%s\n' "$profile"; fi
    printf 'cc=%s\n' "$($cc -dumpfullversion)"
    $ld --version
    cd -- "$output"
    printf 'image_bytes=%s\n' "$(wc -c < "$target")"
    sha256sum "$target" kernel.config source-signature.txt
} > "$output/kernel.provenance"
printf 'Built verified-source %s Linux kernel: %s\n' "$arch" "$output/$target"
