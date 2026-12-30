# Input reaching a running program: measurements

Task 0 of [stdin-streaming.md](stdin-streaming.md), 2026-12-30. A throwaway prototype, not merged:
the guest asks for a chunk, the host answers from its own stdin, and the guest asks again once the
program's pipe has taken it. `window` is how many requests are outstanding. A chunk is at most
65,495 bytes, the largest frame.

## Results

MB/s is 10^6 bytes per second, median of three runs, timed on the host from the guest's first request
to the program's exit (launch and receipt left out). Zeros are 1 GiB, random is 256 MiB of
`/dev/urandom`. `head -c 1073741824 /dev/zero` into a byte counter printed `1073741824` on all four.

| Backend | Input | Window 1 | Window 4 | Window 16 | One line there and back, ms |
| --- | --- | --- | --- | --- | --- |
| Firecracker x86_64, Intel | random | 21 | 70 | 69 | 2.2 |
| | zeros | 52 | 99 | 100 | |
| Firecracker x86_64, AMD | random | 39 | 135 | 74 | 2.1 |
| | zeros | 58 | 109 | 110 | |
| Firecracker arm64, Raspberry Pi 4 | random | 14 | 26 | 26 | 2.4 |
| | zeros | 42 | 65 | 66 | |
| HVF, Apple M4 Max (**heavily loaded**) | random | 6 | 5 | 7 | 3.5 |
| | zeros | 191 | 95 | 248 | |

The line time is the median of nine runs' medians (three per window, 200 lines each, 20 ms apart,
first line dropped). The window made no consistent difference to it. Run medians ranged: Intel 2.19
to 2.21, AMD 1.16 to 2.18, Pi 2.38 to 2.90, Mac 2.35 to 7.15. The worst run's p90 was 40 ms on the
Mac and at most 3.3 ms elsewhere.

Spread of the three throughput runs:

- Pi: under 1%. Intel and AMD zeros: under 2%.
- AMD random: window 4 71 to 158, window 16 60 to 159. Its 135 against 74 is not a real difference.
- Intel random: window 1 19 to 31, window 16 67 to 87.
- Mac zeros: window 4 39 to 263, window 16 29 to 255. These say nothing about the window.

## Conditions

- Intel i5-13500, Linux 7.0.0, NVMe; AMD Ryzen 5 3600, Linux 6.1.0, hard disks. Both are CI runners;
  these runs started with no CI job and load under 1.9.
- Raspberry Pi 4, Linux 6.18.50, SD card, no CI job. 62 C after the run; the firmware flag showed a
  soft temperature limit had been hit since boot, not at the time of reading.
- Mac, macOS 27.3, 16 cores, with other builds and tests running: 1-minute load average from 5 at the start to over 100 during these
  runs. No quiet window came in several hours. Treat every HVF figure as a floor, not a result.
- Firecracker 1.19.0. Kernels built from the pinned source; bases sealed locally.

## What the numbers are limited by

- **One frame per host loop turn.** The prototype keeps the existing exchange loop, which holds one
  outgoing frame and then runs a mailbox slice (HVF: up to 5 ms of guest; Firecracker: a 1 ms sleep
  when nothing has arrived). A larger window can only hide the guest's request delay, so "16 is no
  better than 4" may be this loop and not vsock. A host that queues several frames per turn was not
  measured.
- HVF random being 30 times slower than zeros fits that loop (a full frame about every 10 ms, two
  slices), but the cause was not tested, and load was high.
- The host sends at most 4 KiB per call to its VM worker process, so a full frame takes 16 calls.
- Zeros compress to almost nothing, so they time the per-chunk cost and flatter the bytes. Use the
  random rows for sizing. Real text should fall between, not measured.

The prototype does two things the current relay does not, which the real one needs to keep these
figures: the program's stdin pipe is non-blocking and written with all that remains (not 4 KiB per
poll), and the host loop writes until the transport takes no more.

## Not included

Signatures, the audit log or any per-chunk record, sequence numbers, output inspection of the input,
several senders, detached machines, slow readers, host memory use, and output volume (the counter
prints one line; the echo prints 12 bytes a line). Chunk compression and the existing frame and output
paths are included.

## Not measured

- A quiet Mac.
- A warm start. Every run booted cold, which the timing leaves out.
- Image (container) machines and their kernel.
- Windows other than 1, 4 and 16, and chunk sizes other than the largest.

## Commands

The prototype changes `relay` in `tools/boot-bundle/guest-init.c`, the exchange in
`crates/tm-runtime/src/mailbox/{native,mod}.rs` and `piped_input` in `src/commands/run.rs`.
`TM_PROTO_WINDOW` selects the window. It is not committed, so these cannot be re-run from this tree.

`count` reads stdin and prints the number of bytes; `echo` writes back each read.

```sh
# Each run, all backends ($PROGRAM is a project folder on the Mac,
# `app.tinymachine --config run.toml` on Linux):
head -c 1073741824 /dev/zero | TM_PROTO_WINDOW=4 tinymachine machine run $PROGRAM
head -c 268435456 random.bin | TM_PROTO_WINDOW=4 tinymachine machine run $PROGRAM
# MB/s is bytes / stream_s from the prototype's "proto:" line on stderr.
# Round trip: a script writes a line to the command's stdin, times the same line on its stdout.

# Mac: copy an existing `just builder` home, then rebuild its boot base with the new init.
export TINYMACHINES_HOME=$SCRATCH/home
tinymachine base build-init --sources tools/boot-bundle --config owner-build.toml init
tinymachine base seal-fixture --kernel .fixtures/stage/kernel-workload/Image \
    --initramfs init/initramfs.cpio --provenance init/boot.provenance \
    --key builder/boot.der proto.boot          # then point workload_base and its pin at it

# x86_64 Linux: the usual path, without the image kernel.
cargo build --release --locked --bin tinymachine
TM_PROTO_WINDOW=1 bash tools/seed/run.sh $DIR/store $DIR/count

# Pi (no Rust or kernel tools there): CLI and arm64 kernel built on the x86_64 hosts,
RUSTUP_TOOLCHAIN=1.100.0 cargo zigbuild --release --locked \
    --target aarch64-unknown-linux-gnu.2.36 --bin tinymachine
bash tools/boot-bundle/build-kernel.sh linux-*.tar.xz linux-*.tar.sign linux-release.gpg \
    $DIR/arm64 --arch arm64
# initramfs built on the Pi, then run.sh with its build and fixture steps skipped.
bash tools/boot-bundle/build-initramfs.sh $DIR/kernel $DIR/store/fixtures/mailbox
```
