# Shared by the seed jobs. The first half of the scratch disk is the job's
# filesystem; the result goes to the second half (see hvf_seed_run), so it can
# be written while that filesystem is still mounted.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/root
half=$(($(blockdev --getsize64 /dev/vdb) / 2))

# The guest has no clock, and signatures are checked against it.
date -u -s "@$(cat /now)" > /dev/null
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts
# devtmpfs has no /dev/fd, which build scripts read through.
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
for dir in /tmp /nix/var /root; do mount -t tmpfs tmpfs "$dir"; done

scratch_at() {
    mke2fs -q -t ext4 /dev/vdb "$((half / 1024))k"
    mount /dev/vdb "$1"
}

# Frame the file as an 8-byte little-endian length and then its bytes.
return_result() {
    hex=$(printf '%016x' "$(stat -c %s "$1")" |
        sed 's/\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)\(..\)/\\x\8\\x\7\\x\6\\x\5\\x\4\\x\3\\x\2\\x\1/')
    { printf "$hex"; cat "$1"; } | dd of=/dev/vdb bs=1M seek="$half" oflag=seek_bytes conv=notrunc 2>/dev/null
    sync
    echo "seed-run: done"
}
