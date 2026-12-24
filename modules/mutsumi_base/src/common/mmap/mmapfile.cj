package mutsumi_base.common.mmap

// 最小 POSIX 文件映射 FFI（Linux / aarch64-linux-ohos 公共子集）。
// 常数按 sys/mman.h 与 asm-generic/fcntl.h 公共值固化；
// 仅用 open/close/pread/mmap/munmap/msync/madvise/ftruncate/fsync/rename/unlink，
// 不使用 mremap / MAP_POPULATE / memfd_create。页大小运行时由 sysconf(_SC_PAGESIZE) 获取。

import std.sync.AtomicInt64

@C
foreign func open(path: CString, flags: Int32, mode: Int32): Int32

@C
foreign func close(fd: Int32): Int32

@C
foreign func pread(fd: Int32, buf: CPointer<UInt8>, count: UIntNative, offset: Int64): IntNative

@C
foreign func ftruncate(fd: Int32, length: Int64): Int32

@C
foreign func fsync(fd: Int32): Int32

@C
foreign func mmap(addr: CPointer<UInt8>, len: UIntNative, prot: Int32,
    flags: Int32, fd: Int32, off: Int64): CPointer<UInt8>

@C
foreign func munmap(addr: CPointer<UInt8>, len: UIntNative): Int32

@C
foreign func msync(addr: CPointer<UInt8>, len: UIntNative, flags: Int32): Int32

@C
foreign func madvise(addr: CPointer<UInt8>, len: UIntNative, advice: Int32): Int32

@C
foreign func sysconf(name: Int32): Int64

@C
foreign func rename(oldPath: CString, newPath: CString): Int32

@C
foreign func unlink(path: CString): Int32

@C
foreign func getpid(): Int32

@C
foreign func free(p: CString): Unit

public let FdOpenReadOnly: Int32 = 0
public let FdOpenWriteOnly: Int32 = 1
public let FdOpenReadWrite: Int32 = 2
public let FdOpenCreate: Int32 = 0x40
public let FdOpenExclusive: Int32 = 0x80
public let FdOpenTruncate: Int32 = 0x200

public let MapProtRead: Int32 = 1
public let MapProtWrite: Int32 = 2
public let MapShared: Int32 = 1
public let MapPrivate: Int32 = 2
public let MapAnonymous: Int32 = 0x20

public let AdviceDontNeed: Int32 = 4
public let MsyncSync: Int32 = 4

private let ScPageSize: Int32 = 30

private func detectPageSize(): Int64 {
    let v = unsafe { sysconf(ScPageSize) }
    if (v > 0) {
        return v
    }
    return 4096
}

private let PageSizeV: Int64 = detectPageSize()

public func PageSize(): Int64 {
    return PageSizeV
}

public func RoundUpPage(n: Int64): Int64 {
    let ps = PageSizeV
    if (n <= 0) {
        return ps
    }
    let rem = n % ps
    if (rem == 0) {
        return n
    }
    return n + (ps - rem)
}

private func checkPtr(p: CPointer<UInt8>): CPointer<UInt8> {
    if (p.isNull() || p.toUIntNative() == UIntNative.Max) {
        return CPointer<UInt8>()
    }
    return p
}

public func OpenRead(path: String): Int32 {
    let cs = unsafe { LibC.mallocCString(path) }
    let fd = unsafe { open(cs, FdOpenReadOnly, 0) }
    unsafe { free(cs) }
    return fd
}

public func OpenCreateReadWrite(path: String): Int32 {
    let cs = unsafe { LibC.mallocCString(path) }
    let fd = unsafe { open(cs, FdOpenReadWrite | FdOpenCreate | FdOpenExclusive | FdOpenTruncate, 0x180) }
    unsafe { free(cs) }
    return fd
}

public func OpenCreateWriteExclusive(path: String): Int32 {
    let cs = unsafe { LibC.mallocCString(path) }
    let fd = unsafe { open(cs, FdOpenWriteOnly | FdOpenCreate | FdOpenExclusive, 0x180) }
    unsafe { free(cs) }
    return fd
}

public func CloseFd(fd: Int32): Int32 {
    return unsafe { close(fd) }
}

public func PreadExact(fd: Int32, dst: CPointer<UInt8>, len: Int64, off: Int64): Int64 {
    var total: Int64 = 0
    unsafe {
        while (total < len) {
            let n = pread(fd, dst + total, UIntNative(len - total), off + total)
            if (n <= 0) {
                break
            }
            total += Int64(n)
        }
    }
    return total
}

public func TruncateFd(fd: Int32, len: Int64): Int32 {
    return unsafe { ftruncate(fd, len) }
}

public func FsyncFd(fd: Int32): Int32 {
    return unsafe { fsync(fd) }
}

public func MapReadOnly(fd: Int32, len: Int64): CPointer<UInt8> {
    let p = unsafe { mmap(CPointer<UInt8>(), UIntNative(RoundUpPage(len)), MapProtRead, MapPrivate, fd, 0) }
    return checkPtr(p)
}

public func MapReadWriteShared(fd: Int32, len: Int64): CPointer<UInt8> {
    let p = unsafe { mmap(CPointer<UInt8>(), UIntNative(RoundUpPage(len)), MapProtRead | MapProtWrite, MapShared, fd, 0) }
    return checkPtr(p)
}

public func MapAnon(len: Int64): CPointer<UInt8> {
    let p = unsafe { mmap(CPointer<UInt8>(), UIntNative(RoundUpPage(len)), MapProtRead | MapProtWrite,
        MapPrivate | MapAnonymous, -1, 0) }
    return checkPtr(p)
}

public func UnmapRegion(addr: CPointer<UInt8>, len: Int64): Int32 {
    if (addr.isNull() || len <= 0) {
        return 0
    }
    return unsafe { munmap(addr, UIntNative(RoundUpPage(len))) }
}

public func SyncWriter(addr: CPointer<UInt8>, len: Int64): Int32 {
    if (addr.isNull() || len <= 0) {
        return -1
    }
    return unsafe { msync(addr, UIntNative(len), MsyncSync) }
}

public func AdviseDrop(addr: CPointer<UInt8>, len: Int64): Int32 {
    if (addr.isNull() || len <= 0) {
        return 0
    }
    return unsafe { madvise(addr, UIntNative(RoundUpPage(len)), AdviceDontNeed) }
}

public func RenameFile(oldPath: String, newPath: String): Int32 {
    let a = unsafe { LibC.mallocCString(oldPath) }
    let b = unsafe { LibC.mallocCString(newPath) }
    let rc = unsafe { rename(a, b) }
    unsafe {
        free(a)
        free(b)
    }
    return rc
}

public func UnlinkFile(path: String): Int32 {
    let a = unsafe { LibC.mallocCString(path) }
    let rc = unsafe { unlink(a) }
    unsafe { free(a) }
    return rc
}

public func CurrentPid(): Int32 {
    return unsafe { getpid() }
}

private let tmpCounter = AtomicInt64(0)

public func NextTmpNonce(): Int64 {
    return tmpCounter.fetchAdd(1)
}
