package mutsumi_core.component.tun

// TUN 设备 IO（第一阶段）：Linux /dev/net/tun 打开/ioctl，或复用外部 fd
// （后续鸿蒙 VPN 扩展传入 fd）。读写为阻塞语义，由引擎线程调用。

import std.sync.Mutex

import mutsumi_base.common.io

public interface TunIO {
    func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
    func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>)
    func Close(): Unit
}

// linux ifreq 前 40 字节足够：name[16] + union(flags 位于偏移 16)。
let tunIffTun: Int64 = 0x0001
let tunIffNoPi: Int64 = 0x1000
let tunSetIff: UInt64 = 0x400454ca
let tunIfReqSize: Int64 = 40

@C
foreign func open(path: CString, flags: Int32, mode: Int32): Int32

@C
foreign func ioctl(fd: Int32, request: UInt64, arg: CPointer<UInt8>): Int32

@C
foreign func read(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func write(fd: Int32, buf: CPointer<UInt8>, count: IntNative): IntNative

@C
foreign func close(fd: Int32): Int32

// FdTun：基于文件描述符的 TUN 连接。
public class FdTun <: TunIO {
    private let fd: Int32
    private let owns: Bool
    private let wmux = Mutex()
    private var closed: Bool = false

    // 复用外部 fd（如鸿蒙 VPN 扩展传入；owns=false 时 Close 不关闭 fd）。
    public init(fd: Int32, owns!: Bool = true) {
        this.fd = fd
        this.owns = owns
    }

    // 打开 Linux /dev/net/tun（TUN + NO_PI）。
    public init(deviceName!: String = "tun0") {
        let cname = unsafe { LibC.mallocCString("/dev/net/tun") }
        let f = unsafe { open(cname, 2, 0) } // O_RDWR
        if (f < 0) {
            throw Exception("tun: open /dev/net/tun failed: ${f}")
        }
        let req = Array<Byte>(tunIfReqSize, repeat: 0)
        let nameBytes = deviceName.toArray()
        let n = if (nameBytes.size < 15) { nameBytes.size } else { 15 }
        for (i in 0..n) {
            req[i] = nameBytes[i]
        }
        let flags = tunIffTun | tunIffNoPi
        req[16] = UInt8(flags & 0xff)
        req[17] = UInt8((flags >> 8) & 0xff)
        let h = unsafe { acquireArrayRawData(req) }
        let rc = unsafe { ioctl(f, tunSetIff, h.pointer) }
        unsafe { releaseArrayRawData(h) }
        if (rc < 0) {
            let _ = unsafe { close(f) }
            throw Exception("tun: TUNSETIFF failed: ${rc}")
        }
        this.fd = f
        this.owns = true
    }

    public func Fd(): Int32 {
        return this.fd
    }

    public func Read(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0 || this.closed) {
            return (0, Some(io.EOFException()))
        }
        let tmp = Array<Byte>(length, repeat: 0)
        let h = unsafe { acquireArrayRawData(tmp) }
        let n = unsafe { read(this.fd, h.pointer, IntNative(length)) }
        unsafe { releaseArrayRawData(h) }
        if (n < 0) {
            return (0, Some(Exception("tun: read failed")))
        }
        if (n == 0) {
            return (0, Some(io.EOFException()))
        }
        let rn = Int64(n)
        for (i in 0..rn) {
            b[offset + i] = tmp[i]
        }
        return (rn, None)
    }

    public func Write(b: Array<Byte>, offset: Int64, length: Int64): (Int64, Option<Exception>) {
        if (length <= 0 || this.closed) {
            return (0, Some(Exception("tun: write on closed")))
        }
        let tmp = Array<Byte>(length, repeat: 0)
        for (i in 0..length) {
            tmp[i] = b[offset + i]
        }
        this.wmux.lock()
        try {
            let h = unsafe { acquireArrayRawData(tmp) }
            let n = unsafe { write(this.fd, h.pointer, IntNative(length)) }
            unsafe { releaseArrayRawData(h) }
            if (n < 0) {
                return (0, Some(Exception("tun: write failed")))
            }
            return (Int64(n), None)
        } finally {
            this.wmux.unlock()
        }
    }

    public func Close(): Unit {
        this.wmux.lock()
        if (this.closed) {
            this.wmux.unlock()
            return
        }
        this.closed = true
        this.wmux.unlock()
        if (this.owns) {
            let _ = unsafe { close(this.fd) }
        }
    }
}