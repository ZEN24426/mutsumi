package mutsumi_core.component.quic

// HTTP/3 请求客户端（QPACK 静态表 + 字面量，无动态表）。

import std.collection.ArrayList
import std.convert.*
import std.time.DateTime

public class H3Response {
    public var status: Int64 = 0
    public var headers: Array<H3Header> = Array<H3Header>(0, { _ => H3Header("", "") })
    public var body: Array<Byte> = Array<Byte>(0, repeat: 0)
}

public class H3Client {
    private let quic: QuicClient
    private var control: Int64 = -1

    public init(quic: QuicClient) {
        this.quic = quic
        // 控制流：stream type 0x00 + SETTINGS；QPACK encoder/decoder 流仅声明类型。
        let ctrl = quic.OpenUniStream()
        control = ctrl
        let settings = ArrayList<Byte>()
        settings.add(0x00)
        for (b in H3SettingsFrame(0)) {
            settings.add(b)
        }
        quic.WriteStream(ctrl, settings.toArray(), false)
        let enc = quic.OpenUniStream()
        quic.WriteStream(enc, [0x02], false)
        let dec = quic.OpenUniStream()
        quic.WriteStream(dec, [0x03], false)
    }

    public func Request(headers: Array<H3Header>): Option<Int64> {
        let id = quic.OpenStream()
        let block = EncodeH3RequestHeaders(headers)
        let frame = EncodeH3Frame(H3FrameHeaders, block)
        if (!quic.WriteStream(id, frame, true)) {
            return None
        }
        return Some(id)
    }

    public func ReadResponse(id: Int64, timeoutMs: Int64): Option<H3Response> {
        let resp = H3Response()
        let pending = ArrayList<Byte>()
        let start = DateTime.now().toUnixTimeStamp().toMilliseconds()
        var headersDone = false
        while (DateTime.now().toUnixTimeStamp().toMilliseconds() - start < timeoutMs) {
            quic.Poll()
            if (let Some(chunk) <- quic.ReadStream(id)) {
                for (b in chunk) {
                    pending.add(b)
                }
                var pos: Int64 = 0
                while (pos < pending.size) {
                    let f = readH3Frame(pending.toArray(), pos)
                    if (f.isNone()) {
                        break
                    }
                    let (typ, dataStart, end) = f.getOrThrow()
                    let payload = pending.toArray()[dataStart..end]
                    pos = end
                    if (typ == H3FrameHeaders) {
                        let hx = StringBuilder()
                        var hi: Int64 = 0
                        while (hi < payload.size) { hx.append(payload[hi].toString()); hx.append(","); hi += 1 }
                        if (let Some(hs) <- DecodeH3Headers(payload)) {
                            resp.headers = hs
                            for (h in hs) {
                                if (h.name == ":status") {
                                    resp.status = Int64.parse(h.value)
                                }
                            }
                            headersDone = true
                        }
                    } else if (typ == H3FrameData) {
                        let body = ArrayList<Byte>()
                        for (b in resp.body) {
                            body.add(b)
                        }
                        for (b in payload) {
                            body.add(b)
                        }
                        resp.body = body.toArray()
                    }
                }
                if (pos > 0) {
                    let remaining = pending.toArray()[pos..pending.size]
                    pending.clear()
                    for (b in remaining) {
                        pending.add(b)
                    }
                }
            }
            if (headersDone && resp.body.size > 0) {
                return Some(resp)
            }
            if (headersDone) {
                // 无 body 的响应（认证）可直接返回
                return Some(resp)
            }
        }
        return None
    }
}
