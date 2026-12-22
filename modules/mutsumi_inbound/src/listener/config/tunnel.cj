package mutsumi_inbound.listener.config

// 对齐 mihomo listener/config/tunnel.go。
// 差异：上游 LC.Tunnel 自定义 UnmarshalYAML 支持字符串短格式
// （"tcp,addr,target,proxy"）与 map 格式双形态；MiaoMeng 用 structure 解码器实现：
// 字符串数据走 UnmarshalText 实例钩子（短格式解析），map 数据走 @Tag 结构化解码。

import std.collection.ArrayList

import mutsumi_schema.common.json.Tag
import mutsumi_base.common.net

public class Tunnel {
    @Tag["network"]
    public var Network: ArrayList<String> = ArrayList<String>()
    @Tag["address"]
    public var Address: String = ""
    @Tag["target"]
    public var Target: String = ""
    @Tag["proxy"]
    public var Proxy: String = ""

    public init() {
    }

    // 字符串短格式："network,address,target" 或 "network,address,target,proxy"。
    // network 仅允许 tcp/udp（可用 / 分隔多个）；address/target 必须能 SplitHostPort。
    public func UnmarshalText(text: String): Unit {
        let parts0 = text.split(",")
        if (parts0.size != 3 && parts0.size != 4) {
            throw IllegalArgumentException("invalid tunnel config ${text}")
        }
        let parts = Array<String>(parts0.size, { i: Int64 => parts0[i].trimAscii() })
        let network = parts[0].split("/")
        for (n in network) {
            if (n != "tcp" && n != "udp") {
                throw IllegalArgumentException("invalid tunnel network ${n}")
            }
        }
        let address = parts[1]
        let target = parts[2]
        for (addr in [address, target]) {
            try {
                let _ = net.SplitHostPort(addr)
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid tunnel target or address ${addr}")
            }
        }
        for (n in network) {
            this.Network.add(n)
        }
        this.Address = address
        this.Target = target
        if (parts.size == 4) {
            this.Proxy = parts[3]
        }
    }
}
