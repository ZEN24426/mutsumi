package mortis_ctl.hub.route

// 对齐 mihomo hub/route/connections.go（87 行）。
// 覆盖：GET/DELETE /connections、DELETE /connections/{id}。
// 差异：
//   1. Snapshot/TrackerInfo/Metadata 手工渲染 JSON（TrackerInfo 含 AtomicInt64
//      字段无法反射序列化；Metadata 无 @Tag）；
//   2. Tracker 接口无 Close，经 constant.Conn/PacketConn 侧转型关闭。

import std.collection.ArrayList
import std.convert.*/* tryParse 等扩展 */
import std.collection.HashMap
import std.sync.AtomicBool

import mutsumi_schema.common.json
import mutsumi_contract.constant
import mutsumi_log.log
import mutsumi_core.tunnel.statistic

func connectionRouter(): Router {
    let r = Router()
    r.Get("/", getConnections)
    r.Delete("/", closeAllConnections)
    r.Delete("/{id}", closeConnection)
    return r
}

// metadataToMap：手工构建 Metadata JSON（对齐上游 tag 契约）。
func metadataToMap(m: constant.Metadata): HashMap<String, Any> {
    let out = HashMap<String, Any>()
    out.add("network", m.NetWork.toString())
    out.add("type", m.Type.toString())
    out.add("sourceIP", m.SrcIP.toString())
    out.add("destinationIP", m.DstIP.toString())
    match (m.SrcGeoIP) {
        case Some(arr) =>
            // Array<String> → ArrayList<String>（json.Marshal 仅支持集合类型）
            let geo = ArrayList<String>()
            for (x in arr) {
                geo.add(x)
            }
            out.add("sourceGeoIP", geo)
        case None =>
            out.add("sourceGeoIP", json.Null)
    }
    match (m.DstGeoIP) {
        case Some(arr) =>
            let geo = ArrayList<String>()
            for (x in arr) {
                geo.add(x)
            }
            out.add("destinationGeoIP", geo)
        case None =>
            out.add("destinationGeoIP", json.Null)
    }
    out.add("sourceIPASN", m.SrcIPASN)
    out.add("destinationIPASN", m.DstIPASN)
    out.add("sourcePort", "${m.SrcPort}")
    out.add("destinationPort", "${m.DstPort}")
    out.add("inboundIP", m.InIP.toString())
    out.add("inboundPort", "${m.InPort}")
    out.add("inboundName", m.InName)
    out.add("inboundUser", m.InUser)
    out.add("rematchName", m.RematchName)
    out.add("host", m.Host)
    out.add("dnsMode", m.DNSMode.toString())
    out.add("uid", m.Uid)
    out.add("process", m.Process)
    out.add("processPath", m.ProcessPath)
    out.add("specialProxy", m.SpecialProxy)
    out.add("specialRules", m.SpecialRules)
    out.add("remoteDestination", m.RemoteDst)
    out.add("dscp", m.DSCP)
    out.add("sniffHost", m.SniffHost)
    return out
}

// trackerInfoToMap：手工构建 TrackerInfo JSON。
func trackerInfoToMap(info: statistic.TrackerInfo): HashMap<String, Any> {
    let out = HashMap<String, Any>()
    out.add("id", info.UUID.toString())
    out.add("metadata", metadataToMap(info.Metadata))
    out.add("upload", info.UploadTotal.load())
    out.add("download", info.DownloadTotal.load())
    out.add("start", log.FormatLogTimestamp(info.Start))
    let chains = ArrayList<String>()
    for (x in info.Chain.Items()) {
        chains.add(x)
    }
    let providerChains = ArrayList<String>()
    for (x in info.ProviderChain.Items()) {
        providerChains.add(x)
    }
    out.add("chains", chains)
    out.add("providerChains", providerChains)
    out.add("rule", info.Rule)
    out.add("rulePayload", info.RulePayload)
    return out
}

// snapshotToMap：手工构建 Snapshot JSON。
func snapshotToMap(s: statistic.Snapshot): HashMap<String, Any> {
    let conns = ArrayList<HashMap<String, Any>>()
    for (info in s.Connections) {
        conns.add(trackerInfoToMap(info))
    }
    let out = HashMap<String, Any>()
    out.add("downloadTotal", s.DownloadTotal)
    out.add("uploadTotal", s.UploadTotal)
    out.add("connections", conns)
    out.add("memory", s.Memory)
    return out
}

// SnapshotJSONMap：对外导出连接快照 JSON 结构（harbor IPC 复用）。
public func SnapshotJSONMap(s: statistic.Snapshot): HashMap<String, Any> {
    return snapshotToMap(s)
}

// trackerClose：关闭 Tracker（经 Conn/PacketConn 接口转型）。
func trackerClose(c: statistic.Tracker): Unit {
    if (c is constant.Conn) {
        (c as constant.Conn).getOrThrow().Close()
        return
    }
    if (c is constant.PacketConn) {
        (c as constant.PacketConn).getOrThrow().Close()
    }
}

// sendSnapshotOnce：向 ws 连接发送一帧统计快照（走 WsWriter，与读腿的回写串行）。
func sendSnapshotOnce(w: WsWriter): Option<Exception> {
    let snapshot = statistic.DefaultManager.MakeSnapshot()
    return w.Text(json.Marshal(snapshotToMap(snapshot)).toArray())
}

func getConnections(w: ResponseWriter, r: Request): Unit {
    if (!(r.Header.Get("Upgrade") == "websocket")) {
        let snapshot = statistic.DefaultManager.MakeSnapshot()
        renderJSON(w, r, snapshotToMap(snapshot))
        return
    }

    // interval 校验必须在 wsUpgrade 之前：101 之后响应已交给裸连接，再写 400 既写不出去，
    // 也会把接管来的连接与读腿一起漏在手里。
    let intervalStr = r.Query().Get("interval")
    var interval: Int64 = 1000
    if (intervalStr != "") {
        let t = Int64.tryParse(intervalStr)
        if (t.isNone()) {
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
        }
        interval = t.getOrThrow()
        // 非正间隔会让 sleep 抛异常：那时连接已被 Hijack，异常会漏掉 fd 与读腿。
        if (interval <= 0) {
            w.WriteHeader(400)
            renderJSON(w, r, ErrBadRequest)
            return
        }
    }

    let conn = wsUpgrade(r, w)
    if (conn.isNone()) {
        return
    }
    let c = conn.getOrThrow()
    let wsW = WsWriter(c)
    let wsStop = wsWatchDisconnect(r, wsW)

    if (sendSnapshotOnce(wsW).isSome()) {
        wsStop.store(true)
        c.Close()
        return
    }

    while (true) {
        // 取消位检查放在发送之前：sendSnapshotOnce 失败本身也会 break，这条查的是
        // "别的来源已判定本请求该结束"（如 wsWatchDisconnect 读到对端 FIN/RST）。
        if (r.IsCancelled()) {
            break
        }
        sleep(Duration.millisecond * interval)
        if (sendSnapshotOnce(wsW).isSome()) {
            break
        }
    }
    wsStop.store(true)
    c.Close()
}

func closeConnection(w: ResponseWriter, r: Request): Unit {
    let id = r.URLParam("id")
    let c = statistic.DefaultManager.Get(id)
    if (c.isSome()) {
        trackerClose(c.getOrThrow())
    }
    renderNoContent(w, r)
}

func closeAllConnections(w: ResponseWriter, r: Request): Unit {
    statistic.DefaultManager.Range({ c: statistic.Tracker =>
        trackerClose(c)
        true
    })
    renderNoContent(w, r)
}
