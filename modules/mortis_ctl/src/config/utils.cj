package mortis_ctl.config

// 对照 mihomo config/utils.go：proxyGroupsDagSort / validateDialerProxies / verifyIP6。
// 差异说明：
// 1. verifyIP6：std.net/std.posix 无接口枚举 API（getifaddrs 不可用），
//    永久走上游 "InterfaceAddrs 失败 → just ignore → return true" 路径；
//    SKIP_SYSTEM_IPV6_CHECK 环境变量仍生效（经 std.env.getVariable）。
// 2. GroupCommonOption 解码沿用 adapter/outboundgroup/parser.cj 的 @Tag 注解。

import std.collection.{ArrayList, HashMap}
import std.env

import mutsumi_outbound.adapter.outboundgroup.GroupCommonOption
import mutsumi_schema.common.structure
import mutsumi_contract.constant

// graphNode 为 proxyGroupsDagSort 的图节点。
private class GraphNode {
    var indegree: Int64 = 0
    var topo: Int64 = -1 // topological order
    var data: Option<HashMap<String, Any>> = None // the original data in `groupsConfig`
    var outdegree: Int64 = 0 // used in loop locating
    var option: Option<GroupCommonOption> = None
    var from: ArrayList<String> = ArrayList<String>()

    public init() {
    }
}

// proxyGroupsDagSort checks if ProxyGroups form DAG(Directed Acyclic Graph),
// and sort all ProxyGroups by dependency order.
// Meanwhile, record the original index in the config file.
// If loop is detected, return an error with location of loop.
// groupsConfig 按依赖序原地重排。
public func proxyGroupsDagSort(groupsConfig: ArrayList<HashMap<String, Any>>): Option<Exception> {
    let decoder = structure.NewDecoder(structure.Option(TagName: "group", WeaklyTypedInput: true))
    let graph = HashMap<String, GraphNode>()

    // Step 1.1 build dependency graph
    for (mapping in groupsConfig) {
        let option = GroupCommonOption()
        try {
            decoder.Decode(mapping, option)
        } catch (e: Exception) {
            return Some(Exception("ProxyGroup ${option.Name}: ${e.message}"))
        }
        let groupName = option.Name
        if (graph.contains(groupName)) {
            let node = (graph.get(groupName)).getOrThrow()
            if (node.data.isSome()) {
                return Some(Exception("ProxyGroup ${groupName}: duplicate group name"))
            }
            node.data = Some(mapping)
            node.option = Some(option)
        } else {
            let node = GraphNode()
            node.data = Some(mapping)
            node.option = Some(option)
            graph.add(groupName, node)
        }
        for (proxy in option.Proxies) {
            let depOpt = graph.get(proxy)
            if (depOpt.isSome()) {
                let depNode = depOpt.getOrThrow()
                depNode.indegree += 1
            } else {
                let dep = GraphNode()
                dep.indegree = 1
                graph.add(proxy, dep)
            }
        }
    }

    // Step 1.2 Topological Sort
    // topological index of **ProxyGroup**
    var index: Int64 = 0
    let queue = ArrayList<String>()
    let graphKeys = ArrayList<String>()
    for ((name0, _) in graph) {
        graphKeys.add(name0)
    }
    for (name in graphKeys) {
        let node = (graph.get(name)).getOrThrow()
        if (node.indegree == 0) {
            queue.add(name)
        }
    }
    // every element in queue have indegree == 0
    while (queue.size > 0) {
        let name = (queue.get(0)).getOrThrow()
        queue.remove(at: 0)
        let nodeOpt = graph.get(name)
        if (nodeOpt.isSome()) {
            let node = nodeOpt.getOrThrow()
            if (node.option.isSome()) {
                index += 1
                // groupsConfig[len(groupsConfig)-index] = node.data
                let slot = groupsConfig.size - index
                match (node.data) {
                    case Some(d) =>
                        groupsConfig[slot] = d
                    case None =>
                        ()
                }
                let option = (node.option).getOrThrow()
                if (option.Proxies.size == 0) {
                    let _ = graph.remove(name)
                    continue
                }
                for (proxy in option.Proxies) {
                    let childOpt = graph.get(proxy)
                    if (childOpt.isSome()) {
                        let child = childOpt.getOrThrow()
                        child.indegree -= 1
                        if (child.indegree == 0) {
                            queue.add(proxy)
                        }
                    }
                }
            }
            let _ = graph.remove(name)
        }
    }

    // no loop is detected, return sorted ProxyGroup
    if (graph.size == 0) {
        return None
    }

    // if loop is detected, locate the loop and throw an error
    // Step 2.1 rebuild the graph, fill `outdegree` and `from` filed
    let remainKeys = ArrayList<String>()
    for ((name0, _) in graph) {
        remainKeys.add(name0)
    }
    for (name in remainKeys) {
        let nodeOpt = graph.get(name)
        if (nodeOpt.isNone()) {
            continue
        }
        let node = nodeOpt.getOrThrow()
        if (node.option.isNone()) {
            continue
        }
        let option = (node.option).getOrThrow()
        if (option.Proxies.size == 0) {
            continue
        }
        for (proxy in option.Proxies) {
            node.outdegree += 1
            let childOpt = graph.get(proxy)
            if (childOpt.isSome()) {
                let child = childOpt.getOrThrow()
                child.from.add(name)
            }
        }
    }

    // Step 2.2 remove nodes outside the loop. so that we have only the loops remain in `graph`
    let queue2 = ArrayList<String>()
    let remainKeys2 = ArrayList<String>()
    for ((name0, node0) in graph) {
        remainKeys2.add(name0)
        if (node0.outdegree == 0) {
            queue2.add(name0)
        }
    }
    // every element in queue have outdegree == 0
    while (queue2.size > 0) {
        let name = (queue2.get(0)).getOrThrow()
        queue2.remove(at: 0)
        let nodeOpt = graph.get(name)
        if (nodeOpt.isNone()) {
            continue
        }
        let node = nodeOpt.getOrThrow()
        for (f in node.from) {
            let fOpt = graph.get(f)
            if (fOpt.isSome()) {
                let fNode = fOpt.getOrThrow()
                fNode.outdegree -= 1
                if (fNode.outdegree == 0) {
                    queue2.add(f)
                }
            }
        }
        let _ = graph.remove(name)
    }

    // Step 2.3 report the elements in loop
    let loopElements = ArrayList<String>()
    let remainKeys3 = ArrayList<String>()
    for ((name0, _) in graph) {
        remainKeys3.add(name0)
    }
    for (name in remainKeys3) {
        loopElements.add(name)
        let _ = graph.remove(name)
    }
    return Some(Exception("loop is detected in ProxyGroup, please check following ProxyGroups: [${joinStr(loopElements, ", ")}]"))
}

func joinStr(arr: ArrayList<String>, sep: String): String {
    var s = ""
    var first = true
    for (e in arr) {
        if (!first) {
            s += sep
        }
        s += e
        first = false
    }
    return s
}

// validateDialerProxies checks if all dialer-proxy references are valid
public func validateDialerProxies(proxies: HashMap<String, constant.Proxy>): Option<Exception> {
    let graph = HashMap<String, String>() // proxy name -> dialer-proxy name

    // collect all proxies with dialer-proxy configured
    for ((name, proxy) in proxies) {
        let dialerProxy = proxy.ProxyInfo().DialerProxy
        if (dialerProxy != "") {
            // validate each dialer-proxy reference
            if (!proxies.contains(dialerProxy)) {
                return Some(Exception("proxy [${name}] dialer-proxy [${dialerProxy}] not found"))
            }
            // build dependency graph
            graph.add(name, dialerProxy)
        }
    }

    // every proxy has at most one dialer-proxy, so walk each chain once: reaching a proxy
    // of the current walk means a cycle, reaching one an earlier walk finished does not
    let onPath: UInt8 = 1
    let acyclic: UInt8 = 2
    let state = HashMap<String, UInt8>()
    let graphKeys = ArrayList<String>()
    for ((name0, _) in graph) {
        graphKeys.add(name0)
    }
    for (name in graphKeys) {
        let path = ArrayList<String>()
        var currentName = name
        var ok = true
        // 对齐 Go for-cond-body-post：cond = ok && state[current] != acyclic
        while (true) {
            if (!ok) {
                break
            }
            let stOpt = state.get(currentName)
            if (stOpt.isSome() && (stOpt.getOrThrow()) == acyclic) {
                break
            }
            if (stOpt.isSome() && (stOpt.getOrThrow()) == onPath) {
                return Some(Exception("proxy [${name}] has circular dialer-proxy dependency"))
            }
            state.add(currentName, onPath)
            path.add(currentName)
            // post: current, ok = graph[current]
            let nextOpt = graph.get(currentName)
            if (nextOpt.isNone()) {
                ok = false
            } else {
                currentName = nextOpt.getOrThrow()
            }
        }
        for (p in path) {
            state.add(p, acyclic)
        }
    }
    return None
}

// parseBoolEnvStrict 对齐 Go strconv.ParseBool：
// 接受 1/t/T/true/TRUE/True 与 0/f/F/false/FALSE/False，其余按 false 处理。
func parseBoolStrict(s: String): Bool {
    match (s) {
        case "1" | "t" | "T" | "true" | "TRUE" | "True" =>
            return true
        case _ =>
            return false
    }
}

// verifyIP6 检查系统是否具备全局单播 IPv6 地址。
// 差异：Cangjie std.net/std.posix 均无接口枚举 API（getifaddrs 不可用），
// 永久走上游 "InterfaceAddrs 失败 → just ignore → return true" 分支；
// SKIP_SYSTEM_IPV6_CHECK 环境变量仍可短路。
public func verifyIP6(): Bool {
    match (env.getVariable("SKIP_SYSTEM_IPV6_CHECK")) {
        case Some(v) =>
            if (parseBoolStrict(v)) {
                return true
            }
        case None =>
            ()
    }
    // net.InterfaceAddrs() 不可用（std 无接口枚举）：just ignore, return true
    return true
}
