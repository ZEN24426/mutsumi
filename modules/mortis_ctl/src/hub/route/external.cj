package mortis_ctl.hub.route

// 对齐 mihomo hub/route/external.go（21 行）。
// 覆盖：外部路由注册（Register/addExternalRouters）。

import std.collection.ArrayList

type ExternalRouter = (Router) -> Unit

var externalRouters = ArrayList<ExternalRouter>()

// 注册代号：路由表缓存键用它而非 size（size 相同的替换注册不会换键）。
var externalRoutersEpoch: Int64 = 0

public func Register(route: ExternalRouter): Unit {
    externalRouters.add(route)
    externalRoutersEpoch += 1
}

func addExternalRouters(r: Router): Unit {
    if (externalRouters.size == 0) {
        return
    }
    for (caller in externalRouters) {
        caller(r)
    }
}
