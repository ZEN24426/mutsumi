package mutsumi_core.component.nat

// 对齐 mihomo component/nat/proxy.go。

import mutsumi_base.common.atomic
import mutsumi_base.common.net
import mutsumi_contract.constant

class writeBackProxy <: constant.WriteBackProxy {
    let wb = atomic.NewTypedValue<constant.WriteBack>(dummyWriteBack())

    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return wb.Load().WriteBack(b, addr)
    }

    public func UpdateWriteBack(w: constant.WriteBack): Unit {
        wb.Store(w)
    }
}

// dummyWriteBack：TypedValue 需要非空初值；上游 atomic.TypedValue 零值
// 在未 Store 时 WriteBack 会空指针，这里以显式哑实现替代（不会被走到：
// NewWriteBackProxy 构造后立即 UpdateWriteBack）。
class dummyWriteBack <: constant.WriteBack {
    public func WriteBack(b: Array<Byte>, addr: net.Addr): (Int64, Option<Exception>) {
        return (0, Some(Exception("nat: writeBackProxy not initialized")))
    }
}

public func NewWriteBackProxy(wb: constant.WriteBack): constant.WriteBackProxy {
    let w = writeBackProxy()
    w.UpdateWriteBack(wb)
    return w
}
