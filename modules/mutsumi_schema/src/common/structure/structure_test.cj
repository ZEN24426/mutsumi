package mutsumi_schema.common.structure

import std.unittest.*
import std.unittest.testmacro.{Test, TestCase, Assert}

class DepthTestNode {
    public var Child: OptVal<DepthTestNode> = OptVal<DepthTestNode>()
}

func depthTestJson(levels: Int64): String {
    var s = "{}"
    var i: Int64 = 0
    while (i < levels) {
        s = "{\"child\":${s}}"
        i += 1
    }
    return s
}

@Test
class SchemaDepthTests {
    @TestCase
    func recursiveDecodeRejectsExcessiveNestingAndRecovers() {
        let shallow = Unmarshal<DepthTestNode>(depthTestJson(2))
        @Assert(shallow.Child.isSet())
        let next = shallow.Child.get()
        @Assert(next.Child.isSet())

        var threw = false
        try {
            let _ = Unmarshal<DepthTestNode>(depthTestJson(80))
        } catch (_) {
            threw = true
        }
        @Assert(threw)

        // 抛错后正常深度的解码仍可用（深度计数不泄漏到全局状态）。
        let after = Unmarshal<DepthTestNode>(depthTestJson(1))
        @Assert(after.Child.isSet())
    }
}
