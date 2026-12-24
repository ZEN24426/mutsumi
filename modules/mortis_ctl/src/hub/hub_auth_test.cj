package mortis_ctl.hub

import std.unittest.*
import std.unittest.testmacro.{Test, TestCase, Assert}

import mortis_ctl.hub.route.{Config, ValidateControllerAuth, safeEqual}

func hubTestRouteConfig(addr: String, tlsAddr: String, secret: String): Config {
    let cfg = Config()
    cfg.Addr = addr
    cfg.TLSAddr = tlsAddr
    cfg.Secret = secret
    return cfg
}

@Test
class HubControllerAuthTests {
    @TestCase
    func safeEqualComparesContentAndLength() {
        @Assert(safeEqual("", ""))
        @Assert(safeEqual("s3cret", "s3cret"))
        @Assert(!safeEqual("s3cret", "s3creT"))
        @Assert(!safeEqual("s3cret", "s3cret "))
        @Assert(!safeEqual("s3cret", "s3cre"))
        @Assert(!safeEqual("s3cre", "s3cret"))
        @Assert(!safeEqual("", "x"))
        @Assert(!safeEqual("x", ""))
        @Assert(safeEqual("测试", "测试"))
        @Assert(!safeEqual("测试", "测x"))
    }

    @TestCase
    func loopbackOrUnlistenedWithBlankSecretAllowed() {
        @Assert(ValidateControllerAuth(hubTestRouteConfig("", "", "")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("127.0.0.1:9090", "", "")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("localhost:9090", "", "  ")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("[::1]:9090", "", "")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("", "127.0.0.1:9443", "")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("", "[::1]:9443", " ")).isNone())
    }

    @TestCase
    func nonLoopbackWithBlankSecretRejected() {
        let addrs = ["0.0.0.0:9090", ":9090", "[::]:9090", "*:9090", "192.168.1.10:9090",
            "10.0.0.1:9090", "controller.example:9090"]
        for (addr in addrs) {
            @Assert(ValidateControllerAuth(hubTestRouteConfig(addr, "", "")).isSome())
            @Assert(ValidateControllerAuth(hubTestRouteConfig(addr, "", "   \t")).isSome())
            @Assert(ValidateControllerAuth(hubTestRouteConfig(addr, "", "secret")).isNone())
            @Assert(ValidateControllerAuth(hubTestRouteConfig("", addr, "")).isSome())
            @Assert(ValidateControllerAuth(hubTestRouteConfig("", addr, "secret")).isNone())
        }
        @Assert(ValidateControllerAuth(hubTestRouteConfig("127.0.0.1:9090", "0.0.0.0:9443", "")).isSome())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("127.0.0.1:9090", "0.0.0.0:9443", "k")).isNone())
        @Assert(ValidateControllerAuth(hubTestRouteConfig("0.0.0.0:9090", "127.0.0.1:9443", "k")).isNone())
    }

    @TestCase
    func parseRejectsNonLoopbackControllerWithoutSecret() {
        let tcp = "external-controller: 0.0.0.0:19090\n".toArray()
        let r1 = Parse(tcp)
        @Assert(r1.isSome())
        let tls = "external-controller-tls: 0.0.0.0:19443\n".toArray()
        let r2 = Parse(tls)
        @Assert(r2.isSome())
    }
}
