package mutsumi_schema.common.convert

import mutsumi_base.common.base64.RawStdEncoding
import mutsumi_base.common.base64.RawURLEncoding
import mutsumi_base.common.base64.StdEncoding
import mutsumi_base.common.base64.URLEncoding
import mutsumi_base.common.utils

public func DecodeBase64(buf: Array<Byte>): Array<Byte> {
    try {
        return tryDecodeBase64(buf)
    } catch (e: Exception) {
        return buf
    }
}

func tryDecodeBase64(buf: Array<Byte>): Array<Byte> {
    let s = utils.SafeFromUtf8(buf)
    try {
        return RawStdEncoding.decode(s)
    } catch (e: Exception) {
        return StdEncoding.decode(s)
    }
}

func urlSafe(data: String): String {
    return data.replace("+", "-").replace("/", "_")
}

func decodeUrlSafe(data: String): String {
    try {
        return utils.SafeFromUtf8(RawURLEncoding.decode(data))
    } catch (e: Exception) {
        return ""
    }
}

public func TryDecodeBase64(s: String): Array<Byte> {
    if (s.size % 4 == 0) {
        try {
            return StdEncoding.decode(s)
        } catch (e: Exception) {
            try {
                return URLEncoding.decode(s)
            } catch (e2: Exception) {
                throw IllegalArgumentException("invalid base64-encoded string")
            }
        }
    }
    try {
        return RawStdEncoding.decode(s)
    } catch (e: Exception) {
        try {
            return RawURLEncoding.decode(s)
        } catch (e2: Exception) {
            throw IllegalArgumentException("invalid base64-encoded string")
        }
    }
}
