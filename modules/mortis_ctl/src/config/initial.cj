package mortis_ctl.config

// 对照 mihomo config/initial.go 的 Init：准备 home 目录与初始 config.yaml。
// 差异：目录/文件操作经 std.fs（fs.exists / fs.Directory.create / fs.File.writeTo）。

import std.fs

import mutsumi_contract.constant
import mutsumi_log.log

// Init prepare necessary files
public func Init(dir: String): Option<Exception> {
    // initial homedir
    if (!fs.exists(dir)) {
        try {
            fs.Directory.create(dir, recursive: true)
        } catch (e: Exception) {
            return Some(Exception("can't create config directory ${dir}: ${e.message}"))
        }
    }

    // initial config.yaml
    let configFile = constant.Path.Config()
    if (!fs.exists(configFile)) {
        log.Infoln("Can't find config, create a initial config file")
        try {
            fs.File.writeTo(configFile, "mixed-port: 7890".toArray())
        } catch (e: Exception) {
            return Some(Exception("can't create file ${configFile}: ${e.message}"))
        }
    }

    return None
}
