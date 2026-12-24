#!/usr/bin/env bash
# 真实 YAML 配置启动端到端烟测（全环回、不依赖外网、不占固定端口）。
#
# 流程：
#   1. 在临时目录生成最小真实 YAML（http/socks-port 高位端口、external-controller + secret、
#      真实 DOMAIN 规则、direct 出站）；
#   2. 启动 release 版 miaomengcli，带超时等待 HTTP/SOCKS/控制面三个监听就绪；
#   3. 经 http 与 socks5 各完成一次到本地临时 HTTP 服务的环回请求并校验响应字节；
#   4. 校验控制面：无鉴权 401、Bearer 200（/version）、/rules 含配置的真实规则条目；
#   5. 发 SIGTERM 触发优雅退出，校验退出码 0、无崩溃、端口与进程组无残留。
#
# 该烟测用于拦截「单测假绿」：若 --disable-reflection 一类改动导致 TypeInfo 元数据为空，
# YAML 字段（端口/控制面/secret/rules）解析为空，监听起不来或鉴权/规则断言失败，而非空转通过。
#
# 用法（宿主可执行文件由仓外薄壳工程链接本仓 release 静态库产出）：
#   MIAOMENGCLI_BIN=/path/to/miaomengcli scripts/smoke-config-boot.sh
# 也可用位置参数：scripts/smoke-config-boot.sh /path/to/miaomengcli
set -euo pipefail

BIN="${MIAOMENGCLI_BIN:-${1:-}}"
if [ -z "$BIN" ]; then
  echo "SMOKE_CONFIG_BOOT: FAIL: set MIAOMENGCLI_BIN or pass miaomengcli path as arg 1" >&2
  exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "SMOKE_CONFIG_BOOT: FAIL: not executable: $BIN" >&2
  exit 2
fi
case "$BIN" in
  /*) ;;
  *) BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")" ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "SMOKE_CONFIG_BOOT: FAIL: python3 is required" >&2
  exit 2
fi

# 仓颉可执行文件运行需要运行时动态库；已 source 过 envsetup 则沿用。
if ! printf '%s' "${LD_LIBRARY_PATH:-}" | grep -q 'libcangjie-runtime\|cangjie/runtime/lib'; then
  for es in "${CANGJIE_ENVSETUP:-}" "$HOME/.cangjie-sdk/26.0/cangjie/envsetup.sh" "$HOME/cangjie/cangjie/envsetup.sh"; do
    if [ -n "$es" ] && [ -f "$es" ]; then
      set +u
      # shellcheck disable=SC1090
      source "$es" >/dev/null 2>&1 || true
      set -u
      break
    fi
  done
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/mutsumi-smoke-config.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

python3 - "$BIN" "$TMP" <<'PY'
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = sys.argv[1]
TMP = sys.argv[2]
TOKEN = "MUTSUMI_E2E_SMOKE_OK_7c1f"
SECRET = "smoke-secret-cj121"
START_TIMEOUT = float(os.environ.get("SMOKE_START_TIMEOUT", "20"))
STOP_TIMEOUT = float(os.environ.get("SMOKE_STOP_TIMEOUT", "10"))
CRASH_RE = re.compile(r"SIG(SEGV|ABRT|BUS|ILL|FPE)|Check failed|core dumped|Parse config error|listen error")


class SmokeError(Exception):
    pass


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        body = (TOKEN + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def port_connect(port, timeout=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def wait_ports(proc, ports, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SmokeError(f"process exited early rc={proc.returncode} while waiting ports")
        if all(port_connect(p) for p in ports):
            return
        time.sleep(0.05)
    raise SmokeError(f"timed out {timeout:.0f}s waiting for ports {ports}")


def wait_closed(ports, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not any(port_connect(p, timeout=0.1) for p in ports):
            return
        time.sleep(0.05)
    raise SmokeError(f"ports still accepting after shutdown: {[p for p in ports if port_connect(p, timeout=0.1)]}")


def read_log(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def wait_log_contains(path, needles, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        log = read_log(path)
        if all(n in log for n in needles):
            return log
        time.sleep(0.05)
    raise SmokeError(f"log missing expected lines: {[n for n in needles if n not in read_log(path)]}")


def ctl_request(port, method, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def recv_all(sock):
    chunks = []
    while True:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            raise SmokeError("timed out reading response")
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def check_http_response(data, label):
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        raise SmokeError(f"{label}: malformed HTTP response: {data[:120]!r}")
    status_line = head.split(b"\r\n", 1)[0]
    if b" 200" not in status_line:
        raise SmokeError(f"{label}: unexpected status: {status_line!r}")
    if TOKEN.encode() not in body:
        raise SmokeError(f"{label}: response missing token, body={body[:160]!r}")


def http_proxy_get(proxy_port, target_port):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    try:
        s.settimeout(5)
        req = (
            f"GET http://127.0.0.1:{target_port}/smoke HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        s.sendall(req)
        data = recv_all(s)
    finally:
        s.close()
    check_http_response(data, "http-proxy")


def socks5_get(proxy_port, target_port):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    try:
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        greeting = recv_exact(s, 2)
        if greeting != b"\x05\x00":
            raise SmokeError(f"socks5: bad greeting {greeting!r}")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
        rep = recv_exact(s, 4)
        if rep[0:2] != b"\x05\x00":
            raise SmokeError(f"socks5: CONNECT failed {rep!r}")
        atyp = rep[3]
        if atyp == 1:
            recv_exact(s, 4 + 2)
        elif atyp == 4:
            recv_exact(s, 16 + 2)
        elif atyp == 3:
            ln = recv_exact(s, 1)[0]
            recv_exact(s, ln + 2)
        else:
            raise SmokeError(f"socks5: unknown ATYP {atyp}")
        s.sendall(
            f"GET /smoke HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode()
        )
        data = recv_all(s)
    finally:
        s.close()
    check_http_response(data, "socks5")


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise SmokeError(f"unexpected EOF (wanted {n}, got {len(buf)})")
        buf += chunk
    return buf


def main():
    ports = set()
    while len(ports) < 3:
        ports.add(free_port())
    http_port, socks_port, ctl_port = sorted(ports, reverse=True)

    origin = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
    target_port = origin.server_address[1]
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    home = os.path.join(TMP, "home")
    os.makedirs(home, exist_ok=True)
    cfg_path = os.path.join(home, "config.yaml")
    log_path = os.path.join(TMP, "miaomengcli.log")
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(
            "log-level: info\n"
            "mode: rule\n"
            "ipv6: false\n"
            "allow-lan: false\n"
            f"port: {http_port}\n"
            f"socks-port: {socks_port}\n"
            f"external-controller: 127.0.0.1:{ctl_port}\n"
            f"secret: {SECRET}\n"
            "rules:\n"
            "  - DOMAIN,e2e-smoke.invalid,DIRECT\n"
            "  - MATCH,DIRECT\n"
        )

    env = dict(os.environ)
    env["DISABLE_LOOPBACK_DETECTOR"] = "1"
    log_f = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [BIN, "-d", home, "-f", cfg_path],
        stdout=log_f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        env=env,
    )
    shutdown_rc = None
    try:
        wait_ports(proc, [http_port, socks_port, ctl_port], START_TIMEOUT)
        wait_log_contains(
            log_path,
            [
                f"HTTP proxy listening at: 127.0.0.1:{http_port}",
                f"SOCKS proxy listening at: 127.0.0.1:{socks_port}",
                f"RESTful API listening at: 127.0.0.1:{ctl_port}",
            ],
        )

        # 控制面：secret 与 external-controller 配置必须真实生效。
        status, body = ctl_request(ctl_port, "GET", "/version")
        if status != 401:
            raise SmokeError(f"controller without auth expected 401, got {status}: {body[:160]!r}")
        auth = {"Authorization": f"Bearer {SECRET}"}
        status, body = ctl_request(ctl_port, "GET", "/version", auth)
        if status != 200:
            raise SmokeError(f"controller /version expected 200, got {status}: {body[:160]!r}")
        try:
            version_obj = json.loads(body)
        except Exception as e:
            raise SmokeError(f"controller /version bad JSON: {e}")
        if not isinstance(version_obj.get("version"), str) or not version_obj["version"]:
            raise SmokeError(f"controller /version missing version field: {body[:160]!r}")

        status, body = ctl_request(ctl_port, "GET", "/rules", auth)
        if status != 200:
            raise SmokeError(f"controller /rules expected 200, got {status}: {body[:160]!r}")
        try:
            rules_obj = json.loads(body)
        except Exception as e:
            raise SmokeError(f"controller /rules bad JSON: {e}")
        rules = rules_obj.get("rules", [])
        if not any(
            r.get("type") == "Domain"
            and r.get("payload") == "e2e-smoke.invalid"
            and r.get("proxy") == "DIRECT"
            for r in rules
        ):
            raise SmokeError(f"controller /rules missing configured DOMAIN rule: {body[:240]!r}")

        # 真实数据面：HTTP 代理与 SOCKS5 各做一次本地环回请求。
        http_proxy_get(http_port, target_port)
        socks5_get(socks_port, target_port)

        log_before = read_log(log_path)
        if CRASH_RE.search(log_before):
            raise SmokeError(f"crash/error marker in log before shutdown: {CRASH_RE.search(log_before).group(0)!r}")

        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        try:
            shutdown_rc = proc.wait(timeout=STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise SmokeError(f"SIGTERM timeout after {STOP_TIMEOUT:.0f}s")
        elapsed_ms = (time.time() - t0) * 1000.0
        if shutdown_rc != 0:
            raise SmokeError(f"graceful shutdown expected rc=0, got {shutdown_rc}")

        wait_closed([http_port, socks_port, ctl_port])
        if os.path.exists(f"/proc/{proc.pid}"):
            raise SmokeError(f"process still present in /proc/{proc.pid}")
        try:
            os.killpg(proc.pid, 0)
            raise SmokeError(f"process group {proc.pid} still alive after shutdown")
        except ProcessLookupError:
            pass

        log_final = read_log(log_path)
        m = CRASH_RE.search(log_final)
        if m:
            raise SmokeError(f"crash/error marker in log after shutdown: {m.group(0)!r}")

        with open(BIN, "rb") as bf:
            h = hashlib.sha256(bf.read()).hexdigest()[:12]
        size = os.path.getsize(BIN)
        print("SMOKE_CONFIG_BOOT: OK")
        print(f"  binary={BIN} size={size} sha256-12={h}")
        print(f"  config={cfg_path} ports(http={http_port}, socks={socks_port}, controller={ctl_port})")
        print(f"  http-proxy=200+token socks5=200+token rules={len(rules)}")
        print(f"  controller unauth=401 auth=200 version={version_obj['version']} rule=e2e-smoke.invalid->DIRECT")
        print(f"  shutdown SIGTERM rc={shutdown_rc} elapsed={elapsed_ms:.1f}ms ports_closed=True residual=0 crash_markers=0")
    except Exception as e:
        log = read_log(log_path)
        tail = "\n".join(log.splitlines()[-40:])
        print(f"SMOKE_CONFIG_BOOT: FAIL: {e}", file=sys.stderr)
        if tail:
            print("--- miaomengcli log tail ---", file=sys.stderr)
            print(tail, file=sys.stderr)
        return 1
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        log_f.close()
        origin.shutdown()
        origin.server_close()
        if shutdown_rc == 0:
            shutil.rmtree(home, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
