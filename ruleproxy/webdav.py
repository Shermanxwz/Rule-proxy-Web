"""Explicit, private WebDAV sync. No I/O during core startup or shutdown."""
from __future__ import annotations

import base64
import http.client
import json
import ssl
import socket
import threading
from urllib.parse import quote, urlsplit

import yaml

from .config import MAX_SOURCE_BYTES, _compile_groups, _compile_proxy, compile_config

LIMIT = 4 * 1024 * 1024
KEYS = ("proxies", "proxy-groups", "rules", "dns")
CONFLICT = "同步冲突。请检查两端配置，选择上传覆盖云端或拉取覆盖本机。"


class Dav:
    def __init__(self, settings):
        try:
            raw = settings["url"].strip()
            url = urlsplit(raw)
            if (url.scheme != "https" or not url.hostname or url.username is not None
                    or "?" in raw or "#" in raw or "\\" in raw or url.port == 0
                    or url.path.rstrip("/").split("/")[-1] in {"ruleproxy.json", "ruleproxy_android_apps.json"}):
                raise ValueError()
            self.host, self.port = url.hostname, url.port
        except (ValueError, TypeError, AttributeError, KeyError):
            raise ValueError("请填写 HTTPS 目录地址，不含文件名、账号或参数。") from None
        self.collection = quote(url.path.rstrip("/"), safe="/%:@") + "/"
        self.path = self.collection + "ruleproxy.json"
        auth = (settings["user"] + ":" + settings["password"]).encode()
        self.headers = {"Authorization": "Basic " + base64.b64encode(auth).decode(),
                        "Cache-Control": "no-cache, no-store", "Accept-Encoding": "identity"}

    def request(self, method, body=None, headers=None):
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=12)
        try:
            path = self.collection if method == "PROPFIND" else self.path
            conn.request(method, path, body, {**self.headers, **(headers or {})})
            response = conn.getresponse()
            if method == "GET" and response.status == 404:
                return None, None
            expected = {"GET": (200,), "PUT": (200, 201, 204), "PROPFIND": (207,)}
            if response.status not in expected[method]:
                code = response.status
                reason = {
                    401: "请检查用户名和应用密码", 403: "当前账号无权访问，请检查目录权限",
                    404: "请确认 WebDAV 目录已存在", 409: "请确认 WebDAV 目录已存在",
                    405: "该地址不支持此 WebDAV 操作", 501: "该地址不支持此 WebDAV 操作",
                    412: "云端已变更，请重新拉取或合并", 413: "文件超过服务器限制",
                    423: "文件已锁定，请稍后再试", 429: "请求过于频繁，请稍后再试", 507: "云端空间不足",
                }.get(code, "服务暂不可用，请稍后重试" if code>=500 else "请检查目录与权限")
                if 300 <= code < 400:
                    reason = "请填写重定向后的 HTTPS 目录"
                raise ValueError(f"WebDAV {code} · {reason}")
            if method == "PROPFIND":
                return None, None
            data = response.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError("云端文件超过 4 MiB。")
            return data, response.getheader("ETag")
        except ssl.SSLError:
            raise ValueError("WebDAV 证书或 TLS 验证失败。") from None
        except socket.gaierror:
            raise ValueError("无法解析 WebDAV 域名，请检查地址与 DNS。") from None
        except TimeoutError:
            raise ValueError("WebDAV 连接超时，请稍后再试。") from None
        except (OSError, http.client.HTTPException, UnicodeError):
            raise ValueError("WebDAV 暂时不可用，请检查网络与证书。") from None
        finally:
            conn.close()

    def check(self):
        # Do not treat a missing file as proof that the directory exists.
        raw, _ = self.request("GET")
        if raw is None:
            self.request("PROPFIND", b"", {"Depth": "0"})
            return "连接成功 · 目录中暂无配置"
        decode(raw)
        return "连接成功 · 云端配置有效"

    def write(self, doc, old, etag):
        body = json.dumps(doc, ensure_ascii=False, allow_nan=False).encode()
        if len(body) > LIMIT:
            raise ValueError("同步文件过大。")
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if old is None:
            headers["If-None-Match"] = "*"
        elif etag and not etag.startswith("W/"):
            headers["If-Match"] = etag
        elif self.request("GET")[0] != old:
            raise ValueError(CONFLICT)
        body = body.ljust(len(old or b""))
        self.request("PUT", body, headers)
        if self.request("GET")[0] != body:
            raise ValueError("云端回读校验失败，本机配置未替换。")


def source_map(source):
    # Portable data is projected from the original YAML, never the compiled core.
    compile_config(source, secret="validation")
    raw = yaml.safe_load(source)
    data = {k: raw[k] for k in KEYS if k in raw}
    # Reuse the source filters, including special policy placeholders. This strips
    # device bindings on groups without rewriting rule destinations or DNS.
    data["proxies"] = [_compile_proxy(node, i)[0] for i, node in enumerate(raw["proxies"])]
    proxy_names = {node["name"] for node in data["proxies"]}
    if "proxy-groups" in data:
        data["proxy-groups"], _ = _compile_groups(raw["proxy-groups"], proxy_names)
    if "RuleProxyDNS" in proxy_names or any(g["name"] == "RuleProxyDNS" for g in data.get("proxy-groups", [])):
        raise ValueError("RuleProxyDNS 是 Android 保留名称。")
    if "dns" in data:
        if not isinstance(data["dns"], dict):
            raise ValueError("DNS 必须为映射。")
        data["dns"] = {k: v for k, v in data["dns"].items() if k != "listen"}
    return data


def dump(mapping):
    value = yaml.safe_dump(mapping, allow_unicode=True, sort_keys=False)
    if len(value.encode()) > MAX_SOURCE_BYTES:
        raise ValueError("同步配置超过 2 MiB。")
    return value


def decode(raw):
    try:
        if len(raw) > LIMIT:
            raise ValueError()
        doc = json.loads(raw.decode("utf-8"))
        if (type(doc.get("version")) is not int or doc["version"] != 1
                or set(doc) - {"version", "yaml", "order", "selected"}):
            raise ValueError()
        data = source_map(doc["yaml"])
        names = {p["name"] for p in data["proxies"] if "server" in p}
        if (not isinstance(doc["order"], list) or len(set(doc["order"])) != len(doc["order"])
                or not set(doc["order"]) <= names or ("selected" in doc and doc["selected"] not in names)):
            raise ValueError()
        return {**data, "order": doc["order"], "selected": doc.get("selected")}
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError, yaml.YAMLError):
        raise ValueError("远端文件损坏或版本、节点和规则不受支持，已停止同步。") from None


def choose(base, left, right):
    if left == right or right == base:
        return left
    if left == base:
        return right
    raise ValueError(CONFLICT)


def merge(base, left, right):
    out = {}
    for key in KEYS + ("order", "selected"):
        b, l, r = (d.get(key) for d in (base, left, right))
        if key in ("proxies", "proxy-groups"):
            before, local, remote = ({v["name"]: v for v in vs or []} for vs in (b, l, r))
            value = [v for k in dict.fromkeys([*local, *remote])
                     if (v := choose(before.get(k), local.get(k), remote.get(k))) is not None]
        elif key == "order":
            common = set(l or []) & set(r or []) & set(b or [])
            def shared(seq):
                return [k for k in seq or [] if k in common]
            first = choose(shared(b), shared(l), shared(r))
            seqs = (r, l) if first != shared(l) else (l, r)
            value = list(dict.fromkeys([*seqs[0], *seqs[1]]))
        else:
            value = choose(b, l, r)
        if value is not None:
            out[key] = value
    return out


def encode(record):
    clean = {k: record[k] for k in KEYS if k in record}
    source = dump(clean)
    names = [n["name"] for n in compile_config(source, secret="validation").nodes]
    order = list(dict.fromkeys([k for k in record.get("order", []) if k in names] + names))
    doc = {"version": 1, "yaml": source, "order": order}
    if record.get("selected") in names:
        doc["selected"] = record["selected"]
    return doc


class Sync:
    def __init__(self, manager):
        self.manager = manager
        self.path = manager.directory / "webdav.json"
        self.gate = threading.Lock()
        self.failed = False
        self.status = "尚未同步"
        try:
            self.options = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(self.options, dict):
                raise ValueError()
        except (ValueError, OSError, RecursionError):
            self.options = {}

    def public(self):
        configured = bool(self.options.get("url"))
        return {"configured": configured, "status": self.status, "failed": self.failed,
                "dns": self.options.get("dns", not configured), "selection": self.options.get("selection", not configured)}

    def save(self, options):
        from .manager import write_private
        write_private(self.path, json.dumps(options, ensure_ascii=False))
        self.options = options

    def run(self, payload):
        if not self.gate.acquire(blocking=False):
            raise ValueError("另一次同步仍在进行。")
        try:
            self.execute(payload)
            self.failed = False
        except ValueError as exc:
            self.failed = True
            self.status = str(exc)
            raise
        finally:
            self.gate.release()

    def execute(self, payload):
        action = payload.get("action")
        if action == "options":
            if not self.options.get("url"):
                raise ValueError("请先保存 WebDAV 设置。")
            if set(payload) != {"action", "dns", "selection"} or any(
                    type(payload[k]) is not bool for k in ("dns", "selection")):
                raise ValueError("同步范围无效。")
            self.save({**self.options, "dns": payload["dns"], "selection": payload["selection"]})
            self.status = "同步范围已保存"
            return
        if action == "save":
            previous = self.public()
            opts = dict(self.options)
            if any(payload.get(k) for k in ("url", "user", "password")):
                fields = {k: payload.get(k) for k in ("url", "user", "password")}
                if (not all(isinstance(s, str) and s and len(s) < 4096 for s in fields.values())
                        or not fields["user"].strip() or ":" in fields["user"]):
                    raise ValueError("更换账户时请同时填写目录、用户名和密码。")
                fields["user"] = fields["user"].strip()
                fields["url"] = fields["url"].strip()
                if any(opts.get(k) != fields[k] for k in ("url", "user")):
                    opts.pop("base", None)
                opts.update(fields)
            if not opts.get("url"):
                raise ValueError("请先配置 WebDAV。")
            Dav(opts)
            self.save({**opts, "dns": payload.get("dns", previous["dns"]) is True,
                       "selection": payload.get("selection", previous["selection"]) is True})
            self.status = "连接设置已保存"
            return
        if action == "forget":
            self.save({})
            self.status = "已清除本机同步设置"
            return
        if action not in ("push", "pull", "merge", "check") or not self.options.get("url"):
            raise ValueError("请先保存 WebDAV 设置。")
        opts, m = self.options, self.manager
        dav = Dav(opts)
        if action == "check":
            self.status = dav.check()
            return
        with m.lock:
            if action != "push" and m.core and m.core.poll() is None:
                raise ValueError("拉取和合并前请先停止核心。")
            snapshot = (m.source, m.settings.get("selected_node"), m.node_order)
        source, selected, order = snapshot
        local = dict(source_map(source), order=order, selected=selected) if source else {}
        old, etag = dav.request("GET")
        remote = decode(old) if old is not None else {}
        if not remote and action == "pull":
            raise ValueError("目录中没有 ruleproxy.json，请先从另一端上传。")
        if not local and (action == "push" or not remote):
            raise ValueError("请先导入配置。")
        left = local.copy()
        for key, option in (("dns", "dns"), ("selected", "selection")):
            if not opts.get(option):
                left.pop(key, None)
                if key in remote:
                    left[key] = remote[key]
        output = remote if action == "pull" or not local else left
        if action == "merge" and remote and local:
            output = merge(opts.get("base", {}), left, remote)
        doc = encode(output)
        portable = decode(json.dumps(doc).encode())
        if action != "push":
            applied = {k: portable[k] for k in KEYS if k in portable}
            if not opts.get("dns"):
                applied.pop("dns", None)
                if local.get("dns"):
                    applied["dns"] = local["dns"]
            target = portable.get("selected") if opts.get("selection") else selected
            new_source = dump(applied)
            compile_config(new_source, secret="validation")
        if action != "pull" and local:
            dav.write(doc, old, etag)
        with m.lock:
            if action != "push":
                if m.core and m.core.poll() is None:
                    raise ValueError("核心已启动，请停止后重新同步。")
                if snapshot != (m.source, m.settings.get("selected_node"), m.node_order):
                    raise ValueError("本机配置已变更，请重新同步。")
                m.import_yaml(new_source, order=doc["order"], selected=target)
            self.save({**opts, "base": portable})
        self.status = {"push": "上传并回读校验成功", "pull": "已拉取并验证", "merge": "合并并校验成功"}[action]
