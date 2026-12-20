"""Installed-product tests inside a disposable Windows ordinary-user session.

Only the independent SOCKS receivers supply success markers. Actor binaries
are copies of the verified embedded runtime, not third-party applications.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time


def held_socket(port, ready, release, marker):
    """Keep an attributable TCP connection and an unrelated UDP binding open."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.create_connection(
            ("127.0.0.1", port) if port else ("1.1.1.1", 80), timeout=6) as stream:
        udp.bind(("127.0.0.1", 0))
        if port:
            stream.sendall(b"CONNECT 1.1.1.1:80 HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n")
            header = stream.recv(1024)
            if b" 200 " not in header:
                raise RuntimeError("Mihomo CONNECT failed")
        if marker != "-":
            path = b"/diagnostics/" + marker.encode("ascii")
            stream.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: 1.1.1.1\r\n"
                           b"Expect: 100-continue\r\nContent-Length: 1\r\n\r\n")
            received = b""
            while b"\r\n\r\n" not in received and len(received) < 4096:
                chunk = stream.recv(1024)
                if not chunk:
                    break
                received += chunk
            if received != b"HTTP/1.1 100 Continue\r\nX-Route: " + path + b"\r\n\r\n":
                raise RuntimeError("Missing independent diagnostic marker")
        else:
            stream.sendall(b"G")
        Path(ready).write_text(json.dumps({"pid": os.getpid(), "tcp": stream.getsockname()[1],
                                           "udp": udp.getsockname()[1]}), encoding="ascii")
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and not Path(release).exists():
            time.sleep(.05)
        if marker != "-":
            stream.sendall(b"!")
            if b" 200 " not in stream.recv(4096):
                raise RuntimeError("Held route did not reach the fixture")


def discover_resolver(candidates):
    """Require valid UDP and length-prefixed TCP DNS replies from one endpoint."""
    for address in dict.fromkeys([*candidates, "1.1.1.1", "8.8.8.8"]):
        try:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                identifier = secrets.token_bytes(2)
                question = identifier + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
                with socket.socket(socket.AF_INET, kind) as stream:
                    stream.settimeout(3)
                    stream.connect((address, 53))
                    if kind == socket.SOCK_STREAM:
                        stream.sendall(struct.pack("!H", len(question)) + question)
                        data = b""
                        while len(data) < 14:
                            chunk = stream.recv(1024)
                            if not chunk:
                                break
                            data += chunk
                        data = data[2:]
                    else:
                        stream.send(question)
                        data = stream.recv(8192)
                    if len(data) < 12 or data[:2] != identifier or not data[2] & 128:
                        raise ValueError("Unverified direct DNS reply")
            return address
        except (OSError, ValueError):
            continue
    raise RuntimeError("No working IPv4 UDP+TCP DNS resolver for the Direct control")


def qualify_auto_ipv6(lab, spec, result, phase, check):
    """Run an independent installed manager after the normal panel exits.

    Substitute only the public HTTPS target with a fixed documentation IPv6
    address on the disposable test network. Keep the actual route lookup,
    Mihomo URL test, selected node, pipe, SCM, NDIS and actor sockets.
    """
    from ruleproxy import windows_proxy_selection as selection
    from ruleproxy.manager import Manager
    original = selection._IPV6_PROBE_URL
    file = Path(spec["engine"]) / "app-config.json"
    observed = result["route_evidence"]["auto_switch"] = []
    manager = Manager(lab / "actors/auto-state", 29878, mixed_port=21808, controller_port=30096)
    try:
        selection._IPV6_PROBE_URL = "http://[2001:db8:211::2]:80/capability/" + spec["nonce"]
        manager.import_yaml(spec["yaml"])
        manager.add_app({"label": "IPv6 selector", "path": str(lab / "runtime/selected.exe"),
                         "adapter": "environment"})
        manager.select_node("A")
        manager.start()
        previous = None
        for label, node, supported in (("initial", "A", False), ("positive", "B", True), ("return", "A", False)):
            if previous:
                manager.select_node(node)
            state = manager.state()
            status = state["protection"]["status"]
            current = json.loads(file.read_text(encoding="utf-8-sig"))
            families = current["proxies"][0]["supportedAddressFamilies"]
            observed.append({"node": node, "available": state["ipv6_available"], "families": families})
            check("auto_node_" + label, state["selected_node"] == node
                  and state["windows_network"]["ipv6"] == "auto" and state["ipv6_available"] is supported
                  and families == (["IPv4", "IPv6"] if supported else ["IPv4"])
                  and current["logLevel"] == "Info" and status["running"] and status["engine_pid"] > 0
                  and (not previous or (status["engine_pid"] != previous["engine_pid"] and
                                         status["generation"] == previous["generation"] + 1)))
            phase("auto_actor_" + label, "selected", node, family="ipv6" if supported else "ipv4")
            previous = status
    finally:
        selection._IPV6_PROBE_URL = original
        manager.close()


def qualify(lab, spec, result, api, phase, check, wait_for, edge, url):
    root = lab / "actors/ScopeFixtures"
    runtime = lab / "runtime"
    file = Path(spec["engine"]) / "app-config.json"
    evidence = result["route_evidence"] = {"reloads": 0, "scope_changes": [], "families": [],
                                            "synthetic_applications": True}

    def config():
        return json.loads(file.read_text(encoding="utf-8-sig"))

    def status():
        return api()["protection"]["status"]

    def diagnostic(action="inspect", **fields):
        return api("/api/windows/diagnostics", {"action": action, **fields})

    def reload(name, path, body, *, changed=True):
        before = status()
        state = api(path, body)
        after = status()
        moved = (after["generation"] == before["generation"] + 1 and
                 before["engine_pid"] != after["engine_pid"] and after["engine_pid"] > 0)
        stable = (after["generation"] == before["generation"] and after["engine_pid"] == before["engine_pid"])
        check(name, (moved if changed else stable) and after["running"] and config()["logLevel"] == "Info")
        evidence["reloads"] += int(moved)
        return state

    def network(name, *, ipv6="ipv4", changed=True):
        value = {"ipv6": ipv6}
        state = reload(name, "/api/windows/network", value, changed=changed)
        evidence["families"].append(config()["proxies"][0]["supportedAddressFamilies"])
        return state

    def scope(ident, value):
        reload("scope_" + value + "_reload", "/api/apps/" + ident + "/scope", {"scope": value})
        evidence["scope_changes"].append(value)

    def add(image, args=()):
        reply = api("/api/apps", {"label": image.stem, "path": str(image),
                                  "adapter": "environment", "args": list(args)})
        return next(item for item in reply["apps"] if Path(item["path"]) == image.resolve())

    def remove(ident):
        api("/api/apps/" + ident, method="DELETE")

    def copy_image(folder, name):
        shutil.copytree(runtime, folder)
        path = folder / name
        shutil.copyfile(folder / "python.exe", path)
        return path

    def held(image, state, *, parent=None, transparent=False):
        label = ("transparent_" if transparent else "") + state
        marker = secrets.token_hex(8)
        ready, release = root / (marker + ".ready"), root / (marker + ".release")
        port = spec["proxy_port"] if state == "proxied" and not transparent else 0
        command = [str(image), "-I", "-S", str(Path(__file__)), "--hold", str(port),
                   str(ready), str(release), spec["nonce"] + "/" + marker if port or transparent else "-"]
        if parent:
            command = [str(parent), "-I", "-S", "-c",
                       "import subprocess,sys,time;time.sleep(.35);sys.exit(subprocess.call(sys.argv[1:]))", *command]
        process = subprocess.Popen(command)
        try:
            ports = wait_for(lambda: json.loads(ready.read_text("ascii")), timeout=10)
            def observed():
                report = diagnostic()
                rows = [row for row in report["rows"] if row.get("pid") == ports["pid"]]
                evidence["held_" + label] = [{k: row.get(k) for k in ("protocol", "state", "depth", "reason")}
                                             for row in rows[:4]]
                evidence["snapshot_" + label] = {
                    "controller": report["controller_available"],
                    "tcp": any(r.get("protocol") == "TCP" and r.get("port") == ports["tcp"] for r in rows),
                    "udp": any(r.get("protocol") == "UDP" and r.get("port") == ports["udp"] for r in rows)}
                return (report["controller_available"] and
                        any(row["state"] == state and row["port"] == ports["tcp"] and
                            row["protocol"] == "TCP" and row["depth"] == int(bool(parent)) for row in rows) and
                        any(row["state"] == "unknown" and row["port"] == ports["udp"] and
                            row["protocol"] == "UDP" for row in rows))
            check("live_" + label + "_and_unattributed_udp", wait_for(observed, timeout=7))
        finally:
            release.touch()
            process.wait(timeout=15)
        check("held_" + label + "_actor", process.returncode == 0)
        if port or transparent:
            name = "live_" + label if transparent else "live_mihomo_confirmed"
            result["phases"].append({"label": name, "token": marker,
                                     "expected_node": "B", "actor": {"rows": [{"token": marker}]}})

    initial = api()
    check("v3_service_direct_defaults", status()["policy_protocol"] == 3 and "windows_app_guard" not in initial
          and initial["windows_network"] == {"dns": {"mode": "Direct"}, "excludes": [], "ipv6": "auto"}
          and config()["dns"] == {"mode": "Direct"} and config()["logLevel"] == "Info")
    check("auto_fails_closed_for_fixture", initial["ipv6_available"] is False and all(
          item["supportedAddressFamilies"] == ["IPv4"] for item in config()["proxies"]))
    with contextlib.ExitStack() as stack:
        root.mkdir()
        stack.callback(shutil.rmtree, root, ignore_errors=True)
        main = copy_image(root / "Orbit", "Orbit.exe")
        inner = copy_image(root / "Orbit/app-1.0", "assistant.exe")
        external = copy_image(root / "Separate", "RdpSync.exe")
        sibling = main.with_name("Orbit.exe.other.exe")
        duplicate = external.with_name("Orbit.exe")
        excluded = external.with_name("ProxiFyreUI.exe")
        near_exclude = external.with_name("ProxiFyreUI.exe.other.exe")
        for dest in (sibling, duplicate, excluded, near_exclude):
            shutil.copyfile(main, dest)
        parent = add(main)
        check("unknown_program_defaults_exact", parent["effective_scope"] == "exact")
        phase("only_main_direct_helper", inner, None)
        phase("only_main_proxy", main, "B")
        phase("prefix_collision_direct", sibling, None)
        phase("other_folder_same_name_direct", duplicate, None)
        # A real NTFS junction in a controlled tree must fail before any
        # privileged config write. Leave the external fixture intact.
        stable = status()
        junction = main.parent / "junction"
        shell = str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe")
        subprocess.run([shell, "/d", "/c", "mklink", "/J", str(junction), str(external.parent)],
                       capture_output=True, check=True, timeout=15)
        try:
            rejected = api("/api/apps/" + parent["id"] + "/scope", {"scope": "directory"}, expected=400)
            check("junction_rejected_without_reloading", "重解析点" in rejected["error"] and
                  status()["engine_pid"] == stable["engine_pid"] and status()["generation"] == stable["generation"])
        finally:
            junction.rmdir()
        check("junction_target_untouched", external.is_file())
        scope(parent["id"], "directory")
        phase("recursive_folder_helper", inner, "B")
        phase("directory_includes_sibling", sibling, "B")
        newer = copy_image(root / "Orbit/app-2.0/nested", "assistant.exe")
        phase("recursive_folder_after_update", newer, "B")
        phase("outside_folder_direct", external, None)
        scope(parent["id"], "children")
        phase("children_not_entire_folder", inner, None)
        phase("etw_external_child", external, "B", parent=main)
        phase("similar_parent_no_inheritance", external, None, parent=sibling)
        phase("etw_grandchild", external, "B", parent=[main, inner])
        phase("etw_exited_launcher", external, "B", parent=main, exit_launcher=True)
        probe = diagnostic()
        evidence["etw"] = probe.get("etw")
        check("etw_tracking_running", probe["etw"]["state"] == "running" and
              not probe["etw"]["events_lost"] and not probe["etw"]["buffers_lost"])
        check("protected_excludes", {r"**\mihomo.exe", r"**\ProxiFyre.exe", r"**\ProxiFyreUI.exe"}.issubset(
              config()["excludes"]))
        phase("excluded_etw_child_direct", excluded, None, parent=main)
        phase("excluded_ancestor_breaks_chain", inner, None, parent=[main, excluded])
        phase("prefix_exclusion_does_not_cut_chain", near_exclude, "B", parent=main)
        network("same_policy_no_restart", ipv6="auto", changed=False)
        stable = status()
        for field, value in (("excludes", ["pwsh.exe"]), ("dns", {"mode": "Proxy"})):
            rejected = api("/api/windows/network", {"ipv6": "ipv4", field: value}, expected=400)
            check("reject_legacy_" + field, bool(rejected["error"]) and status()["engine_pid"] == stable["engine_pid"])
        held(excluded, "direct", parent=main)
        held(main, "proxied")
        # Prove via the receiver that this socket crossed the proxy. With no
        # engine four-tuple yet the panel must still report it as unknown.
        held(main, "unknown", transparent=True)
        for _ in range(3):
            check("inspect_does_not_restart", diagnostic()["running"] and config()["logLevel"] == "Info" and
                  status()["engine_pid"] == stable["engine_pid"] and status()["generation"] == stable["generation"])

        # Network actors never receive a proxy flag or environment. Prove
        # simultaneous routes, inheritance and rebinding by receiver tokens.
        pin_url = "/api/apps/" + parent["id"] + "/node"
        rejected = api(pin_url, {"node": "not-in-list"}, expected=400)
        check("invalid_node_no_restart", bool(rejected["error"]) and status()["engine_pid"] == stable["engine_pid"])
        fixed = reload("pin_separate_endpoint", pin_url, {"node": "A"})
        endpoints = {item["socks5ProxyEndpoint"] for item in config()["proxies"]}
        check("two_local_endpoints", len(endpoints) == 2 and all(p.startswith("127.0.0.1:") for p in endpoints)
              and fixed["selected_node"] == "B" and any(a["id"] == parent["id"] and
                  a.get("proxy_node") == "A" for a in fixed["apps"]))
        phase("pinned_main_a", main, "A")
        phase("pinned_udp_a", main, "A", "udp", connected=True)
        phase("pinned_child_a", external, "A", parent=main)
        phase("default_still_b", "selected", "B")
        api("/api/node", {"name": "A"})
        phase("changed_main_a", "selected", "A")
        api("/api/node", {"name": "B"})
        phase("pinned_after_switch", main, "A")
        phase("changed_main_b", "helper", "B")
        scope(parent["id"], "directory")
        phase("pinned_directory_a", newer, "A")
        scope(parent["id"], "exact")
        phase("pinned_exact_a", main, "A")
        phase("pinned_exact_child_direct", external, None, parent=main)
        scope(parent["id"], "children")
        reload("restore_follow", pin_url, {"node": None})
        phase("etw_restored_child", external, "B", parent=main)
        check("one_local_endpoint", len({r["socks5ProxyEndpoint"] for r in config()["proxies"]}) == 1)

        # Change one field each time, verifying SCM process identity as well
        # as the policy file and the independently received connection token.
        resolver = discover_resolver(spec["resolvers"])
        phase("selected_direct_tcp_53", main, None, "tcp_dns", target=resolver)
        phase("selected_direct_udp_53", main, None, "udp", target=resolver, udp_port=53, connected=True)
        check("dns_remains_direct", config()["dns"] == {"mode": "Direct"})
        selected = network("family_select_ipv4", changed=False)
        check("manual_ipv4_reuses_identical_policy", selected["windows_network"]["ipv6"] == "ipv4"
              and all(r["supportedAddressFamilies"] == ["IPv4"] for r in config()["proxies"]))
        check("ndis_ipv6_documentation_prefix", spec["ipv6_ready"] is True)
        network("family_only_allow_both", ipv6="dual")
        phase("selected_ipv6_to_ipv4_socks", main, "B", family="ipv6")
        network("family_only_block_v6")
        phase("selected_ipv6_block", main, None, family="ipv6", blocked=True, count=1)
        check("ipv6_block_confirmed_in_log", wait_for(lambda: diagnostic()["counts"]["blocked"] > 0, timeout=6))
        retry = phase("selected_ipv4_fallback", main, "B", try_ipv6_first=True)["actor"]
        first = retry["first_ipv6"]
        check("same_process_ipv4_retry", first["pid"] == retry["pid"] and first["connected"] is False
              and bool(first["error"]) and all(row["family"] == "ipv4" for row in retry["rows"]))
        network("family_restore_dual", ipv6="dual")
        phase("ipv6_recovered", main, "B", family="ipv6")
        network("family_restore_auto", ipv6="auto")

        # Use real executable processes and standard per-user layouts. No
        # vendor signing, commercial account, or specific application build
        # is needed for the compatibility contract.
        from ruleproxy.windows_gemini import is_gemini
        local = Path(os.environ["LOCALAPPDATA"]).resolve()
        google = local / "Google/Gemini"
        agy = local / "Programs/antigravity"
        for folder in (google, agy):
            if folder.exists():
                raise RuntimeError("Only fresh disposable user profiles are allowed")
            stack.callback(shutil.rmtree, folder, ignore_errors=True)
        old = copy_image(google / "app-1.17.0", "Gemini.exe")
        (old.parent / "resources").mkdir()
        (old.parent / "resources/app.asar").write_bytes(b"synthetic first version")
        check("gemini_layout_recognized", is_gemini(old))
        holder = root / "launch.json"
        args = [str(lab / "acceptance.py"), "--hold", str(holder), "--child"]

        def launch(app, name):
            holder.unlink(missing_ok=True)
            response = api("/api/apps/" + app["id"] + "/launch", {})
            record = wait_for(lambda: json.loads(holder.read_text("ascii")), timeout=10)
            check(name, response["pid"] == record["pid"] and record["is_elevated"] is False)
            api("/api/apps/" + app["id"] + "/stop", {})

        app = add(old, args)
        check("gemini_smart_children_before_directory",
              app["effective_scope"] == "children" and config()["proxies"][0]["includeChildren"]
              and any(p.endswith("\\**") for p in config()["proxies"][-1]["appNames"]))
        alerts = evidence["gemini_validator"] = diagnostic()["alerts"]
        check("no_early_directory_shadow", "overlap" in alerts and not set(alerts).intersection(
              {"shadow", "ignored", "broad_root", "chain_cut", "etw_off", "etw_loss"}))
        launch(app, "gemini_non_pinned_asar_launch")
        phase("gemini_original_child", external, "B", parent=old)
        new = copy_image(google / "app-99.2.0", "Gemini.exe")
        (new.parent / "resources").mkdir()
        (new.parent / "resources/app.asar").write_bytes(b"synthetic new content")
        helper = copy_image(new.parent / "resources/nested", "renderer.exe")
        shutil.rmtree(old.parent)
        generation = status()["generation"]
        phase("gemini_updated_child_before_reapply", external, "B", parent=new)
        phase("gemini_updated_helper_before_reapply", helper, "B")
        launch(app, "gemini_updated_asar_launch")
        check("same_version_pattern_rebind_no_restart",
              status()["generation"] == generation and any(
                  record["id"] == app["id"] and Path(record["path"]) == new for record in api()["apps"]))
        remove(app["id"])
        entry = copy_image(agy, "Antigravity.exe")
        other = copy_image(agy / "resources/app-3", "new_server.exe")
        check("agy_layout_recognized", entry.is_file() and not (agy / "resources/bin/language_server.exe").exists())
        app = add(entry, args)
        launch(app, "agy_without_fixed_server_launch")
        phase("agy_moved_server", other, "B")
        phase("agy_external_descendant", external, "B", parent=entry)
        remove(app["id"])

        stable = status()
        refused = api("/api/windows/diagnostics", {"action": "start", "confirmed": True}, expected=400)
        check("inspect_only", bool(refused["error"]) and stable["engine_pid"] == status()["engine_pid"]
              and config()["logLevel"] == "Info" and not (file.parent / "proxifyre_log.pcap").exists())
        phase("etw_after_inspect", external, "B", parent=main)
        edge.verify(url, root, check, wait_for, status, config, phase, main, external, newer)
        remove(parent["id"])
        check("scenario_cleanup", len(api()["apps"]) == 1 and config()["logLevel"] == "Info")


if __name__ == "__main__" and sys.argv[1] == "--hold":
    held_socket(int(sys.argv[2]), *sys.argv[3:])
