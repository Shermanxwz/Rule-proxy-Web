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
            stream.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: example.com\r\n"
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

    def network(name, *, excludes=(), ipv6="ipv4", dns=None, changed=True):
        value = {"excludes": list(excludes), "ipv6": ipv6, "dns": dns or {"mode": "Direct"}}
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
                if transparent and state == "proxied":
                    from ruleproxy.windows_proxy_service import _tcp_connections
                    native = _tcp_connections(socket.AF_INET)
                    sockets = [r for r in native if r["pid"] == ports["pid"] and r["local_port"] == ports["tcp"]]
                    traces = [item for item in report["decisions"] if item.get("network") == "tcp"]
                    service_pid = status()["engine_pid"]
                    facts = evidence.setdefault("join", {"attempts": 0})
                    facts.update(attempts=facts["attempts"] + 1, active=report["sample"]["active"],
                        connected=bool(sockets and sockets[0]["state"] == 5), controller=report["controller_available"],
                        target=any(r["remote"] == "1.1.1.1" and r["remote_port"] == 80 for r in sockets),
                        redirects=len(traces), port_seen=any(t["local_port"] == ports["tcp"] for t in traces),
                        tuple_seen=any(all(t.get(k) == r[k] for k in ("local", "local_port", "remote", "remote_port"))
                                       for t in traces for r in sockets),
                        loopbacks=sum(r["pid"] == service_pid and r["remote_port"] == spec["proxy_port"]
                                      and r["state"] == 5 for r in native),
                        warnings=len(report["warnings"]))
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
    check("v2_service_direct_defaults", status()["policy_protocol"] == 2 and not initial["windows_app_guard"]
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
        near_exclude = external.with_name("RdpSync.exe.other.exe")
        for dest in (sibling, duplicate, near_exclude):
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
        network("exclusion_alone_restarter", excludes=["RdpSync"])
        check("default_and_user_excludes", {r"**\RdpSync.exe", r"**\mihomo.exe", r"**\ProxiFyre.exe"}.issubset(
              config()["excludes"]))
        phase("excluded_etw_child_direct", external, None, parent=main)
        phase("excluded_ancestor_breaks_chain", inner, None, parent=[main, external])
        network("same_policy_no_restart", excludes=["RDPSYNC.exe"], changed=False)
        rejected = api("/api/windows/network", {"excludes": ["pwsh.exe"], "ipv6": "ipv4",
                                               "dns": {"mode": "Direct"}}, expected=400)
        check("shell_exclusion_refused", "shell" in rejected["error"])
        stable = status()
        held(external, "direct", parent=main)
        held(main, "proxied")
        # Prove via the receiver that this socket crossed the proxy. With no
        # engine four-tuple yet the panel must still report it as unknown.
        held(main, "unknown", transparent=True)
        for _ in range(3):
            check("inspect_does_not_restart", diagnostic()["sample"]["log_level"] == "Info" and
                  status()["engine_pid"] == stable["engine_pid"] and status()["generation"] == stable["generation"])
        network("absolute_path_exclusion", excludes=[str(external)])
        phase("excluded_by_path_direct", external, None, parent=main)
        phase("prefix_exclusion_does_not_cut_chain", near_exclude, "B", parent=main)
        network("remove_exclusion_reload")
        phase("etw_restored_child", external, "B", parent=main)

        # Change one field each time, verifying SCM process identity as well
        # as the policy file and the independently received connection token.
        resolver = discover_resolver(spec["resolvers"])
        phase("selected_direct_tcp_53", main, None, "tcp_dns", target=resolver)
        phase("selected_direct_udp_53", main, None, "udp", target=resolver, udp_port=53, connected=True)
        phase("node_b_before_dns_override", main, "B")
        network("dns_only_reload", dns={"mode": "Proxy"})
        try:
            check("dns_default_destination", "serverOverride" not in config()["dns"])
            phase("proxy_tcp_original_dns", external, "B", "tcp_dns", target="1.1.1.1", dns_original=True)
            phase("proxy_udp_original_dns", external, "B", "udp", target="1.1.1.1", dns_original=True,
                  udp_port=53, connected=True)
            network("dns_override_only_reload", dns={"mode": "Proxy", "serverOverride": "1.1.1.1:39017"})
            policy = config()
            check("global_dns_bound_to_enabled_rule", policy["dns"]["proxyId"] == policy["proxies"][0]["id"])
            phase("unselected_proxy_tcp_53", external, "B", "tcp_dns", target=resolver, dns_override=True)
            phase("unselected_proxy_udp_53", external, "B", "udp", target=resolver, dns_override=True,
                  udp_port=53, connected=True)
            phase("system_dns_client", external, "B", "system_dns", dns_override=True)
            phase("dns_does_not_fallback", external, "B", "tcp_dns", target=resolver, dns_override=True,
                  decline=True, count=1)
            phase("udp_dns_does_not_fallback", external, "B", "udp", target=resolver, dns_override=True,
                  udp_port=53, connected=True, decline=True, count=1)
        finally:
            network("dns_direct_restored")
        phase("direct_tcp_53_after_dns_error", main, None, "tcp_dns", target=resolver)
        phase("direct_udp_53_after_dns_error", main, None, "udp", target=resolver, udp_port=53, connected=True)
        result["system_dns_leak_prevention_tested"] = True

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
        from ruleproxy.windows_antigravity import is_antigravity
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
        check("agy_layout_recognized", is_antigravity(entry) and not (agy / "resources/bin/language_server.exe").exists())
        app = add(entry, args)
        launch(app, "agy_without_fixed_server_launch")
        phase("agy_moved_server", other, "B")
        phase("agy_external_descendant", external, "B", parent=entry)
        remove(app["id"])

        # The service timeout must restore Info without an open browser.
        stable = status()
        refused = api("/api/windows/diagnostics", {"action": "start", "confirmed": False}, expected=400)
        check("deep_consent_required", bool(refused["error"]) and stable["engine_pid"] == status()["engine_pid"])
        sample = diagnostic("start", confirmed=True)
        check("deep_debug_on_demand", sample["sample"]["active"] and config()["logLevel"] == "Debug"
              and status()["engine_pid"] != stable["engine_pid"])
        phase("deep_capture_selected", main, "B")
        held(main, "proxied", transparent=True)
        packet_file = file.parent / "proxifyre_log.pcap"
        def inaccessible(path):
            try:
                with path.open("rb"):
                    return False
            except PermissionError:
                return True
        check("deep_captures_private", inaccessible(packet_file) and inaccessible(file.parent / "logs/logfile.txt"))
        sampled = diagnostic("cancel")
        check("deep_capture_removed", not packet_file.exists() and (file.parent / "logs/logfile.txt").exists())
        evidence["decisions"] = len(sampled["decisions"])
        check("deep_connection_snapshot", any(row.get("network") == "tcp" and row.get("remote") == "1.1.1.1"
              and row.get("remote_port") == 80 for row in sampled["decisions"]))
        check("deep_cancel_restores_info", config()["logLevel"] == "Info"
              and sampled["sample"]["state"] == "cancelled" and not sampled["sample"]["active"])
        sample = diagnostic("start", confirmed=True)
        check("second_sample_started", sample["sample"]["active"] and config()["logLevel"] == "Debug")
        wait_for(lambda: config()["logLevel"] == "Info", timeout=35)
        check("deep_automatic_info_restore", wait_for(lambda: diagnostic()["sample"]["state"] == "completed"))
        check("automatic_capture_removal", not packet_file.exists())
        phase("etw_after_info_restore", external, "B", parent=main)
        edge.verify(url, root, check, wait_for, status, config, phase, main, external, newer)
        remove(parent["id"])
        check("scenario_cleanup", len(api()["apps"]) == 1 and config()["logLevel"] == "Info")


if __name__ == "__main__" and sys.argv[1] == "--hold":
    held_socket(int(sys.argv[2]), *sys.argv[3:])
