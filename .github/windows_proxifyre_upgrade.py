"""Upgrade each of the published v0.5.6 and v0.5.7 packages in a disposable hosted Server VM."""
from __future__ import annotations

import ctypes
from hashlib import sha256
import io
import json
import os
import secrets
import traceback
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile


RELEASES = {
    "0.5.6": (461680, "5d3430c09eb2d0d0a47636a7d605967752575be528da87b97edf240decfa906a"),
    "0.5.7": (502159, "9172bbb37fbe31ca98bfb43210f78cb1ab25835e55c316dc07b9d962a9db6e1c"),
}


def extract_release(data, dest, version):
    size, digest = RELEASES[version]
    if len(data) != size or sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected Windows v{version} setup digest")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        seen, total = set(), 0
        for item in archive.infolist():
            name = PurePosixPath(item.filename)
            total += item.file_size
            if (name.is_absolute() or '..' in name.parts or ':' in item.filename or '\\' in item.filename
                    or item.filename != item.orig_filename or stat.S_ISLNK(item.external_attr >> 16)
                    or item.filename.casefold() in seen or total > 16 * 1024**2):
                raise ValueError(f"Unsafe v{version} setup artifact")
            seen.add(item.filename.casefold())
        archive.extractall(dest)
    scripts = list(dest.glob("*/.github/build_windows_package.py"))
    if len(scripts) != 1:
        raise ValueError(f"Unexpected v{version} online installation layout")
    return scripts[0]


def stage_release(lab, bundle, version, name):
    url = f"https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v{version}/{name}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=35) as response:
                data = response.read(RELEASES[version][0] + 1)
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2)
    builder = extract_release(data, lab / "legacy-source", version)
    old = lab / "legacy-stage"
    cache = lab / "legacy-assets"
    cache.mkdir()
    # Each builder independently checks every reused asset against
    # that release's pins. The old engine and bundle come from its own URLs.
    for path in (bundle / "installers").iterdir():
        if version == "0.5.7" or path.name in {"VC_redist.x64.exe", "Windows.Packet.Filter.3.6.2.1.x64.msi"}:
            (cache / path.name).write_bytes(path.read_bytes())
    build = subprocess.run([sys.executable, "-I", "-S", "-B", str(builder), str(old),
                            "--stage-only", "--asset-cache", str(cache)], capture_output=True, timeout=420)
    if build.returncode:
        cause = build.stderr.decode("utf-8", "replace").splitlines()[-1:]
        raise RuntimeError(f"v{version} stage failed: " + str(cause)[:190])
    return old


def check_upgrade(harness, bundle, spec, username, password, owner, report, fixture, version):
    lab, installed = harness.LAB, harness.INSTALLED
    state_dir = lab / "actors/legacy-state"
    def route(stage, image):
        token = secrets.token_hex(8)
        test = lab / (token + ".json")
        output = lab / "actors" / (token + ".json")
        harness.write(test, {"role": stage, "nonce": fixture.nonce, "token": token, "count": 2,
                             "target": "1.1.1.1", "family": "ipv4", "protocol": "tcp", "literal_host": True})
        exe = lab / "runtime" / (image + ".exe")
        process = harness.launch_user([exe, "-I", "-S", lab / "actor.py", "--actor", test,
                                       "--actor-result", output], username, password, owner)
        try:
            if process.wait(timeout=40):
                raise RuntimeError("Upgrade actor failed at " + stage)
        finally:
            process.terminate()
            process.close()
        actor = json.loads(output.read_bytes())
        if (actor.get("is_elevated") is not False or Path(actor["exe"]) != exe.resolve()
                or len(actor["rows"]) != 2 or not all(row["controlled_proxy_response"] and
                row.get("node") == "B" for row in actor["rows"])):
            raise RuntimeError("Saved route did not use node B at " + stage)
        phase = {"label": stage + "_" + image, "token": token, "expected_node": "B", "actor": actor}
        observed = harness.receiver_evidence([phase], fixture.snapshot())[0]
        report["receiver_phase_evidence"].append(observed)
        if not observed["passed"]:
            raise RuntimeError("Missing independent upgrade receiver evidence")

    # Use a separate state directory and the same ordinary installation owner.
    def panel(previous=None):
        process = harness.launch_user([installed / "python/python.exe", "-I", "-S", "-m", "ruleproxy",
            "--no-browser", "--state-dir", str(state_dir), "--port", "29879", "--proxy-port", "21809",
            "--controller-port", "30097"], username, password, owner)
        url = "http://127.0.0.1:29879"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        headers = {"Origin": url, "Content-Type": "application/json"}
        def api(path="/api/state", data=None):
            request = urllib.request.Request(url + path, headers=headers,
                                             data=None if data is None else json.dumps(data).encode())
            with opener.open(request, timeout=60) as response:
                return json.loads(response.read(2 * 1024**2))
        try:
            state = harness.wait_for(api, timeout=45)
            if harness.process_elevated(process.pid) or not state["protection"]["supported"]:
                raise RuntimeError("Unable to verify the ordinary installed panel")
            headers["X-RuleProxy-Token"] = state["token"]
            if previous is None:
                api("/api/import", {"yaml": spec["yaml"]})
                api("/api/apps", {"path": str(lab / "runtime/selected.exe"), "label": "Saved",
                                  "adapter": "environment", "related_paths": [str(lab / "runtime/helper.exe")]})
                state = api("/api/node", {"name": "B"})
            if (state["selected_node"] != "B" or len(state["apps"]) != 1
                    or state["apps"][0]["related_paths"] != [str(lab / "runtime/helper.exe")]):
                raise RuntimeError("Legacy settings and node choice did not survive")
            ident = state["apps"][0]["id"]
            running = api("/api/start", {})
            status = running["protection"]["status"]
            if not running["running"] or not status["engine_running"] or status["path_count"] != 2:
                raise RuntimeError("Legacy selection did not start the installed engine")
            if previous is None:
                if version == "0.5.7" and status.get("policy_protocol") != 2:
                    raise RuntimeError("v0.5.7 control fixture did not use protocol 2")
                if version == "0.5.6" and ("policy_protocol" in status or "windows_network" in running):
                    raise RuntimeError("v0.5.6 control fixture unexpectedly uses the new protocol")
            elif (ident != previous or status["policy_protocol"] != 3 or "windows_app_guard" in running
                    or running["windows_network"] != {"dns": {"mode": "Direct"}, "ipv6": "auto", "excludes": []}):
                raise RuntimeError("The upgraded controller changed an application or network default")
            for image in ("selected", "helper"):
                route("legacy" if previous is None else "upgraded", image)
            if previous is None and version == "0.5.7":
                # The published panel can report an IPC error *after* committing
                # its filters. Verify the actual guards and interrupt this lab
                # panel so a normal stop cannot clean them before the upgrade.
                try:
                    api("/api/app-guard", {"enabled": True})
                except urllib.error.HTTPError as error:
                    if error.code != 400:
                        raise
                    error.close()
                guard = api()["protection"]["status"]["app_guard"]
                if guard.get("active") is not True or guard.get("app_count") != 2:
                    raise RuntimeError("Published guard did not protect both disposable actors")
                process.terminate()
                process.wait(timeout=15)
                return ident
            api("/api/stop", {})
            api("/api/quit", {})
            if process.wait(timeout=30):
                raise RuntimeError("Upgrade panel did not exit cleanly")
            return ident
        finally:
            process.terminate()
            process.close()

    def legacy_filters(present):
        # Read the installed provider and layer under the original owner's
        # identity. Never create a filter from current product code.
        program = """
import json, sys, time
from pathlib import Path
from ruleproxy.windows_proxy_service import ServiceControl
from ruleproxy.windows_app_guard import AppGuard, _Engine
metadata = json.loads((Path(sys.argv[1]) / "deployment.json").read_bytes())
control = ServiceControl()
for _ in range(100):
    if control.status()["state"] == 1:
        break
    time.sleep(.2)
else:
    raise RuntimeError("Proxy engine never released")
guard = AppGuard(metadata)
expected = sys.argv[2] == "present"
with _Engine() as engine:
    if guard._owned_provider(engine) != expected or guard._owned_sublayer(engine) != expected:
        raise RuntimeError("Unexpected legacy WFP registration")
if expected and guard.status().get("app_count") != 2:
    raise RuntimeError("Lost the persistent WFP fixture before setup")
"""
        stage = "present" if present else "removed"
        probe = subprocess.run([installed / "python/python.exe", "-I", "-S", "-B", "-c", program,
                                str(installed), stage], capture_output=True, timeout=45)
        if probe.returncode:
            cause = probe.stderr.decode("utf8", "replace").splitlines()[-1:]
            raise RuntimeError("Legacy filters check failed: " + str(cause)[:155])
        report["checks"]["legacy_filters_" + stage] = True

    def preferences(stage):
        # Use the shipped legacy lease writer once. Closing only its lock
        # represents an interrupted process without touching any real profile.
        program = """
import ctypes, json, os, sys
from pathlib import Path
if ctypes.windll.shell32.IsUserAnAdmin():
    raise RuntimeError("Expected a disposable ordinary user")
profile = Path(os.environ["APPDATA"]) / "Gemini"
receipt = profile / ".ruleproxy-proxy-recovery.json"
target = profile / "Preferences"
original = {"proxy": {"mode": "direct"}, "fixture": {"preserved": 42}}
if sys.argv[1] == "create":
    from ruleproxy.windows_gemini_native_proxy import require_idle
    from ruleproxy.windows_gemini_preferences import acquire
    profile.mkdir(exist_ok=False)
    target.write_text(json.dumps(original), encoding="ascii")
    lease = acquire(profile, receipt, 21809, require_idle)
    lease.lock.close()
current = json.loads(target.read_bytes())
if sys.argv[1] == "restored":
    if receipt.exists() or current != original:
        raise RuntimeError("Legacy Gemini preferences were not restored")
elif not receipt.is_file() or current.get("proxy") == original["proxy"] or current.get("fixture") != original["fixture"]:
    raise RuntimeError("Missing legacy Gemini receipt")
"""
        # CreateProcessWithLogonW caps the command line at 1,024 characters.
        # Keep the code in the administrator-owned read-only lab, like actor.py.
        script = lab / ("gemini-" + stage + ".py")
        with script.open("x", encoding="utf-8") as stream:
            stream.write(program)
        process = harness.launch_user([installed / "python/python.exe", "-I", "-S", "-B", script, stage],
                                      username, password, owner)
        try:
            if process.wait(timeout=30):
                raise RuntimeError("Legacy Gemini preference check failed at " + stage)
            report["checks"]["legacy_receipt_" + stage] = True
        finally:
            process.terminate()
            process.close()

    def install(source, step):
        receipt = harness.execute_script(source / "scripts/windows-setup.ps1", owner, source)
        report["upgrade"][step] = receipt
        if receipt["returncode"]:
            raise RuntimeError("Upgrade setup failed at " + step + ": " + receipt["stderr"][:130])
        deployment = json.loads((installed / "deployment.json").read_text(encoding="utf-8-sig"))
        if deployment["owner_sid"] != owner:
            raise RuntimeError("Unexpected upgrade owner")
        # v0.5.6 predates proxifyre_version. Bind both generations to their
        # pinned MSI and check the actual installed executable and DLL.
        expected, digest = (("2.6.4", "ef64b295485cd16ad3e41a6b7d56e7ab46da2093ff64389edc17545157777de1")
                            if step == "install_legacy" and version == "0.5.6" else
                            ("2.11.0", "1253e065d3521f9d2e8d6b5dd886b1445adaa50767c4d869ac53722c92b8228c"))
        manifest = json.loads((installed / "package-manifest.json").read_bytes())
        msi = manifest["installers"]["proxifyre_msi"]
        name = f"ProxiFyre-{expected}-win-x64.msi"
        if (msi["name"] != name or msi["sha256"] != digest or harness.digest(source / "installers" / name) != digest
                or (expected == "2.11.0" and deployment.get("proxifyre_version") != expected)):
            raise RuntimeError("Unexpected engine installer identity during upgrade")
        engine = Path(deployment["proxifyre_root"])
        actual = {name: harness.digest(engine / name) for name in ("ProxiFyre.exe", "socksify.dll")}
        if any(deployment["proxifyre_files"].get(name) != value for name, value in actual.items()):
            raise RuntimeError("Installed engine files disagree with the deployment receipt")
        report["upgrade"][step]["identity"] = {"version": expected, "msi_sha256": digest, "files": actual}
        if step != "install_legacy":
            same = actual == report["upgrade"]["install_legacy"]["identity"]["files"]
            if same != (version == "0.5.7"):
                raise RuntimeError("Unexpected engine identity after upgrade")
            if (version == "0.5.7" or step == "repair_in_place") and (
                    "Reusing verified installed components" not in receipt["stdout"]):
                raise RuntimeError("Unexpected driver repair despite matching verified pins at " + step)
            if version == "0.5.7" or step == "repair_in_place":
                report["checks"]["verified_reuse_" + step] = True
        return expected

    name = f"RuleProxy-Web-{version}-windows-x64-online-setup.zip"
    report["upgrade"] = {"release": name, "sha256": RELEASES[version][1]}
    legacy = stage_release(lab, bundle, version, name)
    install(legacy, "install_legacy")
    ident = panel()
    if version == "0.5.7":
        legacy_filters(True)
    preferences("create")
    # The new code must direct the operator to Setup before sending a v3 apply.
    probe = subprocess.run([str(bundle / "python/python.exe"), "-I", "-S", "-B", "-c",
        "import sys;sys.path.insert(0,sys.argv[1]);from ruleproxy.windows_proxy_runtime import Runtime;"
        "r=Runtime(sys.argv[2]).probe();sys.exit(0 if r.get('code')=='setup_required' "
        "and 'Setup-Windows.cmd' in r.get('detail','') else 1)", str(bundle), str(installed)],
        timeout=40, capture_output=True)
    if probe.returncode:
        raise RuntimeError("New panel did not identify the legacy service")
    report["checks"]["legacy_upgrade_hint"] = True
    def hashes():
        return {name: harness.digest(state_dir / name) for name in ("settings.json", "source.yaml")}
    before = hashes()
    for step in ("upgrade_in_place", "repair_in_place"):
        if install(bundle, step) != "2.11.0" or hashes() != before:
            raise RuntimeError(f"Setup failed to preserve v{version} user files")
        if version == "0.5.7":
            legacy_filters(False)
    preferences("pending")
    panel(ident)
    preferences("restored")
    tag = version.replace(".", "_")
    report["checks"][f"gemini_{tag}_receipt_restored"] = True
    report["upgrade"]["preserved_sha256"] = before
    report["checks"][f"upgrade_{tag}_to_2_11_and_repair"] = True
    result = harness.execute_script(installed / "scripts/windows-uninstall.ps1", owner)
    if result["returncode"] or installed.exists():
        raise RuntimeError("Upgraded installation did not uninstall cleanly")
    report["checks"]["upgrade_uninstall"] = True


def run(harness, package_dir, output, version):
    """A separate GitHub-hosted Server job with the same final ZIP."""
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    report = {"status": "failed_or_incomplete", "checks": {}, "receiver_phase_evidence": []}
    try:
        if os.name != "nt" or sys.getwindowsversion().product_type != 3 or not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("A disposable Windows Server administrator session is required")
        username, password, owner = (os.environ.pop("RULEPROXY_TEST_" + key) for key in ("USER", "PASSWORD", "SID"))
        report["build"] = sys.getwindowsversion().build
        bundle = harness.prepare_lab(package_dir, report)
        harness.prepare_runtime(bundle, report)
        module = harness.module(Path(__file__).with_name("windows_proxy_compare_fixture.py"), "upgrade_fixture")
        hosts = Path(os.environ["SystemRoot"]) / "System32/drivers/etc/hosts"
        before = hosts.read_bytes()
        with module.Fixture(bundle / "bin/windows-amd64/mihomo.exe", harness.LAB / "test-fixture") as fixture:
            fixture.stop_proxy()
            proxies = harness.fixture_nodes(fixture, report, before)
            spec = {"yaml": json.dumps({"proxies": proxies,
                    "proxy-groups": [{"name": "Select", "type": "select", "proxies": ["A", "B"]}],
                    "rules": ["MATCH,Select"]})}
            check_upgrade(harness, bundle, spec, username, password, owner, report, fixture, version)
        if hosts.read_bytes() != before or len(report["receiver_phase_evidence"]) != 4:
            raise RuntimeError("Upgrade evidence or cleanup is incomplete")
        report["checks"]["saved_routes_both_versions"] = True
        report["status"] = "passed_server_upgrade_qualification"
    except Exception as exc:
        report.update(error_type=type(exc).__name__, error=str(exc)[:240], traceback=traceback.format_exc()[-10000:])
    harness.write(output / "upgrade-report.json", report)
    print("UPGRADE_EVIDENCE " + json.dumps({
        "status": report["status"], "checks": report["checks"], "build": report.get("build"),
        "zip": report.get("package", {}).get("sha256"), "error_type": report.get("error_type"),
        "receivers": [row["label"] for row in report["receiver_phase_evidence"] if row["passed"]],
        "stages": list(report.get("upgrade", {}))}, ensure_ascii=True), flush=True)
    return 0 if report["status"] == "passed_server_upgrade_qualification" else 1
