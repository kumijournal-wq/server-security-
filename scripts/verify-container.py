"""Verify the unprivileged container on the standard Linux runner, through its public port."""

import codecs
import csv
import hashlib
import io
import os
import json
import shutil
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import sync_playwright


HOST = "site-signal-ci.example"
ORIGIN = "https://" + HOST
TARGET = "https://example.com/"
PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"
STATUS = {"pass": "良好", "warn": "要確認", "fail": "要改善", "na": "対象外", "unknown": "判定不能"}
PRIORITY = {"high": "高", "medium": "中", "low": "低"}


def request(path, method="GET", body=None, headers=None):
    conn = HTTPConnection("127.0.0.1", 18080, timeout=48)
    try:
        conn.request(method, path, body=body, headers={"Host": HOST, **(headers or {})})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def wait_for_ready(started, *, n8n):
    while time.monotonic() - started < 22 * 60:
        state = subprocess.check_output(["docker", "inspect", "--format", "{{.State.Status}}", "site-signal"], text=True).strip()
        if state != "running":
            raise RuntimeError(f"Container stopped during initialization ({state})")
        try:
            status, _, body = request("/health")
            if status == 200:
                health = json.loads(body)
                assert health["ready"] is True
                if health["n8nReady"] is n8n:
                    status, _, page = request("/?utm_source=smoke")
                    assert status == 200 and page == (PUBLIC_DIR / "index.html").read_bytes()
                    print(f"Diagnosis ready (n8n={n8n}) after {time.monotonic() - started:.1f}s", flush=True)
                    return
                assert n8n, "The container waited for n8n before accepting diagnoses"
            else:
                assert status == 503
        except (ConnectionError, TimeoutError):
            pass
        time.sleep(3)
    raise TimeoutError(f"Diagnosis readiness (n8n={n8n}) timed out")


def check_csv(data, report):
    assert data.startswith(codecs.BOM_UTF8) and data.endswith(b"\r\n")
    rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True))
    checks = report["checks"]
    assert len(rows) == len(checks) == 127 + report["catalog"]["added"] and len(rows[0]) == 15
    output = io.StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)
    for index, (row, check) in enumerate(zip(rows, checks), 1):
        expected = {
            "項目番号": str(index), "分類": check["category"], "項目名": check["title"],
            "判定": STATUS[check["status"]], "重要度": PRIORITY[check["priority"]],
            "判定根拠": check["evidence"], "対策": check["advice"], "入力URL": TARGET,
            "診断対象URL": report["url"], "診断日時（UTC）": report["checkedAt"], "診断種別": "実測",
            "診断範囲": "入口診断", "総合スコア": str(report["score"]), "総合評価": report["grade"], "取得エラー": "",
        }
        assert check["number"] == index and check["evidence"] and check["advice"]
        assert row == expected, f"Downloaded CSV differs from the live report at No.{index}"
        if index == 1:
            writer.writerow(expected.keys())
        writer.writerow(expected.values())
    assert data == codecs.BOM_UTF8 + output.getvalue().encode(), "CSV encoding, quoting or line endings differ"


def status_count(page, count):
    page.locator("#export-csv").wait_for(state="visible")
    return str(count) in page.locator("#export-csv").inner_text()


def live_browser_report(expected_engine):
    def forward(route):
        # The hosted edge supplies the public Host when forwarding to this HTTP port.
        # Forward the browser's requests to the real container without exposing a CI listener.
        url = urlsplit(route.request.url)
        assert url.scheme == "https" and url.netloc == HOST
        path = url.path + ("?" + url.query if url.query else "")
        headers = {k: v for k, v in route.request.headers.items() if k in ("content-type", "origin")}
        status, response_headers, body = request(path, route.request.method, route.request.post_data_buffer, headers)
        public_headers = {k: v for k, v in response_headers.items() if k.lower() not in ("connection", "keep-alive", "transfer-encoding")}
        route.fulfill(status=status, headers=public_headers, body=body)

    with sync_playwright() as engine:
        chrome = shutil.which("google-chrome")
        if not chrome:
            raise RuntimeError("The standard Ubuntu runner must provide Google Chrome")
        browser = engine.chromium.launch(executable_path=chrome)
        page = browser.new_page(viewport={"width": 390, "height": 844}, accept_downloads=True)
        page.set_default_timeout(65_000)
        page.route(ORIGIN + "/**", forward)
        page.goto(ORIGIN + "/")
        page.locator("#target").fill(TARGET)
        with page.expect_response(lambda res: res.url == ORIGIN + "/api/check") as response:
            page.locator("#run").click()
        assert response.value.status == 200
        result = response.value.json()
        assert result["engine"] == expected_engine
        report = result["report"]
        assert result["ok"] and report["requestedUrl"] == TARGET and report["scope"] == "entry"
        assert report["pageFailure"] is None and report["pagesObserved"] >= 1 and report["score"] is not None
        count = 127 + report["catalog"]["added"]
        assert count >= 129 and len({row["advice"] for row in report["checks"]}) == count
        assert all(row["id"].startswith("oshp:") for row in report["checks"][127:])
        assert status_count(page, count)
        assert page.locator("#catalog-total").inner_text() == str(count)
        axes = page.locator(".radar-axis")
        assert axes.count() == 6 and page.locator(".radar-axis[aria-pressed=true]").count() == 1
        axes.nth(1).press("Enter")
        assert axes.nth(1).get_attribute("aria-pressed") == "true"
        page.locator(".radar-show").click()
        assert page.locator("#item-list .added-label:visible").count() == count - 127
        page.locator("#item-list select").first.select_option("all")
        page.locator("#item-list select").nth(1).select_option("added")
        assert page.locator("#item-list .added-label:visible").count() == count - 127
        plan = result["hardening"]
        assert plan["version"] == 1
        assert {row["id"] for row in plan["actions"]} == {row["number"] for row in report["checks"] if row["status"] in ("warn", "fail")}
        page.locator(".agent-panel").wait_for(state="visible")
        assert page.locator(".agent-task").count() == len(plan["actions"])
        if plan["actions"]:
            with page.expect_download() as draft:
                page.locator(".agent-buttons a").click()
            text = draft.value.path().read_text(encoding="utf8")
            assert all(row["verify"] in text and row["rollback"] in text for row in plan["actions"])
        if plan["files"]:
            page.locator(".agent-files summary").click()
            for file in plan["files"]:
                with page.expect_download() as template:
                    page.locator(".agent-files a").filter(has_text=file["name"]).click()
                assert template.value.path().read_text(encoding="utf8") == file["content"]
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        with page.expect_download() as download:
            page.locator("#export-csv").click()
        assert download.value.suggested_filename.endswith(".csv")
        data = download.value.path().read_bytes()
        check_csv(data, report)
        print(f"Real HTTPS diagnosis and CSV: {count} rows, {len(data)} bytes, SHA256 {hashlib.sha256(data).hexdigest()}", flush=True)
        # Reuse this response after a reload. Do not contact the target a second time.
        page.route(ORIGIN + "/api/check", lambda route: route.fulfill(json=result))
        page.reload()
        page.locator("#target").fill(TARGET)
        page.locator("#run").click()
        page.locator(".radar-before polygon, .radar-before circle").first.wait_for(state="visible")
        assert page.locator(".score-shift b").inner_text() == f"{report['score']} → {report['score']}点"
        page.locator(".repair-jump").click()
        page.locator(".repair-input input").set_input_files({
            "name": "index.html", "mimeType": "text/html",
            "buffer": b'<!doctype html><html><head><title>Test</title></head><body><a href="/" target="_blank">Test</a></body></html>'
        })
        page.locator(".edit-choice").filter(has_text="No.48").locator("input").check()
        with page.expect_download() as changes:
            page.locator(".repair-output > button").click()
        with ZipFile(changes.value.path()) as archive:
            assert set(archive.namelist()) == {"index.html", "SITE-SIGNAL-REVIEW.txt"}
            html = archive.read("index.html")
            assert b'rel="noopener"' in html and b'charset' not in html
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        print("Repeat radar and local revision ZIP verified", flush=True)
        page.locator("#wp-example").click()
        page.locator(".wp-meter strong").first.wait_for(state="visible")
        assert page.locator(".wp-meter strong").all_text_contents() == ["86点", "91点", "90点以上"]
        assert page.locator(".wp-host select").input_value() == "apache"
        assert page.locator(".wp-file").count() == 5
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        for host in ("apache", "nginx", "managed"):
            page.locator(".wp-host select").select_option(host)
            assert page.locator(".wp-meter strong").nth(1).text_content() == ("89点" if host == "managed" else "91点")
            with page.expect_download() as package:
                page.locator(".wp-export .primary").click()
            with ZipFile(package.value.path()) as bundle:
                assert bundle.testzip() is None
                assert ("settings/site-signal.nginx.conf" in bundle.namelist()) == (host == "nginx")
                assert ("settings/site-signal.htaccess.example" in bundle.namelist()) == (host == "apache")
                assert {"settings/php-settings.ini", "settings/wp-config.settings.txt", "SITE-SIGNAL-REVIEW.txt"} <= set(bundle.namelist())
                with ZipFile(io.BytesIO(bundle.read("site-signal-wp.zip"))) as plugin:
                    assert plugin.namelist() == ["site-signal-wp/site-signal-wp.php"]
                    assert b"Plugin Name:" in plugin.read(plugin.namelist()[0])
            assert page.evaluate("document.documentElement.scrollWidth") == 390
        print("WordPress review ZIP and plugin checked for Apache, NGINX and managed hosting", flush=True)
        browser.close()


if __name__ == "__main__":
    started = time.monotonic()
    sample = json.loads((PUBLIC_DIR / "sample.json").read_bytes())
    for engine in ("shared", "n8n"):
        wait_for_ready(started, n8n=engine == "n8n")
        status, _, body = request("/api/sample", "POST", b"{}", {"Content-Type": "application/json", "Origin": ORIGIN})
        assert status == 200 and json.loads(body) == {**sample, "engine": engine}
        print(f"{engine} sample matches all 127 published checks", flush=True)
        for path in ("/maintenance", "/api/maintenance", "/internal/updates/collect", "/internal/vulnerability/begin"):
            assert request(path)[0] == 404
        live_browser_report(engine)
    owner_file = Path(os.environ["RUNNER_TEMP"]) / "ci-owner" if "RUNNER_TEMP" in os.environ else None
    if owner_file and owner_file.is_file():
        owner = {"Authorization": "Bearer " + owner_file.read_text().strip()}
        assert request("/vulnerabilities")[0] == 200
        for path in ("dashboard", "items/1", "backup"):
            assert request("/api/vulnerability/" + path)[0] == 401
        for path in ("sync", "inventory"):
            assert request("/api/vulnerability/" + path, "POST", b"{}", {"Content-Type":"application/json"})[0] == 401
        for _ in range(110):
            status, _, body = request("/api/vulnerability/dashboard", headers=owner)
            assert status == 200, status
            data = json.loads(body)
            assert data["role"] == "admin" and data["hosted"] is True
            if not data["running"] and all(s["lastAttemptAt"] for s in data["sources"]):
                assert all(not item["active"] for item in data["items"])
                print("n8n calendar catch-up finished", [(s["name"], s["status"]) for s in data["sources"]], flush=True)
                if data["lastSuccessAt"]:
                    status, _, image = request("/api/vulnerability/backup", headers=owner)
                    assert status == 200 and image.startswith(b"SSV1")
                break
            time.sleep(4)
        else:
            raise RuntimeError("n8n did not finish the advisory workflow")
        assert int(subprocess.check_output(["docker","exec","red-signaltest","valkey-cli","STRLEN","sitesignal:{advisories}:current"])) > 32
        print("Private routes and encrypted Key Value persistence verified",flush=True)
