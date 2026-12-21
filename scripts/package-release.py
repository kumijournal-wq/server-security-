"""Package the built workflow, offline report and sources without local runtime data."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "配布"
LABELS = {"pass": "良好", "warn": "要確認", "fail": "要改善", "unknown": "判定不能", "na": "対象外"}


def sample_report(report):
    checks = report["checks"]
    if [row["number"] for row in checks] != list(range(1, 128)):
        raise ValueError("127項目のサンプルをビルドしてから配布ファイルを作成してください。")
    lines = [
        "# Site Signal｜URL自動診断のサンプルレポート",
        "",
        "架空サイト「海辺の図書室」の公開2ページ、関連ファイル、DNSと公開資料を使ったサンプルです。"
        "v5では、HTMLに既に記載されていたWebマニフェストについて、通常のGETで返ったという設定のCORSヘッダー2件を加えました。"
        "この宣言で要確認になった2項目と旧データでの結果は"
        "[21項目の見直し表](21項目の見直し.md)にあります。",
        "",
        f"**{report['score']}点・{report['grade']}評価**　採点対象 {report['coverage']['assessed']} / 127項目",
        "",
        "　".join(f"{label} {report['summary'][key]}件" for key, label in LABELS.items()),
        "",
    ]
    for category in dict.fromkeys(row["category"] for row in checks):
        lines.extend(["## " + category, ""])
        for row in checks:
            if row["category"] != category:
                continue
            advice_label = {"na": "該当する場合の対策", "pass": "維持する設定"}.get(row["status"], "対策")
            lines.extend([
                f"### No.{row['number']}　{row['title']}", "", f"**{LABELS[row['status']]}**", "",
                row["evidence"], "", f"**{advice_label}**　{row['advice']}", "",
            ])
    return "\n".join(lines).encode("utf-8")


def source_paths():
    paths = {Path(name) for name in (
        ".gitignore", ".env.example", ".dockerignore", "Dockerfile", "render.yaml", "README.md", "起動.command", "公開URLを開く.command", "deploy/cloudflare.md",
        "scripts/package-release.py", "scripts/install-public-agents.py", "scripts/verify-container.py",
        ".github/workflows/container-smoke.yml", ".github/workflows/daily-advisories.yml", ".github/dependabot.yml", "public/sample.json",
        "配布/30項目の見直し.md", "配布/35項目の見直し.md", "配布/使い方.md", "配布/概要.md",
        "配布/site-check.json", "配布/security-maintenance.json", "配布/vulnerability-sync.json",
        "deploy/availability/worker.mjs", "deploy/availability/wrangler.jsonc",
        "配布/21項目の見直し.md", "配布/25項目の見直し.md", "配布/サンプル診断レポート.md", "配布/Site-Signal-QR.png",
    )}
    for pattern in (
        "vulnerability/*.mjs", "vulnerability/migrations/*.sql", "docs/vulnerability-*.md",
        "collector/*.mjs", "fixtures/*.json", "fixtures/*.mjs", "public/*.html", "public/*.js", "public/*.css",
        "rules/*.js", "hardening/*.js", "security/*.mjs", "security/asvs-baseline.json", "scripts/*.mjs", "tests/*.test.mjs", "web/*.mjs", "workflows/*.json",
    ):
        paths.update(p.relative_to(ROOT) for p in ROOT.glob(pattern) if not p.name.startswith("."))
    return sorted(paths)


def main():
    report = json.loads((ROOT / "public/sample.json").read_text(encoding="utf-8"))["report"]
    DIST.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix=".release-", dir=DIST) as temporary:
        temp = Path(temporary)
        report_path = Path("配布/サンプル診断レポート.md")
        (temp / report_path.name).write_bytes(sample_report(report))
        for workflow in ("site-check.json", "security-maintenance.json", "vulnerability-sync.json"):
            (temp / workflow).write_bytes((ROOT / "workflows" / workflow).read_bytes())
        archive_path = temp / "Site-Signal.zip"
        with ZipFile(archive_path, "w") as output:
            for relative in source_paths():
                source = temp / relative.name if relative.parent == Path("配布") and relative.name in (report_path.name, "site-check.json", "security-maintenance.json", "vulnerability-sync.json") else ROOT / relative
                if source.is_symlink() or not source.is_file():
                    raise ValueError(f"配布ソースを確認してください　{relative}")
                entry = ZipInfo("Site-Signal/" + relative.as_posix())
                entry.create_system = 3
                mode = 0o100755 if source.stat().st_mode & 0o111 else 0o100644
                entry.external_attr = mode << 16
                output.writestr(entry, source.read_bytes(), compress_type=ZIP_DEFLATED)
        with ZipFile(archive_path) as archive:
            if archive.testzip() is not None:
                raise ValueError("配布用ZIPを読み戻せませんでした。")
            count = len(archive.namelist())
        for name in ("site-check.json", "security-maintenance.json", "vulnerability-sync.json", report_path.name, archive_path.name):
            (temp / name).replace(DIST / name)
    print(f"ワークフロー3件、診断レポート{len(report['checks'])}項目、ソースZIP{count}ファイルを作成しました。")


if __name__ == "__main__":
    main()
