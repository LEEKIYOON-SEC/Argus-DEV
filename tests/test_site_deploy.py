"""18차 — 배포 직후 확인(check_deployed) · 다시 만들 수 없는 결과 파일의 저장소 사본 대체(fetch_published) · 배포 작업 단계
(결정 기록 2026-12-14: 09:29 KST 배포에서 파일 173개가 0바이트로 나갔다 — 올린 묶음은 온전했다)

- 묶음(upload-pages-artifact 의 GNU tar)의 보통 파일마다 사이트 크기를 본다 — './' 를 뗀 경로, 폴더 · .git · .github 는 빠진다.
- 문제: 응답 없음 · 404 · 그 밖의 HTTP · 내용이 있어야 하는데 0바이트 · 크기 다름. 배포 시작보다 앞선 Last-Modified 는 옛 배포로
  따로 세고 문제로 치지 않는다. 문제 · 옛 배포 파일만 다시 본다. 끝 코드 0/1, GITHUB_OUTPUT 에 verdict=ok|broken|unknown.
- --alert: 문제가 남거나 확인하지 못하면 Slack. 다시 올린 결과 · 실행 주소를 적는다.
- fetch_published: analysis-trials.json 만 사이트에서 받지 못할 때(404 · 빈 파일 · 깨진 JSON) 저장소 data/ 사본 — 사이트 것이 먼저.
- 세 워크플로의 deploy 작업: 배포 → 묶음 내려받기 → 확인 → (broken 이면) 다시 올리기 → (확인이 실패면 늘) 다시 확인 + 알림.
"""
import email.utils
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import check_deployed as cd  # noqa: E402
import fetch_published as fp  # noqa: E402

DEPLOY_AT = 1_797_210_000            # 2026-12-14 01:40 UTC 쯤
FRESH = DEPLOY_AT + 30
STALE = DEPLOY_AT - cd.SKEW_S - 1


def _tar(path, files):
    """upload-pages-artifact 처럼 './' 아래에 폴더 · 파일을 담는다."""
    with tarfile.open(path, "w") as tar:
        dirs = {"."}
        for name in files:
            parts = name.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                dirs.add("./" + "/".join(parts[:i]))
        for d in sorted(dirs):
            info = tarfile.TarInfo(d)
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
        for name, body in files.items():
            info = tarfile.TarInfo("./" + name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))


class Site:
    """가짜 사이트 — 경로마다 [(상태, 크기, Last-Modified)] 를 차례로 내준다(마지막 것은 계속)."""

    def __init__(self, base, answers):
        self.base, self.answers, self.asked = base, answers, []

    def __call__(self, url):
        self.asked.append(url)
        path = url[len(self.base):]
        seq = self.answers[path]
        n = sum(1 for u in self.asked if u == url) - 1
        return seq[min(n, len(seq) - 1)]


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_sizes_of_regular_files_by_site_path(self):
        path = os.path.join(self.tmp, "artifact.tar")
        _tar(path, {"index.html": b"<html>", "data/empty.json": b"", "data/detail/000.json": b"{}x"})
        self.assertEqual(cd.bundle_sizes(path), {"index.html": 6, "data/empty.json": 0, "data/detail/000.json": 3})

    @unittest.skipUnless(shutil.which("tar"), "GNU tar 없음")
    def test_the_same_tar_command_as_upload_pages_artifact(self):
        """upload-pages-artifact@v3 의 tar 명령 그대로 — .git · .github 는 빠지고 폴더는 세지 않는다."""
        site = os.path.join(self.tmp, "docs")
        for rel, body in {"cve.html": "a" * 37, "css/style.css": "b" * 9, "data/detail/001.json": "",
                          ".github/x.yml": "c", ".git/HEAD": "d"}.items():
            os.makedirs(os.path.dirname(os.path.join(site, rel)), exist_ok=True)
            with open(os.path.join(site, rel), "w") as f:
                f.write(body)
        out = os.path.join(self.tmp, "artifact.tar")
        subprocess.run(["tar", "--dereference", "--hard-dereference", "--directory", site, "-cf", out,
                        "--exclude=.git", "--exclude=.github", "."], check=True)
        self.assertEqual(cd.bundle_sizes(out), {"cve.html": 37, "css/style.css": 9, "data/detail/001.json": 0})


class VerdictTests(unittest.TestCase):
    def test_each_kind(self):
        cases = [
            ((200, 100, FRESH), 100, ""),
            ((200, 0, FRESH), 0, ""),                       # 묶음에서도 빈 파일이면 괜찮다
            ((200, 0, FRESH), 100, "빈 파일(0바이트, 묶음 100B)"),
            ((200, 90, FRESH), 100, "크기 다름(사이트 90B · 묶음 100B)"),
            ((200, 0, STALE), 100, cd.OLD),                 # 옛 배포의 크기는 견주지 않는다
            ((200, 100, None), 100, ""),
            ((200, None, FRESH), 100, ""),                  # 크기를 모르면 넘어간다
            ((404, None, None), 100, "없음(404)"),
            ((503, None, None), 100, "HTTP 503"),
            ((None, None, None), 100, "응답 없음"),
        ]
        for probe, want, expected in cases:
            with self.subTest(probe=probe, want=want):
                self.assertEqual(cd.verdict(want, probe, DEPLOY_AT), expected)

    def test_no_deploy_time_means_sizes_only(self):
        self.assertEqual(cd.verdict(100, (200, 0, STALE), None), "빈 파일(0바이트, 묶음 100B)")

    def test_clock_skew_allowance(self):
        self.assertEqual(cd.verdict(5, (200, 5, DEPLOY_AT - cd.SKEW_S + 1), DEPLOY_AT), "")


class CheckTests(unittest.TestCase):
    BASE = "https://example.invalid/Argus/"

    def run_check(self, sizes, answers, **kw):
        site = Site(self.BASE, answers)
        waits = []
        result = cd.check(self.BASE, sizes, DEPLOY_AT, probe=site, sleep=waits.append, **kw)
        return result, site, waits

    def test_all_fine_asks_once_and_never_waits(self):
        sizes = {"cve.html": 10, "data/a.json": 0}
        result, site, waits = self.run_check(sizes, {"cve.html": [(200, 10, FRESH)], "data/a.json": [(200, 0, FRESH)]})
        self.assertEqual(result, {"files": 2, "problems": {}, "old": []})
        self.assertEqual(len(site.asked), 2)
        self.assertEqual(waits, [])

    def test_only_pending_files_are_asked_again_and_a_passing_glitch_clears(self):
        sizes = {"cve.html": 10, "css/style.css": 20}
        result, site, waits = self.run_check(sizes, {"cve.html": [(200, 0, FRESH), (200, 10, FRESH)],
                                                     "css/style.css": [(200, 20, FRESH)]})
        self.assertEqual(result["problems"], {})
        self.assertEqual(waits, [cd.ROUND_WAIT_S])
        self.assertEqual(sorted(u[len(self.BASE):] for u in site.asked), ["css/style.css", "cve.html", "cve.html"])

    def test_problems_that_stay_are_reported_after_every_round(self):
        sizes = {"cve.html": 10, "data/gone.json": 5, "ok.js": 1}
        result, site, waits = self.run_check(sizes, {"cve.html": [(200, 0, FRESH)], "data/gone.json": [(404, None, None)],
                                                     "ok.js": [(200, 1, FRESH)]})
        self.assertEqual(result["problems"], {"cve.html": "빈 파일(0바이트, 묶음 10B)", "data/gone.json": "없음(404)"})
        self.assertEqual(waits, [cd.ROUND_WAIT_S] * cd.ROUNDS)
        self.assertEqual(len(site.asked), 3 + 2 * cd.ROUNDS)

    def test_old_deployment_files_are_counted_not_failed(self):
        sizes = {"a.json": 10, "b.json": 10}
        result, _site, _waits = self.run_check(sizes, {"a.json": [(200, 7, STALE)],
                                                       "b.json": [(200, 3, STALE), (200, 10, FRESH)]})
        self.assertEqual(result, {"files": 2, "problems": {}, "old": ["a.json"]})

    def test_a_new_deployment_that_shows_up_broken_is_caught(self):
        result, _site, _waits = self.run_check({"a.json": 10}, {"a.json": [(200, 10, STALE), (200, 0, FRESH)]})
        self.assertEqual(result["problems"], {"a.json": "빈 파일(0바이트, 묶음 10B)"})

    def test_paths_are_quoted_in_urls(self):
        _result, site, _waits = self.run_check({"data/a b.json": 1}, {"data/a%20b.json": [(200, 1, FRESH)]})
        self.assertEqual(site.asked, [self.BASE + "data/a%20b.json"])


class FakeResponse:
    def __init__(self, status=200):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class MainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.tar = os.path.join(self.tmp, "artifact.tar")
        _tar(self.tar, {"cve.html": b"x" * 10, "data/a.json": b"{}"})
        self.out = os.path.join(self.tmp, "github_output")
        self.env = {"ARGUS_PAGE_URL": "https://example.invalid/Argus", "ARGUS_DEPLOY_AT": str(DEPLOY_AT),
                    "GITHUB_OUTPUT": self.out, "SLACK_WEBHOOK_URL": "https://hooks.invalid/x",
                    "ARGUS_RUN_URL": "https://github.invalid/run/7", "ARGUS_REDEPLOYED": "success",
                    "GITHUB_REPOSITORY": "Owner/Repo"}
        self.posts = []

    def fake_urlopen(self, req, timeout=None):
        self.posts.append((req.full_url, json.loads(req.data.decode("utf-8"))))
        return FakeResponse()

    def run_main(self, argv, answers, env=None):
        base = "https://example.invalid/Argus/"
        site = Site(base, answers)
        waits = []
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env if env is not None else self.env, clear=True), \
                mock.patch.object(cd.urllib.request, "urlopen", self.fake_urlopen), redirect_stdout(buf):
            code = cd.main(argv, probe=site, sleep=waits.append)
        verdict = open(self.out).read() if os.path.exists(self.out) else ""
        return code, verdict, buf.getvalue(), waits, site

    def test_fine(self):
        code, verdict, out, waits, _site = self.run_main([self.tar], {"cve.html": [(200, 10, FRESH)],
                                                                      "data/a.json": [(200, 2, FRESH)]})
        self.assertEqual((code, verdict), (0, "verdict=ok\n"))
        self.assertEqual(waits, [cd.SETTLE_S])
        self.assertIn("배포 확인: 파일 2개 모두 괜찮음", out)
        self.assertEqual(self.posts, [])

    def test_broken_without_alert_does_not_post(self):
        code, verdict, out, _waits, _site = self.run_main([self.tar], {"cve.html": [(200, 0, FRESH)],
                                                                       "data/a.json": [(200, 2, FRESH)]})
        self.assertEqual((code, verdict), (1, "verdict=broken\n"))
        self.assertIn("[!] 배포 확인: 파일 2개 중 문제 1개 — 빈 파일 1", out)
        self.assertIn("✗ cve.html: 빈 파일(0바이트, 묶음 10B)", out)
        self.assertEqual(self.posts, [])

    def test_broken_with_alert_posts_once_with_the_run(self):
        code, _verdict, _out, _waits, _site = self.run_main(["--alert", self.tar], {"cve.html": [(200, 0, FRESH)],
                                                                                    "data/a.json": [(404, None, None)]})
        self.assertEqual(code, 1)
        self.assertEqual(len(self.posts), 1)
        url, body = self.posts[0]
        self.assertEqual(url, "https://hooks.invalid/x")
        text = body["text"]
        self.assertIn("파일 2개가 제대로 나가지 않았습니다(", text)
        self.assertIn("cve.html, data/a.json", text)
        self.assertIn("같은 묶음을 한 번 더 올린 뒤에도 남았습니다.", text)
        self.assertIn("실행: https://github.invalid/run/7", text)

    def test_cannot_read_the_bundle_is_unknown_and_alerts(self):
        code, verdict, out, waits, site = self.run_main(["--alert", os.path.join(self.tmp, "none.tar")], {})
        self.assertEqual((code, verdict), (1, "verdict=unknown\n"))
        self.assertIn("[!] 배포 확인을 하지 못함", out)
        self.assertEqual((waits, site.asked), ([], []))
        self.assertIn("배포 확인을 하지 못했습니다", self.posts[0][1]["text"])

    def test_site_url_from_the_repository_when_not_given(self):
        env = dict(self.env)
        env.pop("ARGUS_PAGE_URL")
        base = "https://owner.github.io/Repo/"
        site = Site(base, {"cve.html": [(200, 10, FRESH)], "data/a.json": [(200, 2, FRESH)]})
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(io.StringIO()):
            self.assertEqual(cd.main([self.tar], probe=site, sleep=lambda s: None), 0)
        self.assertTrue(all(u.startswith(base) for u in site.asked))

    def test_missing_webhook_still_fails(self):
        env = dict(self.env)
        env.pop("SLACK_WEBHOOK_URL")
        code, _verdict, out, _waits, _site = self.run_main(["--alert", self.tar], {"cve.html": [(200, 0, FRESH)],
                                                                                   "data/a.json": [(200, 2, FRESH)]},
                                                           env=env)
        self.assertEqual(code, 1)
        self.assertIn("SLACK_WEBHOOK_URL 이 없어 알리지 못함", out)
        self.assertEqual(self.posts, [])

    def test_head_reads_status_length_and_time(self):
        class Headers(dict):
            def get(self, k, d=None):
                return dict.get(self, k, d)

        class Resp(FakeResponse):
            headers = Headers({"Content-Length": "37133", "Last-Modified": "Mon, 14 Dec 2026 01:19:49 GMT"})

        with mock.patch.object(cd.urllib.request, "urlopen", return_value=Resp()):
            status, size, when = cd.head("https://example.invalid/Argus/cve.html")
        self.assertEqual((status, size), (200, 37133))
        self.assertEqual(when, email.utils.parsedate_to_datetime("Mon, 14 Dec 2026 01:19:49 GMT").timestamp())
        url = "https://example.invalid/Argus/data/x.json"
        err = urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        with mock.patch.object(cd.urllib.request, "urlopen", side_effect=err):
            self.assertEqual(cd.head(url), (404, None, None))
        with mock.patch.object(cd.urllib.request, "urlopen", side_effect=OSError("reset")):
            self.assertEqual(cd.head(url), (None, None, None))
        self.assertEqual(cd.head("not a url"), (None, None, None))


class FetchFallbackTests(unittest.TestCase):
    """analysis-trials.json 만 사이트에서 받지 못할 때 저장소 data/ 사본 — 사이트 것이 먼저(18차)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.site_dir = os.path.join(self.tmp, "docs", "data")
        self.repo_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.repo_dir)
        for name, body in {"analysis-trials.json": {"from": "repo"}, "cve-packages.json": {"from": "repo"}}.items():
            with open(os.path.join(self.repo_dir, name), "w") as f:
                json.dump(body, f)
        self.site = {}
        for p in (mock.patch.object(fp, "_DATA_DIR", self.site_dir), mock.patch.object(fp, "_REPO_DATA", self.repo_dir),
                  mock.patch.object(fp, "_base_url", return_value="https://example.invalid/Argus/data"),
                  mock.patch.object(fp.urllib.request, "urlopen", self.fake_urlopen),
                  mock.patch.dict(os.environ, {"ARGUS_FRESH_FILES": ""})):
            p.start()
            self.addCleanup(p.stop)

    def fake_urlopen(self, req, timeout=None):
        name = req.full_url.rsplit("/", 1)[1]
        if name not in self.site:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
        body = self.site[name]
        resp = FakeResponse()
        resp.read = lambda: body
        return resp

    def carried(self, name):
        with open(os.path.join(self.site_dir, name)) as f:
            return json.load(f)

    def run_fp(self, names):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = fp.main(names)
        return code, buf.getvalue()

    def test_site_copy_wins(self):
        self.site["analysis-trials.json"] = b'{"from": "site"}'
        code, out = self.run_fp(["analysis-trials.json"])
        self.assertEqual(code, 0)
        self.assertEqual(self.carried("analysis-trials.json"), {"from": "site"})
        self.assertNotIn("저장소 data/ 사본", out)

    def test_missing_empty_or_broken_on_the_site_uses_the_repo_copy(self):
        for body in (None, b"", b"{broken"):
            with self.subTest(body=body):
                shutil.rmtree(self.site_dir, ignore_errors=True)
                self.site.clear()
                if body is not None:
                    self.site["analysis-trials.json"] = body
                code, out = self.run_fp(["analysis-trials.json"])
                self.assertEqual(code, 0)
                self.assertEqual(self.carried("analysis-trials.json"), {"from": "repo"})
                self.assertIn("analysis-trials.json: 사이트에서 받지 못함 → 저장소 data/ 사본으로 대신한다", out)
                self.assertNotIn("없는 파일", out)
                if body == b"":
                    self.assertIn("analysis-trials.json: 사이트 파일이 비어 있음 — 무시", out)

    def test_no_repo_copy_leaves_it_missing_without_blocking(self):
        os.remove(os.path.join(self.repo_dir, "analysis-trials.json"))
        code, out = self.run_fp(["analysis-trials.json"])
        self.assertEqual(code, 0)
        self.assertIn("[!] 없는 파일(무시): analysis-trials.json", out)

    def test_other_files_never_fall_back(self):
        code, out = self.run_fp(["cve-packages.json"])
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(self.site_dir, "cve-packages.json")))
        self.assertIn("[!] 없는 파일(무시): cve-packages.json", out)
        self.assertEqual(fp._FALLBACK, {"analysis-trials.json"})

    def test_this_run_output_is_kept_when_fresh(self):
        os.makedirs(self.site_dir)
        with open(os.path.join(self.site_dir, "analysis-trials.json"), "w") as f:
            json.dump({"from": "run"}, f)
        with mock.patch.dict(os.environ, {"ARGUS_FRESH_FILES": "analysis-trials.json"}):
            code, out = self.run_fp(["analysis-trials.json"])
        self.assertEqual(code, 0)
        self.assertEqual(self.carried("analysis-trials.json"), {"from": "run"})
        self.assertIn("이번 실행 생성분 사용", out)

    def test_required_files_still_block(self):
        code, out = self.run_fp(["cves.json", "analysis-trials.json"])
        self.assertEqual(code, 1)
        self.assertIn("[!] 필수 파일 없음: cves.json", out)

    def test_the_default_list_carries_the_trials_file(self):
        with open(os.path.join(ROOT, "src", "fetch_published.py"), encoding="utf-8") as f:
            text = f.read()
        default = text[text.index('if __name__ == "__main__":'):]
        self.assertIn('"analysis-trials.json"', default)


def _deploy_steps(workflow):
    """워크플로 맨 끝 deploy 작업의 단계 — [{키: 값}] (with · env 는 하위 dict)."""
    with open(os.path.join(ROOT, ".github", "workflows", workflow), encoding="utf-8") as f:
        text = f.read()
    job = text[text.index("\n  deploy:\n") + 1:]
    perms = re.search(r"\n    permissions:\n((?:      .*\n)+)", job).group(1)
    steps, cur, sub = [], None, None
    for line in job[job.index("\n    steps:\n") + len("\n    steps:\n"):].splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.match(r"^      - (\S+?): ?(.*)$", line)
        if m:
            cur, sub = {m.group(1): m.group(2)}, None
            steps.append(cur)
            continue
        m = re.match(r"^        (\S+?):(?: (.*))?$", line)
        if m:
            if m.group(2) is None:
                sub = cur[m.group(1)] = {}
            else:
                cur[m.group(1)], sub = m.group(2), None
            continue
        m = re.match(r"^          (\S+?): (.*)$", line)
        if m and sub is not None:
            sub[m.group(1)] = m.group(2)
            continue
        raise AssertionError(f"{workflow}: 읽지 못한 줄 {line!r}")
    return perms, steps


class DeployJobTests(unittest.TestCase):
    WORKFLOWS = ("argus.yml", "maintenance.yml", "update-lifecycle.yml")

    def test_every_site_workflow_checks_right_after_deploying(self):
        for wf in self.WORKFLOWS:
            with self.subTest(workflow=wf):
                perms, steps = _deploy_steps(wf)
                self.assertEqual(perms.split(), ["contents:", "read", "pages:", "write", "id-token:", "write"])
                by = {s["name"]: s for s in steps}
                self.assertEqual([s["name"] for s in steps], [
                    "Note deploy start", "Deploy to GitHub Pages", "Checkout repository", "Download the deployed bundle",
                    "Check deployed files", "Note second deploy start", "Deploy to GitHub Pages again",
                    "Check deployed files again"])
                self.assertEqual(by["Note deploy start"]["id"], "before")
                self.assertEqual((by["Deploy to GitHub Pages"]["id"], by["Deploy to GitHub Pages"]["uses"]),
                                 ("deployment", "actions/deploy-pages@v4"))
                dl = by["Download the deployed bundle"]
                self.assertEqual((dl["uses"], dl["with"]["name"]), ("actions/download-artifact@v4", "github-pages"))
                first = by["Check deployed files"]
                self.assertEqual((first["id"], first["continue-on-error"]), ("check", "true"))
                self.assertNotIn("--alert", first["run"])
                self.assertIn("src/check_deployed.py", first["run"])
                self.assertEqual(first["env"]["ARGUS_PAGE_URL"], "${{ steps.deployment.outputs.page_url }}")
                self.assertEqual(first["env"]["ARGUS_DEPLOY_AT"], "${{ steps.before.outputs.at }}")
                for name in ("Note second deploy start", "Deploy to GitHub Pages again"):
                    self.assertEqual(by[name]["if"], "steps.check.outputs.verdict == 'broken'")
                self.assertEqual(by["Deploy to GitHub Pages again"]["uses"], "actions/deploy-pages@v4")
                last = by["Check deployed files again"]
                self.assertEqual(last["if"], "always() && steps.check.outcome == 'failure'")
                self.assertIn("--alert", last["run"])
                self.assertEqual(last["env"]["SLACK_WEBHOOK_URL"], "${{ secrets.SLACK_WEBHOOK_URL }}")
                self.assertEqual(last["env"]["ARGUS_REDEPLOYED"], "${{ steps.redeploy.outcome }}")
                self.assertEqual(last["env"]["ARGUS_DEPLOY_AT"],
                                 "${{ steps.before_again.outputs.at || steps.before.outputs.at }}")
                self.assertIn("ARGUS_RUN_URL", last["env"])
                bundle = re.search(r'"(\$RUNNER_TEMP/[^"]+)"', first["run"]).group(1)
                self.assertEqual(bundle, f"$RUNNER_TEMP/{dl['with']['path'].split('/', 1)[1]}/artifact.tar")
                self.assertIn(bundle, last["run"])

    def test_the_three_deploy_jobs_share_the_same_steps(self):
        bodies = [_deploy_steps(wf) for wf in self.WORKFLOWS]
        self.assertTrue(all(b == bodies[0] for b in bodies[1:]))


if __name__ == "__main__":
    unittest.main()
