"""Pass-4 tests: Chrome-for-Testing SBPL + PUPPETEER_PROXY wiring, scratch
cache redirection, gitconfig literal reads, unsafe-CWD guard, default policy
auto-discovery, stderr session banner/summary (zero stdout pollution), and
mode=off proxy skip."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
import unittest.mock as mock

from agentgator.policy import Policy
from agentgator.proxy import EgressProxy
from agentgator.sandbox import (
    CHROME_APP_PATH,
    WrapperRun,
    build_scratch_env,
    build_sbpl,
    build_wrapper_env,
    chrome_for_testing_dir,
    run_command,
)


class _SbplFixture(unittest.TestCase):
    """Fake $HOME with browser caches + (partially missing) git metadata."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agentgator-pass4-")
        self.work = os.path.join(self.tmp, "work")
        self.scratch = os.path.join(self.tmp, "scratch")
        self.agent = os.path.join(self.tmp, "agent")
        self.home = os.path.join(self.tmp, "home")
        for d in (self.work, self.scratch, self.agent, self.home):
            os.makedirs(d, exist_ok=True)
        for rel in (".omp/puppeteer", ".cache/puppeteer", ".cache/ms-playwright",
                    "Library/Caches/ms-playwright"):
            os.makedirs(os.path.join(self.home, rel), exist_ok=True)
        # only SOME git metadata files exist → only those may be granted
        for rel in (".gitconfig", ".CFUserTextEncoding"):
            with open(os.path.join(self.home, rel), "w", encoding="utf-8") as fh:
                fh.write("x\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, policy, **kw):
        kw.setdefault("home", self.home)
        return build_sbpl(policy, self.work, self.scratch, self.agent, **kw)


class TestChromeForTestingSbpl(_SbplFixture):
    def test_browser_cache_paths_granted_read_only(self):
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            profile = self.build(Policy(allow_chrome_for_testing=True))
        for rel in (".omp/puppeteer", ".cache/puppeteer", ".cache/ms-playwright",
                    "Library/Caches/ms-playwright"):
            self.assertIn(f'(subpath "{self.home}/{rel}")', profile)
        if os.path.exists(CHROME_APP_PATH):
            self.assertIn('"/Applications/Google Chrome.app"', profile)

    def test_chrome_for_testing_dir_readwrite_personal_chrome_denied(self):
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            profile = self.build(Policy(allow_chrome_for_testing=True))
        cft = chrome_for_testing_dir(self.home)
        self.assertEqual(cft, os.path.join(self.home, "Library", "Application Support",
                                           "Google", "Chrome for Testing"))
        self.assertIn(f'(allow file-read* file-write* (subpath "{cft}"))', profile)
        # the personal Chrome profile MUST stay explicitly denied
        self.assertIn(
            f'(deny file-read* (subpath "{self.home}/Library/Application Support/Google/Chrome"))',
            profile)

    def test_chrome_grants_come_after_write_deny(self):
        # SBPL: later rules win — the CFT read-write grant must be emitted
        # after the blanket write deny or seatbelt would block Chrome.
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            profile = self.build(Policy(allow_chrome_for_testing=True))
        lines = profile.splitlines()
        i_write = next(i for i, l in enumerate(lines)
                       if l.startswith("(deny file-write* (require-not"))
        i_cft = next(i for i, l in enumerate(lines) if "Chrome for Testing" in l)
        self.assertLess(i_write, i_cft)

    def test_no_chrome_rules_when_disabled(self):
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            profile = self.build(Policy())
        self.assertNotIn("Chrome for Testing", profile)
        self.assertNotIn("ms-playwright", profile)
        self.assertNotIn(".omp/puppeteer", profile)
        self.assertNotIn("chromium", profile)

    def test_darwin_temp_cache_regexes(self):
        def fake_getconf(name):
            return ("/var/folders/abc/T" if name == "DARWIN_USER_TEMP_DIR"
                    else "/var/folders/abc/C")
        with mock.patch("agentgator.sandbox._darwin_user_dir", side_effect=fake_getconf):
            profile = self.build(Policy(allow_chrome_for_testing=True))
        self.assertIn(
            r'(allow file-read* file-write* (regex #"^/var/folders/abc/T/\.?(com\.google\.'
            r'(Chrome|chrome\.for\.testing)|org\.chromium\.Chromium)\."))', profile)
        self.assertIn(
            r'(allow file-read* file-write* (regex #"^/var/folders/abc/C/(com\.google\.'
            r'(Chrome|chrome\.for\.testing)|org\.chromium\.Chromium)"))', profile)

    def test_darwin_dirs_skipped_gracefully_when_unavailable(self):
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            profile = self.build(Policy(allow_chrome_for_testing=True))
        self.assertNotIn("chromium", profile)
        self.assertNotIn("org\\.chromium", profile)

    def test_quarantine_vs_launchservices_deny(self):
        # Chrome for Testing needs LaunchServices check-in (else SIGABRT 134):
        # only the quarantine resolver is denied when it is enabled.
        with mock.patch("agentgator.sandbox._darwin_user_dir", return_value=None):
            on = self.build(Policy(allow_chrome_for_testing=True))
            off = self.build(Policy())
        quarantine = '(deny mach-lookup (global-name "com.apple.coreservices.quarantine-resolver"))'
        launchservices = '(deny mach-lookup (global-name "com.apple.coreservices.launchservicesd"))'
        self.assertIn(quarantine, on)
        self.assertNotIn("launchservicesd", on)
        self.assertIn(quarantine, off)
        self.assertIn(launchservices, off)

    def test_wrapper_creates_chrome_for_testing_dir(self):
        with mock.patch.dict(os.environ, {"HOME": self.home}):
            wr = WrapperRun(["/usr/bin/true"],
                            Policy(mode="off", allow_chrome_for_testing=True),
                            work=self.work, agent_dir=self.agent, quiet=True)
            rc = wr.run()
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(chrome_for_testing_dir(self.home)))


class TestGitMetadataReads(_SbplFixture):
    def test_existing_git_files_get_literal_reads(self):
        profile = self.build(Policy())
        self.assertIn(f'(allow file-read* (literal "{self.home}/.gitconfig")', profile)
        self.assertIn(f'(literal "{self.home}/.CFUserTextEncoding")', profile)
        # missing files are not granted
        self.assertNotIn(".gitignore_global", profile)
        self.assertNotIn(".config/git/ignore", profile)

    def test_git_grants_come_after_home_deny(self):
        profile = self.build(Policy())
        lines = profile.splitlines()
        i_home = next(i for i, l in enumerate(lines)
                      if l.startswith(f'(deny file-read* (subpath "{self.home}")'))
        i_git = next(i for i, l in enumerate(lines) if ".gitconfig" in l)
        self.assertLess(i_home, i_git)


class TestProxyEnvWiring(unittest.TestCase):
    def test_puppeteer_proxy_set_and_bypass_stripped(self):
        base = {"PATH": "/usr/bin",
                "HTTP_PROXY": "http://stale:3128",
                "PUPPETEER_PROXY_BYPASS_LOOPBACK": "1"}
        env = build_wrapper_env(Policy(), base=base, proxy_port=8899)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy",
                    "PUPPETEER_PROXY"):
            self.assertEqual(env[key], "http://127.0.0.1:8899", key)
        self.assertEqual(env["no_proxy"], "localhost,127.0.0.1,::1")
        # setting it in Chromium/omp emits --proxy-bypass-list=<-loopback>,
        # which breaks localhost dev servers — it must never survive.
        self.assertNotIn("PUPPETEER_PROXY_BYPASS_LOOPBACK", env)

    def test_off_mode_strips_every_proxy_var(self):
        base = {k: "http://stale:3128" for k in
                ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                 "https_proxy", "all_proxy", "PUPPETEER_PROXY")}
        base["PUPPETEER_PROXY_BYPASS_LOOPBACK"] = "1"
        env = build_wrapper_env(Policy(mode="off"), base=base, proxy_port=None)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                  "https_proxy", "all_proxy", "PUPPETEER_PROXY",
                  "PUPPETEER_PROXY_BYPASS_LOOPBACK"):
            self.assertNotIn(k, env, k)

    def test_off_mode_strips_even_with_port(self):
        env = build_wrapper_env(Policy(mode="off"), base={"HTTP_PROXY": "http://x:1"},
                                proxy_port=9999)
        self.assertNotIn("HTTP_PROXY", env)
        self.assertNotIn("AGENTGATOR_PROXY_PORT", env)


class TestScratchCacheEnv(unittest.TestCase):
    def test_dirs_created_and_env_set(self):
        scratch = tempfile.mkdtemp(prefix="aw-scratch-")
        try:
            env = build_scratch_env(scratch, Policy(mode="audit"))
            self.assertTrue(os.path.isdir(os.path.join(scratch, "tmp")))
            for name in ("npm", "pip", "uv", "bun", "gomod"):
                self.assertTrue(os.path.isdir(os.path.join(scratch, "cache", name)), name)
            self.assertEqual(env["TMPDIR"], os.path.join(scratch, "tmp") + "/")
            self.assertEqual(env["XDG_CACHE_HOME"], os.path.join(scratch, "cache"))
            self.assertEqual(env["npm_config_cache"], os.path.join(scratch, "cache", "npm"))
            self.assertEqual(env["PIP_CACHE_DIR"], os.path.join(scratch, "cache", "pip"))
            self.assertEqual(env["UV_CACHE_DIR"], os.path.join(scratch, "cache", "uv"))
            self.assertEqual(env["BUN_INSTALL_CACHE_DIR"],
                             os.path.join(scratch, "cache", "bun"))
            self.assertEqual(env["GOMODCACHE"], os.path.join(scratch, "cache", "gomod"))
            self.assertEqual(env["HF_HUB_OFFLINE"], "1")
            self.assertEqual(env["DO_NOT_TRACK"], "1")
            self.assertEqual(env["AGENTGATOR_MODE"], "audit")
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def test_child_sees_scratch_env_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="aw-run-")
        work = os.path.join(tmp, "work")
        os.makedirs(work)
        try:
            script = ("env | grep -E '^(TMPDIR|PIP_CACHE_DIR|GOMODCACHE|"
                      "AGENTGATOR_MODE)=' > vars.txt")
            rc = run_command(["/bin/sh", "-c", script], Policy(mode="off"),
                             work=work, agent_dir=os.path.join(tmp, "agent"),
                             quiet=True)
            self.assertEqual(rc, 0)
            with open(os.path.join(work, "vars.txt"), encoding="utf-8") as fh:
                env_vars = dict(line.split("=", 1) for line in fh.read().splitlines())
            self.assertIn("agentgator-scratch-", env_vars["TMPDIR"])
            self.assertTrue(env_vars["TMPDIR"].endswith("/tmp/"), env_vars["TMPDIR"])
            self.assertTrue(env_vars["PIP_CACHE_DIR"].endswith("/cache/pip"))
            self.assertTrue(env_vars["GOMODCACHE"].endswith("/cache/gomod"))
            self.assertEqual(env_vars["AGENTGATOR_MODE"], "off")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestUnsafeCwdGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-guard-")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.agent_dir = os.path.join(self.tmp, "agent")
        patcher = mock.patch.dict(os.environ, {"HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _run_capturing(self, **kw):
        wr = WrapperRun(["/usr/bin/true"], Policy(mode="off"),
                        agent_dir=self.agent_dir, quiet=True, **kw)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = wr.run()
        return rc, err.getvalue()

    def test_refuses_home_as_work(self):
        rc, err = self._run_capturing(work=self.home)
        self.assertEqual(rc, 2)
        self.assertIn("refusing", err)
        self.assertIn(self.home, err)

    def test_refuses_root_as_work(self):
        rc, err = self._run_capturing(work="/")
        self.assertEqual(rc, 2)
        self.assertIn("refusing", err)

    def test_allow_unsafe_cwd_bypasses_guard(self):
        rc, err = self._run_capturing(work=self.home, allow_unsafe_cwd=True)
        self.assertEqual(rc, 0)
        self.assertNotIn("refusing", err)


class TestDefaultPolicyDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-cfg-")
        self.home = os.path.join(self.tmp, "home")
        cfg_dir = os.path.join(self.home, ".config", "agentgator")
        os.makedirs(cfg_dir)
        self.cfg = os.path.join(cfg_dir, "agentgator.toml")
        with open(self.cfg, "w", encoding="utf-8") as fh:
            fh.write('mode = "audit"\nallow_domains = ["example.com"]\n')
        patcher = mock.patch.dict(os.environ, {"HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _args(self, **kw):
        base = dict(policy=None, preset=[], no_default_policy=False, net=None)
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_autoloads_default_config(self):
        from agentgator.cli import _load_policy, default_policy_path
        self.assertEqual(default_policy_path(), self.cfg)
        policy = _load_policy(self._args())
        self.assertEqual(policy.mode, "audit")
        self.assertEqual(policy.allow_domains, ["example.com"])

    def test_no_default_policy_flag_gives_blank_policy(self):
        from agentgator.cli import _load_policy
        self.assertEqual(_load_policy(self._args(no_default_policy=True)), Policy())

    def test_explicit_policy_wins_over_default(self):
        from agentgator.cli import _load_policy
        other = os.path.join(self.tmp, "other.toml")
        with open(other, "w", encoding="utf-8") as fh:
            fh.write('mode = "off"\n')
        self.assertEqual(_load_policy(self._args(policy=other)).mode, "off")

    def test_blank_policy_when_no_default_config(self):
        from agentgator.cli import _load_policy
        os.unlink(self.cfg)
        self.assertEqual(_load_policy(self._args()), Policy())

    def test_run_parser_has_new_flags(self):
        from agentgator.cli import build_parser
        args = build_parser().parse_args(
            ["run", "--no-default-policy", "--quiet", "--", "/usr/bin/true"])
        self.assertTrue(args.no_default_policy)
        self.assertTrue(args.quiet)


class TestModeOffProxySkip(unittest.TestCase):
    def test_no_proxy_started_and_child_env_clean(self):
        tmp = tempfile.mkdtemp(prefix="aw-off-")
        work = os.path.join(tmp, "work")
        os.makedirs(work)
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                "https_proxy", "all_proxy", "PUPPETEER_PROXY",
                "PUPPETEER_PROXY_BYPASS_LOOPBACK")
        base_env = dict(os.environ)
        base_env.update({k: "http://stale:3128" for k in keys})
        pattern = "|".join(keys)
        script = (f"env | grep -E '^({pattern})=' > proxy.txt || true; "
                  "printenv AGENTGATOR_MODE > mode.txt")
        wr = WrapperRun(["/bin/sh", "-c", script], Policy(mode="off"),
                        work=work, agent_dir=os.path.join(tmp, "agent"),
                        env=base_env, quiet=True)
        rc = wr.run()
        self.assertEqual(rc, 0)
        self.assertIsNone(wr.proxy)  # zero proxy overhead in off mode
        with open(os.path.join(work, "proxy.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "")
        with open(os.path.join(work, "mode.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), "off")


class TestEgressSummaryFormatting(unittest.TestCase):
    def test_none_when_no_events(self):
        self.assertIsNone(EgressProxy(Policy()).egress_summary())

    def test_format(self):
        proxy = EgressProxy(Policy())
        proxy.stats.update({"events": 3, "allowed": 2, "blocked": 1,
                            "bytes_up": 2048, "bytes_down": 3072, "high_risk": 1})
        self.assertEqual(
            proxy.egress_summary(),
            "[agentgator] egress summary: 2 allowed (2.0 KB up / 3.0 KB down), "
            "1 blocked, 1 high+ risk")

    def test_record_updates_stats(self):
        proxy = EgressProxy(Policy())
        proxy._record({"host": "x.example", "url": "http://x.example/",
                       "bytes_up": 100, "bytes_down": 200},
                      action="ALLOW", reason="in_allowlist")
        proxy._record({"host": "y.example", "url": "http://y.example/",
                       "bytes_up": 5, "bytes_down": 0},
                      action="DENY", reason="not_in_allowlist")
        self.assertEqual(proxy.stats["events"], 2)
        self.assertEqual(proxy.stats["allowed"], 1)
        self.assertEqual(proxy.stats["blocked"], 1)
        self.assertEqual(proxy.stats["bytes_up"], 105)
        self.assertEqual(proxy.stats["bytes_down"], 200)


class TestBannerAndSummaryOnStderr(unittest.TestCase):
    """Banner + egress summary go to stderr ONLY; stdout stays 100% pure."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-banner-")
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(self.work)
        self.agent_dir = os.path.join(self.tmp, "agent")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _run_capturing(self, cmd, policy, **kw):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            rc = run_command(cmd, policy, work=self.work,
                             agent_dir=self.agent_dir, **kw)
        return rc, out.getvalue(), err.getvalue()

    def test_banner_and_egress_summary_on_stderr_only(self):
        script = ("import urllib.request\n"
                  "try:\n"
                  "    urllib.request.urlopen('http://blocked.invalid/x', timeout=10)\n"
                  "except Exception:\n"
                  "    pass\n")
        rc, out, err = self._run_capturing(
            [sys.executable, "-c", script],
            Policy(mode="allowlist", allow_domains=["pypi.org"]))
        self.assertEqual(rc, 0)
        self.assertEqual(out, "")  # zero stdout pollution for piped harnesses
        self.assertRegex(
            err,
            r"(?m)^\[agentgator\] \S+ \| profile=\S+ \| cwd=\S+ \| "
            r"net=allowlist \(proxy :\d+\) \| secrets isolated$")
        self.assertIn(
            "[agentgator] egress summary: 0 allowed (0.0 KB up / 0.0 KB down), "
            "1 blocked, 0 high+ risk", err)

    def test_quiet_suppresses_banner_and_summary(self):
        rc, out, err = self._run_capturing([sys.executable, "-c", "pass"],
                                           Policy(mode="off"), quiet=True)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertNotIn("[agentgator]", err)

    def test_banner_without_summary_when_no_requests(self):
        rc, out, err = self._run_capturing(["/usr/bin/true"], Policy(mode="allowlist"))
        self.assertEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertRegex(
            err,
            r"(?m)^\[agentgator\] \S+ \| profile=\S+ \| cwd=\S+ \| "
            r"net=allowlist \(proxy :\d+\) \| secrets isolated$")
        self.assertNotIn("egress summary", err)

    def test_off_mode_banner_shows_no_proxy(self):
        rc, out, err = self._run_capturing(["/usr/bin/true"], Policy(mode="off"))
        self.assertEqual(rc, 0)
        self.assertIn("net=off (no proxy)", err)


if __name__ == "__main__":
    unittest.main()