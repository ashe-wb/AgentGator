"""Pass-3 tests: pluggable SandboxBackend abstraction + selector/fallback."""
import unittest

from agentgator import backends as B
from agentgator.backends import (
    ProxyOnlyBackend,
    SandboxBackend,
    SeatbeltBackend,
    register_backend,
    select_backend,
    unregister_backend,
)


class TestABC(unittest.TestCase):
    def test_cannot_instantiate_abstract(self):
        with self.assertRaises(TypeError):
            SandboxBackend()  # type: ignore[abstract]

    def test_subclass_must_implement_interface(self):
        class Incomplete(SandboxBackend):
            name = "incomplete"
        with self.assertRaises(TypeError):
            Incomplete()  # type: ignore[abstract]

    def test_kernel_flags(self):
        self.assertTrue(SeatbeltBackend().kernel)
        self.assertFalse(ProxyOnlyBackend().kernel)


class TestSeatbeltBackend(unittest.TestCase):
    def test_is_available_returns_tuple(self):
        ok, reason = SeatbeltBackend().is_available()
        self.assertIsInstance(ok, bool)
        self.assertIsInstance(reason, str)

    def test_prepare_builds_sandbox_exec_argv(self):
        argv, env = SeatbeltBackend().prepare(
            ["claude", "--flag"], "/tmp/policy.sb", "/work", {"A": "1"})
        self.assertEqual(argv, ["sandbox-exec", "-f", "/tmp/policy.sb", "claude", "--flag"])
        self.assertEqual(env, {})

    def test_prepare_requires_profile_path(self):
        with self.assertRaises(ValueError):
            SeatbeltBackend().prepare(["claude"], None, "/work", {})


class TestProxyOnlyBackend(unittest.TestCase):
    def test_always_available(self):
        ok, reason = ProxyOnlyBackend().is_available()
        self.assertTrue(ok)
        self.assertIn("proxy", reason.lower())

    def test_prepare_passes_cmd_through(self):
        argv, env = ProxyOnlyBackend().prepare(["claude"], None, "/work", {"A": "1"})
        self.assertEqual(argv, ["claude"])
        self.assertEqual(env, {})

    def test_cleanup_is_noop(self):
        self.assertIsNone(ProxyOnlyBackend().cleanup())


class TestSelectBackend(unittest.TestCase):
    def test_explicit_seatbelt(self):
        self.assertIsInstance(select_backend("seatbelt"), SeatbeltBackend)

    def test_explicit_proxy_only(self):
        self.assertIsInstance(select_backend("proxy-only"), ProxyOnlyBackend)

    def test_unknown_explicit_raises(self):
        with self.assertRaises(ValueError):
            select_backend("no-such-backend")

    def test_auto_never_raises(self):
        # auto always returns a usable backend (proxy-only is the floor)
        backend = select_backend("auto")
        self.assertIsInstance(backend, SandboxBackend)
        ok, _ = backend.is_available()
        self.assertTrue(ok)

    def test_auto_prefers_seatbelt_when_available(self):
        original = SeatbeltBackend.is_available
        try:
            SeatbeltBackend.is_available = lambda self: (True, "ok")
            self.assertIsInstance(select_backend("auto"), SeatbeltBackend)
        finally:
            SeatbeltBackend.is_available = original

    def test_auto_falls_back_to_proxy_only_when_seatbelt_unavailable(self):
        original = SeatbeltBackend.is_available
        try:
            SeatbeltBackend.is_available = lambda self: (False, "nested")
            backend = select_backend("auto")
            self.assertIsInstance(backend, ProxyOnlyBackend)
        finally:
            SeatbeltBackend.is_available = original


class TestPluggableRegistry(unittest.TestCase):
    def tearDown(self):
        # ensure no leaked registrations
        for name in ("test-bwrap", "test-landlock"):
            try:
                unregister_backend(name)
            except Exception:
                pass

    def _fake_backend(self, name, kernel, available):
        class Fake(SandboxBackend):
            def is_available(self_inner):
                return (available, "fake")

            def prepare(self_inner, cmd, profile_path, work, env):
                return list(cmd), {}
        b = Fake()
        b.name = name
        b.kernel = kernel
        return b

    def test_register_and_select_custom(self):
        register_backend(self._fake_backend("test-bwrap", kernel=True, available=True))
        self.assertIn("test-bwrap", B.available_backends())
        self.assertEqual(select_backend("test-bwrap").name, "test-bwrap")
        # When seatbelt isn't available, auto should pick the registered kernel backend
        original = SeatbeltBackend.is_available
        try:
            SeatbeltBackend.is_available = lambda self: (False, "mocked-unavailable")
            self.assertEqual(select_backend("auto").name, "test-bwrap")
        finally:
            SeatbeltBackend.is_available = original

    def test_register_nonavailable_not_chosen_by_auto(self):
        register_backend(self._fake_backend("test-landlock", kernel=True, available=False))
        backend = select_backend("auto")
        self.assertNotEqual(backend.name, "test-landlock")

    def test_unregister_removes(self):
        register_backend(self._fake_backend("test-bwrap", kernel=True, available=True))
        unregister_backend("test-bwrap")
        self.assertNotIn("test-bwrap", B.available_backends())
        with self.assertRaises(ValueError):
            select_backend("test-bwrap")

    def test_register_requires_name(self):
        class Nameless(SandboxBackend):
            name = ""
            def is_available(self_inner):
                return (True, "")
            def prepare(self_inner, cmd, profile_path, work, env):
                return list(cmd), {}
        with self.assertRaises(ValueError):
            register_backend(Nameless())


if __name__ == "__main__":
    unittest.main()