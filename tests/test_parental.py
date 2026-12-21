"""Tests for EDU Mode parental controls (xshelld + xproxy).

Run from the repo root:  python3 -m unittest discover -s tests -v
No root, GTK or network needed: everything is redirected to a temp directory.
"""
import http.client
import importlib.machinery
import importlib.util
import datetime
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

BIN = os.path.join(os.path.dirname(__file__), "..", "live-build", "config", "includes.chroot", "usr", "local", "bin")
TMP = tempfile.mkdtemp(prefix="edudb8os-test-")
ENV = {
    "XSHELL_UPDATE_ROOT": os.path.join(TMP, "root"),
    "XSHELL_EDUCFG": os.path.join(TMP, "edu.json"),
    "XSHELL_ACC": os.path.join(TMP, "account.json"),
    "XSHELL_USAGE": os.path.join(TMP, "usage.json"),
    "XSHELL_PROXYLOG": os.path.join(TMP, "proxy.log"),
    "XSHELL_NO_APPLY": "1",
    "XSHELL_NO_CHPASSWD": "1",
    "XSHELL_PORT": "18081",
    "XSHELL_HABITS": os.path.join(TMP, "habits.json"),
    "XSHELL_FHIST": os.path.join(TMP, "fhist.json"),
    "XSHELL_XKB": os.path.join(TMP, "base.lst"),
    "XSHELL_FINDROOT": os.path.join(TMP, "findhome"),
    "XSHELL_HIST": os.path.join(TMP, "hist.json"),
    "XSHELL_EVENTS": os.path.join(TMP, "events.json"),
    "XSHELL_SNIPPETS": os.path.join(TMP, "snippets.json"),
    "XSHELL_CLIP": os.path.join(TMP, "clip.json"),
    "XSHELL_BACKUPDIR": os.path.join(TMP, "backups"),
    "XSHELL_TRASH": os.path.join(TMP, "trashroot", "Trash"),
    "XSHELL_THUMBS": os.path.join(TMP, "cache", "thumbnails"),
    "XSHELL_NOTES": os.path.join(TMP, "notes.txt"),
    "XSHELL_WEB": os.path.abspath(os.path.join(BIN, "..", "..", "share", "xshell")),
    "XSHELL_PREFS": os.path.join(TMP, "prefs.json"),
    "XSHELL_IMGDIRS": os.path.join(TMP, "pics") + os.pathsep + os.path.join(TMP, "pics2"),
    "XSHELL_LIMITPIN": os.path.join(TMP, "limitpin.json"),
    "XSHELL_NOTIFY": os.path.join(TMP, "notify.json"),
    "XSHELL_REMIND": os.path.join(TMP, "reminders.json"),
    "XSHELL_FOCUS": os.path.join(TMP, "focus.json"),
    "XSHELL_DRY": "1",                      # the API tests must never really power the machine off
    "XSHELL_TODOS": os.path.join(TMP, "todos.json"),
    "XSHELL_DEBDIRS": os.path.join(TMP, "dl"),
    "XSHELL_APPLIMITS": os.path.join(TMP, "applimits.json"),
    "XSHELL_APPUSE": os.path.join(TMP, "appusage.json"),
    "XPROXY_CONF": os.path.join(TMP, "none.conf"),
    "XPROXY_MODE_FILE": os.path.join(TMP, "mode"),
    "XPROXY_EXTRA": os.path.join(TMP, "root", "etc", "xfceproxy", "extra-allow"),
    "XPROXY_EXTRA_BLOCK": os.path.join(TMP, "root", "etc", "xfceproxy", "extra-block"),
}
os.environ.update(ENV)


def load(name):
    path = os.path.abspath(os.path.join(BIN, name))
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


xd = load("xshelld")
wb = load("xshell-winbar")
xp = load("xproxy")
xd.time.sleep = lambda *_: None          # no 1 second penalty in tests


def hm(h, m=0):
    return SimpleNamespace(tm_hour=h, tm_min=m)


def reset():
    for f in (ENV["XSHELL_EDUCFG"], ENV["XSHELL_USAGE"], ENV["XSHELL_PROXYLOG"], ENV["XSHELL_APPLIMITS"], ENV["XSHELL_APPUSE"], ENV["XSHELL_NOTIFY"], ENV["XSHELL_REMIND"], ENV["XSHELL_FOCUS"], ENV["XSHELL_LIMITPIN"], ENV["XSHELL_PREFS"],
              ENV["XSHELL_HIST"], ENV["XSHELL_EVENTS"], ENV["XSHELL_SNIPPETS"], ENV["XSHELL_CLIP"], ENV["XSHELL_NOTES"], ENV["XSHELL_TODOS"], ENV["XSHELL_HABITS"], ENV["XSHELL_FHIST"]):
        if os.path.exists(f):
            os.remove(f)
    xd._fail.update(n=0, until=0.0)
    xd._pinfail.update(n=0, until=0.0)
    xd._hist_buf.clear()
    xd._hist_at[0] = 0.0
    xd._clip_skip[0] = None


class Bedtime(unittest.TestCase):
    def test_disabled_always_open(self):
        self.assertTrue(xd.in_hours({}, hm(3)))

    def test_daytime_window(self):
        cfg = {"hours": {"enabled": True, "start": "07:00", "end": "20:00"}}
        self.assertTrue(xd.in_hours(cfg, hm(7, 0)))
        self.assertTrue(xd.in_hours(cfg, hm(19, 59)))
        self.assertFalse(xd.in_hours(cfg, hm(20, 0)))
        self.assertFalse(xd.in_hours(cfg, hm(6, 59)))

    def test_window_crossing_midnight(self):
        cfg = {"hours": {"enabled": True, "start": "14:00", "end": "02:00"}}
        self.assertTrue(xd.in_hours(cfg, hm(23)))
        self.assertTrue(xd.in_hours(cfg, hm(1, 30)))
        self.assertFalse(xd.in_hours(cfg, hm(8)))

    def test_garbage_times_fall_back_to_defaults(self):
        h = xd.hours_cfg({"hours": {"enabled": True, "start": "99:99", "end": "x"}})
        self.assertEqual((h["start"], h["end"]), ("07:00", "20:00"))


class Limits(unittest.TestCase):
    def setUp(self):
        reset()

    def test_weekday_weekend_and_legacy(self):
        self.assertEqual(xd.base_limit({}, False), 45)
        self.assertEqual(xd.base_limit({"limit": 60}, True), 60)
        cfg = {"limit_weekday": 30, "limit_weekend": 90}
        self.assertEqual((xd.base_limit(cfg, False), xd.base_limit(cfg, True)), (30, 90))

    def test_limits_are_clamped(self):
        self.assertTrue(xd.parent_action("limits", {"weekday": 9999, "weekend": -5}))
        cfg = xd.jload(ENV["XSHELL_EDUCFG"], {})
        self.assertEqual((cfg["limit_weekday"], cfg["limit_weekend"]), (300, 0))
        self.assertFalse(xd.parent_action("limits", "nope"))

    def test_bonus_adds_up_caps_and_clears(self):
        xd.parent_action("bonus", 15)
        xd.parent_action("bonus", 30)
        cfg = xd.jload(ENV["XSHELL_EDUCFG"], {})
        self.assertEqual(xd.bonus_today(cfg), 45)
        for _ in range(5):
            xd.parent_action("bonus", 120)
        self.assertEqual(xd.bonus_today(xd.jload(ENV["XSHELL_EDUCFG"], {})), 240)
        xd.parent_action("bonus", 0)
        self.assertEqual(xd.bonus_today(xd.jload(ENV["XSHELL_EDUCFG"], {})), 0)

    def test_old_bonus_does_not_count(self):
        cfg = {"bonus": {"date": "2000-01-01", "min": 90}}
        self.assertEqual(xd.bonus_today(cfg), 0)

    def test_hours_validation(self):
        self.assertFalse(xd.parent_action("hours", {"enabled": True, "start": "25:00", "end": "20:00"}))
        self.assertTrue(xd.parent_action("hours", {"enabled": True, "apps": True, "start": "08:30", "end": "19:45"}))
        self.assertEqual(xd.hours_cfg(xd.jload(ENV["XSHELL_EDUCFG"], {}))["end"], "19:45")


class Websites(unittest.TestCase):
    def setUp(self):
        reset()

    def listfile(self, name):
        with open(os.path.join(TMP, "root", "etc", "xfceproxy", name)) as f:
            return f.read().split()

    def test_allow_and_block_write_proxy_files(self):
        self.assertTrue(xd.parent_action("add", "WWW.Example.com"))
        self.assertTrue(xd.parent_action("block", "bad.example.org"))
        self.assertEqual(self.listfile("extra-allow"), ["example.com"])
        self.assertEqual(self.listfile("extra-block"), ["bad.example.org"])
        self.assertTrue(xd.parent_action("unblock", "bad.example.org"))
        self.assertEqual(self.listfile("extra-block"), [])

    def test_bad_hostnames_rejected(self):
        for bad in ("", "localhost", "a b.com", "http://x.com", "x.com/path", "-x.com", "x;rm -rf /.com"):
            self.assertFalse(xd.parent_action("block", bad), bad)

    def test_unknown_action_rejected(self):
        self.assertFalse(xd.parent_action("format-disk", "x"))


class Apps(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications")
        os.makedirs(self.d, exist_ok=True)
        for n, name in (("game.desktop", "Fun Game"), ("chat.desktop", "Chat")):
            with open(os.path.join(self.d, n), "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\nExec={n[:-8]}\n")
        xd.save_acc({"name": "kid", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []

    def tearDown(self):
        xd.glob.glob = self.orig

    def test_hidden_apps_leave_child_list_but_stay_for_parent(self):
        self.assertEqual({a["id"] for a in xd.apps()}, {"game.desktop", "chat.desktop"})
        self.assertTrue(xd.parent_action("hide", "chat.desktop"))
        self.assertEqual({a["id"] for a in xd.apps()}, {"game.desktop"})
        parent = {a["id"]: a["hidden"] for a in xd.apps(parent=True)}
        self.assertEqual(parent, {"game.desktop": False, "chat.desktop": True})
        self.assertTrue(xd.parent_action("show", "chat.desktop"))
        self.assertEqual(len(xd.apps()), 2)

    def test_bad_desktop_id_rejected(self):
        self.assertFalse(xd.parent_action("hide", "../../etc/passwd"))
        self.assertFalse(xd.parent_action("hide", "x.desktop; rm"))

    def test_installs_toggle(self):
        self.assertTrue(xd.installs_allowed())
        xd.parent_action("installs", False)
        self.assertFalse(xd.installs_allowed())


class Lockout(unittest.TestCase):
    def setUp(self):
        reset()
        salt = "ab" * 16
        xd.save_acc({"name": "p", "mode": "edu", "salt": salt, "hash": xd.hash_pw("right-pass", salt)})

    def test_five_wrong_tries_lock_even_the_right_password(self):
        for _ in range(4):
            self.assertEqual(xd.check_pw("wrong"), (False, False))
        self.assertEqual(xd.check_pw("wrong"), (False, True))
        self.assertEqual(xd.check_pw("right-pass"), (False, True))
        xd._fail["until"] = time.time() - 1          # five minutes pass
        self.assertEqual(xd.check_pw("right-pass"), (True, False))

    def test_success_resets_counter(self):
        for _ in range(3):
            xd.check_pw("wrong")
        self.assertTrue(xd.check_pw("right-pass")[0])
        self.assertEqual(xd._fail["n"], 0)


class Activity(unittest.TestCase):
    def test_summary_counts_hosts_not_paths(self):
        reset()
        d = time.strftime("%Y-%m-%d")
        lines = [f"{d} 10:00:00 127.0.0.1 CONNECT www.khanacademy.org:443",
                 f"{d} 10:00:05 127.0.0.1 CONNECT www.khanacademy.org:443",
                 f"{d} 10:01:00 127.0.0.1 GET example.com/secret/page?q=1",
                 f"{d} 10:02:00 127.0.0.1 BLOCK games.example:443",
                 f"{d} 10:02:01 127.0.0.1 APP home /",
                 f"{d} 10:02:02 127.0.0.1 ERROR OSError()",
                 f"2001-01-01 10:00:00 127.0.0.1 CONNECT old.example:443"]
        with open(ENV["XSHELL_PROXYLOG"], "w") as f:
            f.write("\n".join(lines) + "\n")
        r = xd.activity_summary()
        self.assertTrue(r["available"])
        self.assertEqual(r["visited"][0], {"host": "www.khanacademy.org", "n": 2})
        self.assertIn({"host": "example.com", "n": 1}, r["visited"])
        self.assertEqual(r["blocked"], [{"host": "games.example", "n": 1}])
        self.assertNotIn("secret", json.dumps(r))
        self.assertNotIn("old.example", json.dumps(r))

    def test_missing_log(self):
        reset()
        self.assertFalse(xd.activity_summary()["available"])


class Proxy(unittest.TestCase):
    def setUp(self):
        reset()
        xp.EDU_ALLOW = ["wikipedia.org", "*.wikipedia.org", "khanacademy.org", "*.khanacademy.org"]
        os.makedirs(os.path.dirname(ENV["XPROXY_EXTRA"]), exist_ok=True)
        for f in (ENV["XPROXY_EXTRA"], ENV["XPROXY_EXTRA_BLOCK"]):
            open(f, "w").close()
        with open(ENV["XPROXY_MODE_FILE"], "w") as f:
            f.write("edu\n")

    def test_edu_allows_list_and_blocks_rest(self):
        self.assertFalse(xp.edu_blocked("en.wikipedia.org"))
        self.assertTrue(xp.edu_blocked("youtube.com"))

    def test_parent_allow(self):
        with open(ENV["XPROXY_EXTRA"], "w") as f:
            f.write("example.com\n")
        self.assertFalse(xp.edu_blocked("www.example.com"))

    def test_parent_block_beats_allow_and_covers_subdomains(self):
        with open(ENV["XPROXY_EXTRA_BLOCK"], "w") as f:
            f.write("wikipedia.org\n")
        self.assertTrue(xp.edu_blocked("en.wikipedia.org"))
        self.assertTrue(xp.edu_blocked("wikipedia.org"))
        self.assertFalse(xp.edu_blocked("khanacademy.org"))

    def test_work_mode_ignores_everything(self):
        with open(ENV["XPROXY_MODE_FILE"], "w") as f:
            f.write("work\n")
        with open(ENV["XPROXY_EXTRA_BLOCK"], "w") as f:
            f.write("wikipedia.org\n")
        self.assertFalse(xp.edu_blocked("youtube.com"))
        self.assertFalse(xp.edu_blocked("wikipedia.org"))

    def test_log_rotates(self):
        xp.LOG = os.path.join(TMP, "rot.log")
        xp.LOG_MAX = 100
        open(xp.LOG, "w").write("x" * 500)
        xp.log("hello")
        self.assertTrue(os.path.exists(xp.LOG + ".1"))
        self.assertIn("hello", open(xp.LOG).read())


class AppLimits(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications2")
        os.makedirs(self.d, exist_ok=True)
        for n, name, extra in (("foot.desktop", "Terminal", "Exec=foot\n"), ("game.desktop", "Fun Game", "Exec=/usr/bin/fungame %U\nStartupWMClass=FunGame\n")):
            with open(os.path.join(self.d, n), "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\n{extra}")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []
        xd._didx = (0.0, {})
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})

    def tearDown(self):
        xd.glob.glob = self.orig
        xd._didx = (0.0, {})

    def win(self, app, focused=True):
        return {"app": app, "pid": 1, "focused": focused}

    def test_index_candidates(self):
        idx = xd.desktop_index()
        self.assertEqual(idx["game.desktop"]["cands"], {"game", "fungame"})
        self.assertIn("foot", idx["foot.desktop"]["cands"])

    def test_set_remove_validate(self):
        self.assertTrue(xd.applimit_action("work", "set", {"id": "foot.desktop", "min": 20}))
        self.assertEqual(xd.app_limits("work"), {"foot.desktop": 20})
        self.assertEqual(xd.app_limits("edu"), {})                     # limits are per mode
        for bad in ({"id": "nope.desktop", "min": 5}, {"id": "../x.desktop", "min": 5}, {"id": "foot.desktop", "min": "x"}, "foot.desktop"):
            self.assertFalse(xd.applimit_action("work", "set", bad), bad)
        self.assertTrue(xd.applimit_action("work", "remove", "foot.desktop"))
        self.assertEqual(xd.app_limits("work"), {})

    def test_only_focused_time_counts_and_app_is_closed_at_limit(self):
        idx, lim, u = xd.desktop_index(), {"game.desktop": 1}, {"date": "x", "sec": {}}
        doomed, changed = xd.enforce_app_limits(lim, [self.win("FunGame", False)], 10, idx, u)
        self.assertEqual((doomed, changed, u["sec"]), ([], False, {}))   # open but not in use: no time used
        for _ in range(5):
            doomed, _ = xd.enforce_app_limits(lim, [self.win("FunGame")], 10, idx, u)
        self.assertEqual(u["sec"]["game.desktop"], 50)
        self.assertEqual(doomed, [])
        doomed, _ = xd.enforce_app_limits(lim, [self.win("FunGame"), self.win("foot", False)], 10, idx, u)
        self.assertEqual([w["app"] for w in doomed], ["FunGame"])         # only that app, not others

    def test_zero_minutes_blocks_all_day(self):
        doomed, _ = xd.enforce_app_limits({"foot.desktop": 0}, [self.win("foot", False)], 5, xd.desktop_index(), {"date": "x", "sec": {}})
        self.assertEqual(len(doomed), 1)

    def test_usage_resets_on_new_day(self):
        xd.jsave(ENV["XSHELL_APPUSE"], {"date": "2000-01-01", "sec": {"foot.desktop": 999}})
        self.assertEqual(xd.app_usage()["sec"], {})

    def test_state_lists_choices_without_limited_apps(self):
        xd.applimit_action("work", "set", {"id": "foot.desktop", "min": 10})
        st = xd.applimits_state("work")
        self.assertEqual([x["id"] for x in st["limits"]], ["foot.desktop"])
        self.assertNotIn("foot.desktop", [c["id"] for c in st["choices"]])


class DebInstall(unittest.TestCase):
    def setUp(self):
        self.dl = ENV["XSHELL_DEBDIRS"]
        os.makedirs(self.dl, exist_ok=True)

    def build(self, name, arch="all", pkg="hello-test"):
        import subprocess
        root = os.path.join(TMP, "pkgroot-" + name)
        os.makedirs(os.path.join(root, "DEBIAN"), exist_ok=True)
        with open(os.path.join(root, "DEBIAN", "control"), "w") as f:
            f.write(f"Package: {pkg}\nVersion: 1.2\nArchitecture: {arch}\nMaintainer: t <t@example.com>\nDescription: A test package\n more detail\n")
        out = os.path.join(self.dl, name)
        subprocess.run(["dpkg-deb", "--build", root, out], check=True, capture_output=True)
        return out

    def test_list_and_info(self):
        p = self.build("good.deb")
        open(os.path.join(self.dl, "notes.txt"), "w").close()
        names = [x["name"] for x in xd.list_debs()]
        self.assertIn("good.deb", names)
        self.assertNotIn("notes.txt", names)
        i = xd.deb_info(p)
        self.assertTrue(i["ok"] and i["arch_ok"])
        self.assertEqual((i["package"], i["version"], i["desc"]), ("hello-test", "1.2", "A test package"))

    def test_wrong_architecture_is_flagged(self):
        native = xd.deb_info(self.build("native.deb"))["native"]
        other = "arm64" if native != "arm64" else "amd64"
        i = xd.deb_info(self.build("other.deb", arch=other))
        self.assertFalse(i["ok"])                              # refused, and it says why
        self.assertFalse(i["arch_ok"])
        self.assertIn(other, i["reason"])

    def test_invalid_file_is_rejected(self):
        bad = os.path.join(self.dl, "broken.deb")
        with open(bad, "w") as f:
            f.write("not a deb")
        self.assertFalse(xd.deb_info(bad)["ok"])

    def test_any_real_deb_file_can_be_chosen_but_nothing_else(self):
        p = self.build("ok.deb")
        self.assertEqual(xd.safe_deb(p), os.path.realpath(p))
        elsewhere = os.path.join(TMP, "elsewhere")                       # a .deb outside the usual folders is fine (USB drive, other folder)
        os.makedirs(elsewhere, exist_ok=True)
        q = os.path.join(elsewhere, "x.deb")
        with open(p, "rb") as a, open(q, "wb") as b:
            b.write(a.read())
        self.assertEqual(xd.safe_deb(q), os.path.realpath(q))
        self.assertEqual(xd.safe_deb("  " + q + " "), os.path.realpath(q))
        os.makedirs(os.path.join(TMP, "folder.deb"), exist_ok=True)
        for bad in ("/etc/passwd", "relative/x.deb", "", "   ", None, 5, os.path.join(TMP, "folder.deb"), os.path.join(TMP, "nothing.deb")):
            self.assertIsNone(xd.safe_deb(bad), bad)

    def test_symlinks_are_not_listed_or_followed(self):
        p = self.build("real.deb")
        link = os.path.join(self.dl, "link.deb")
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(p, link)
        self.assertNotIn("link.deb", [x["name"] for x in xd.list_debs()])
        outside = os.path.join(TMP, "outside.deb")
        open(outside, "w").close()
        evil = os.path.join(self.dl, "evil.deb")
        if os.path.lexists(evil):
            os.remove(evil)
        os.symlink(outside, evil)
        self.assertIsNone(xd.safe_deb(evil))


class Productivity(unittest.TestCase):
    def test_calculator_basics(self):
        for expr, want in (("2+2", "4"), ("(12 + 8) * 3", "60"), ("2^10", "1024"), ("sqrt(81)", "9"), ("10/4", "2.5"),
                           ("7 // 2", "3"), ("-3 + +5", "2"), ("round(2.567, 1)", "2.6"), ("max(3, 9, 4)", "9"), ("pi * 2", "6.28318530718"),
                           ("6 × 7", "42"), ("9 ÷ 3", "3")):
            self.assertEqual(xd.safe_calc(expr), want, expr)

    def test_calculator_refuses_code_and_junk(self):
        for bad in ("__import__('os').system('id')", "open('/etc/passwd')", "().__class__", "[1,2]", "'a'*5", "x+1", "lambda: 1",
                    "2 ** 99999999", "9**9**9**9", "1/0", "sqrt(-1)", "", "   ", "1 +", "a" * 300, "True + 1", "1e999 * 1e999",
                    "abs(1, key=2)", "print(1)", "2 if 1 else 3", "(1).real"):
            self.assertIsNone(xd.safe_calc(bad), bad)

    def test_todos_are_cleaned(self):
        raw = [{"text": "  Buy milk  ", "done": 1}, {"text": "", "done": False}, {"text": 5}, "x", {"text": "y" * 500}] + [{"text": "t"}] * 300
        out = xd.clean_todos(raw)
        self.assertEqual(out[0], {"text": "Buy milk", "done": True})
        self.assertEqual(len(out[1]["text"]), 200)
        self.assertEqual(len(out), 200)
        self.assertEqual(xd.clean_todos("nope"), [])

    def test_catalog_is_sane(self):
        names = [n for apps_ in xd.WORK_CATALOG.values() for n, _ in apps_]
        self.assertEqual(len(names), len(set(names)))                  # no package listed twice
        for n in names:
            self.assertTrue(xd.PKG.match(n), n)
        self.assertEqual(xd.catalog_names(), set(names))

    def test_catalog_marks_installed_and_follows_mode(self):
        reset()
        work = xd.catalog(False, {"vlc"})
        flat = {a["name"]: a["installed"] for c in work for a in c["apps"]}
        self.assertTrue(flat["vlc"])
        self.assertFalse(flat["gimp"])
        edu = xd.catalog(True, set())
        self.assertEqual([c["name"] for c in edu], ["Learning and creativity"])
        self.assertEqual({a["name"] for a in edu[0]["apps"]}, set(xd.EDU_PKGS))
        xd.parent_action("installs", False)                              # parent turned installs off: nothing to browse
        self.assertEqual(xd.catalog(True, set()), [])

    def test_installed_pkgs_reads_dpkg(self):
        got = xd.installed_pkgs(["bash", "definitely-not-a-package-zz"])
        self.assertIn("bash", got)
        self.assertNotIn("definitely-not-a-package-zz", got)


class SoftwareStore(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(__file__), "..", "live-build", "config")

    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications3")
        os.makedirs(self.d, exist_ok=True)
        for n, name in (("org.gnome.Software.desktop", "Software"), ("org.kde.discover.desktop", "Discover"), ("fun.desktop", "Fun")):
            with open(os.path.join(self.d, n), "w") as f:      # deliberately no 'System' category, so only the explicit block can hide them
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\nExec=x\nCategories=GNOME;GTK;\n")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []

    def tearDown(self):
        xd.glob.glob = self.orig

    def test_store_apps_hidden_in_edu_but_shown_in_work(self):
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        self.assertEqual([a["id"] for a in xd.apps()], ["fun.desktop"])
        self.assertEqual([a["id"] for a in xd.apps(parent=True)], ["fun.desktop"])    # not even listed as an option for the parent to un-hide
        xd.save_acc({"name": "k", "mode": "work", "salt": "00" * 16, "hash": "x"})
        self.assertEqual(len(xd.apps()), 3)

    def test_software_command_is_known_and_updater_may_ship_the_polkit_rule(self):
        self.assertEqual(xd.CMDS["software"], ["gnome-software"])
        self.assertEqual(xd.target("etc/polkit-1/rules.d/49-xshell-store.rules"), ("/etc/polkit-1/rules.d/49-xshell-store.rules", 0o644))
        self.assertIsNone(xd.target("etc/polkit-1/rules.d/00-evil.rules"))

    def test_polkit_rule_only_allows_work_mode(self):
        rule = open(os.path.join(self.ROOT, "includes.chroot/etc/polkit-1/rules.d/49-xshell-store.rules")).read()
        self.assertIn('"/etc/xfceproxy/mode"', rule)
        self.assertIn('=== "work"', rule)
        self.assertIn("polkit.Result.YES", rule)
        self.assertIn("polkit.Result.NO", rule)                  # everything else, including EDU and an unreadable mode file, is refused
        self.assertEqual(rule.count("{"), rule.count("}"))
        self.assertEqual(rule.count("("), rule.count(")"))

    def test_iso_installs_the_store(self):
        pk = open(os.path.join(self.ROOT, "package-lists/store.list.chroot")).read().split()
        for need in ("gnome-software", "gnome-software-plugin-flatpak", "flatpak", "packagekit"):
            self.assertIn(need, pk)
        self.assertIn("gnome-software", xd.catalog_names())
        self.assertIn("plasma-discover", xd.catalog_names())


class AppSearch(unittest.TestCase):
    """filter_entries lives in xshell-ui, which needs GTK; pull just that function out and test it on its own."""

    @classmethod
    def setUpClass(cls):
        import ast
        src = open(os.path.join(BIN, "xshell-ui")).read()
        fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "filter_entries")
        ns = {}
        exec(compile(ast.Module([fn], []), "filter_entries", "exec"), ns)
        cls.f = staticmethod(ns["filter_entries"])
        cls.apps = [{"name": n} for n in ("Firefox", "Files", "GIMP Image Editor", "Mousepad", "Image Viewer", "Settings", "Task Manager")]

    def names(self, q):
        return [e["name"] for e in self.f(self.apps, q)]

    def test_empty_search_keeps_everything_in_order(self):
        self.assertEqual(self.names(""), [e["name"] for e in self.apps])
        self.assertEqual(self.names("   "), [e["name"] for e in self.apps])

    def test_case_insensitive_substring(self):
        self.assertEqual(self.names("FIRE"), ["Firefox"])
        self.assertEqual(self.names("pad"), ["Mousepad"])

    def test_all_words_must_match_and_prefix_matches_come_first(self):
        self.assertEqual(self.names("image"), ["Image Viewer", "GIMP Image Editor"])
        self.assertEqual(self.names("image edit"), ["GIMP Image Editor"])
        self.assertEqual(self.names("fi"), ["Firefox", "Files"])

    def test_no_match_gives_empty_list(self):
        self.assertEqual(self.names("zzzz"), [])


class Spotlight(unittest.TestCase):
    """Spotlight's ranking lives in xshell-ui (needs GTK), so pull those plain functions out and test them alone."""

    @classmethod
    def setUpClass(cls):
        import ast
        import re
        import urllib.parse
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()
        tree = ast.parse(cls.src)
        want = {"filter_entries", "looks_like_math", "spotlight_results", "looks_like_convert", "password_length", "looks_like_info", "find_query"}
        nodes = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in want)
                 or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("CALC_OK", "CONV_RE", "PASS_RE", "INFO_RE"))]
        cls.ns = {"re": re, "urllib": urllib}
        exec(compile(ast.Module(nodes, []), "spotlight", "exec"), cls.ns)
        cls.entries = [{"name": n} for n in ("Firefox", "Files", "GIMP Image Editor", "Calculator", "Settings", "YouTube", "Gmail")]

    def res(self, q, edu=False, calc=None):
        return self.ns["spotlight_results"](self.entries, q, edu, calc or {})

    def test_math_detection(self):
        m = self.ns["looks_like_math"]
        for yes in ("12*8", "(3+4)^2", "sqrt(81)", "100 / 4", "15 % 4", "6 × 7"):
            self.assertTrue(m(yes), yes)
        for no in ("firefox", "2048", "win 11", "gimp 2.8", "", "rm -rf /;", "a+b"):
            self.assertFalse(m(no), no)

    def test_empty_search_shows_nothing(self):
        self.assertEqual(self.res(""), [])
        self.assertEqual(self.res("   "), [])

    def test_apps_then_web_search_in_work_mode(self):
        r = self.res("fire")
        self.assertEqual([x["kind"] for x in r], ["app", "web"])
        self.assertEqual(r[0]["label"], "Firefox")
        self.assertEqual(r[1]["url"], "https://www.google.com/search?q=fire")

    def test_web_query_is_url_encoded(self):
        self.assertTrue(self.res("a&b c")[-1]["url"].endswith("q=a%26b+c"))

    def test_no_web_search_in_edu_mode(self):
        self.assertEqual([x["kind"] for x in self.res("fire", edu=True)], ["app"])
        self.assertEqual(self.res("zzzz", edu=True), [])

    def test_finished_sum_comes_first_and_pending_or_invalid_sums_are_left_out(self):
        r = self.res("12*8", calc={"12*8": "96"})
        self.assertEqual((r[0]["kind"], r[0]["label"], r[0]["result"]), ("calc", "12*8 = 96", "96"))
        self.assertNotIn("calc", [x["kind"] for x in self.res("12*8")])                    # answer not back yet
        self.assertNotIn("calc", [x["kind"] for x in self.res("12*8", calc={"12*8": None})])  # not valid maths

    def test_at_most_six_apps(self):
        many = [{"name": f"App {i}"} for i in range(20)]
        r = self.ns["spotlight_results"](many, "app", True, {})
        self.assertEqual(len(r), 6)

    def test_shortcuts_are_wired_up(self):
        self.assertIn("Gdk.KEY_Control_L", self.src)                    # Spotlight is the Ctrl+Alt chord...
        self.assertIn("Gdk.KEY_Alt_L", self.src)
        self.assertIn('chord and self.page == "desk"', self.src)         # ...taken only on the desktop
        self.assertIn("Ctrl+Alt or Action+Space", self.src)
        # Ctrl+S is Save: it saves the Notes and is never turned into a Spotlight toggle
        keyfn = self.src[self.src.index("    def on_key"):self.src.index("    def on_usr1")]
        self.assertIn("self.save_notes()", keyfn)
        self.assertEqual(keyfn.count("toggle_spot"), 1)                  # the one call is the Ctrl+Alt chord
        self.assertIn("signal.SIGUSR1", self.src)
        bar = open(os.path.join(BIN, "xshell-winbar")).read()
        self.assertIn("Mod4+space", bar)
        self.assertIn("-USR1", bar)
        self.assertNotIn("Control+s", bar.lower())                          # no global Ctrl+S binding that would steal Save
        self.assertIn("signal.SIGUSR2", self.src)                          # global Ctrl+Alt reaches the shell as SIGUSR2
        self.assertIn("-USR2", bar)
        for text in (self.src, bar):                                         # the key is called "Action" for users, never "Super+"
            self.assertNotIn("Super+", text)
        self.assertIn("Action+Space", self.src)
        self.assertIn("Action+F", bar)


class GlobalCtrlAlt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ast
        cls.src = open(os.path.join(BIN, "xshell-winbar")).read()
        cls.mod = load("xshell-winbar")

    def test_bindings_cover_both_orders_and_both_keys_and_fire_on_release(self):
        cmds = self.mod.ctrlalt_bindings()
        combos = {c[2] for c in cmds}
        self.assertEqual(combos, {"Control+Alt_L", "Control+Alt_R", "Mod1+Control_L", "Mod1+Control_R"})
        for c in cmds:
            self.assertEqual(c[:2], ("bindsym", "--release"))
            self.assertEqual(c[3], "exec")
            self.assertIn("-USR2", c[4])
            self.assertIn("workspace number 1", c[4])
            self.assertIn("[x]shell-ui", c[4])             # pkill must not match its own shell

    def test_can_be_switched_off(self):
        self.assertEqual(self.mod.ctrlalt_bindings(opted_out=True), [])
        self.assertTrue(self.mod.OPT_OUT.endswith("/.config/xshell/no-global-ctrlalt"))

    def test_main_applies_them_unless_opted_out(self):
        self.assertIn("ctrlalt_bindings(os.path.exists(OPT_OUT))", self.src)

    def test_shell_ignores_the_signal_when_it_already_handled_the_key(self):
        ui = open(os.path.join(BIN, "xshell-ui")).read()
        fn = ui[ui.index("    def on_usr2"):ui.index("    def toggle_spot")]
        self.assertIn("not self.is_active()", fn)          # on the desktop the GTK handler already toggled; no double toggle


class Notifications(unittest.TestCase):
    def setUp(self):
        reset()

    def test_sequence_and_since(self):
        self.assertEqual(xd.notifications_since(None), {"seq": 0, "items": []})
        xd.notify("one")
        xd.notify("two")
        self.assertEqual([i["text"] for i in xd.notifications_since(0)["items"]], ["one", "two"])
        self.assertEqual([i["text"] for i in xd.notifications_since(1)["items"]], ["two"])
        self.assertEqual(xd.notifications_since(2)["items"], [])
        self.assertEqual(xd.notifications_since(None), {"seq": 2, "items": []})     # a fresh shell never replays old messages

    def test_keeps_only_the_last_20_and_trims_text(self):
        for i in range(30):
            xd.notify("x" * 500 if i == 29 else f"m{i}")
        got = xd.notifications_since(0)
        self.assertEqual(got["seq"], 30)
        self.assertEqual(len(got["items"]), 20)
        self.assertEqual(len(got["items"][-1]["text"]), 200)

    def test_garbage_since_is_harmless(self):
        xd.notify("a")
        self.assertEqual(len(xd.notifications_since("junk")["items"]), 1)


class Reminders(unittest.TestCase):
    def setUp(self):
        reset()

    def test_in_minutes_fires_once_then_stays_listed_as_done(self):
        now = 1_000_000.0
        rid = xd.add_reminder("Call mum", minutes=10, now=now)
        self.assertEqual(rid, 1)
        self.assertEqual(xd.due_reminders(now + 599), [])
        self.assertEqual(xd.due_reminders(now + 601), ["Call mum"])
        self.assertEqual(xd.due_reminders(now + 700), [])                              # never twice
        self.assertEqual(xd.notifications_since(0)["items"][0]["text"], "⏰ Call mum")
        self.assertTrue(xd.clean_reminders(xd.jload(ENV["XSHELL_REMIND"], {})["items"])[0]["done"])
        xd.due_reminders(now + 700 + 86400)                                            # dropped a day later
        self.assertEqual(xd.jload(ENV["XSHELL_REMIND"], {})["items"], [])

    def test_at_clock_time_today_or_tomorrow(self):
        base = time.mktime((2030, 5, 5, 10, 0, 0, 0, 0, -1))
        a = xd.add_reminder("later", hhmm="15:30", now=base)
        b = xd.add_reminder("tomorrow", hhmm="09:00", now=base)
        items = {i["id"]: i["at"] for i in xd.clean_reminders(xd.jload(ENV["XSHELL_REMIND"], {})["items"])}
        self.assertEqual(items[a], time.mktime((2030, 5, 5, 15, 30, 0, 0, 0, -1)))
        self.assertEqual(items[b], time.mktime((2030, 5, 6, 9, 0, 0, 0, 0, -1)))

    def test_invalid_input_is_refused(self):
        for kw in ({"minutes": "x"}, {"minutes": None, "hhmm": "25:61"}, {"hhmm": "7pm"}, {}):
            self.assertIsNone(xd.add_reminder("x", **kw), kw)
        now = 1_000_000.0                                    # out-of-range minutes are clamped into 1..1440, like the time limits
        for given, want in ((0, 60), (99999, 1440 * 60)):
            rid = xd.add_reminder("clamp", minutes=given, now=now)
            at = {i["id"]: i["at"] for i in xd.clean_reminders(xd.jload(ENV["XSHELL_REMIND"], {})["items"])}[rid]
            self.assertEqual(at - now, want)
        self.assertIsNone(xd.add_reminder("   ", minutes=5))
        self.assertIsNone(xd.add_reminder(None, minutes=5))

    def test_delete_and_ids_increase(self):
        a, b = xd.add_reminder("a", minutes=5), xd.add_reminder("b", minutes=6)
        xd.delete_reminder(a)
        self.assertEqual([i["text"] for i in xd.clean_reminders(xd.jload(ENV["XSHELL_REMIND"], {})["items"])], ["b"])
        self.assertEqual(xd.add_reminder("c", minutes=7), b + 1)


class Focus(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications4")
        os.makedirs(self.d, exist_ok=True)
        with open(os.path.join(self.d, "game.desktop"), "w") as f:
            f.write("[Desktop Entry]\nType=Application\nName=Fun Game\nExec=fungame\n")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []
        xd._didx = (0.0, {})
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})

    def tearDown(self):
        xd.glob.glob = self.orig
        xd._didx = (0.0, {})

    def test_full_cycle_work_break_idle_counts_the_session(self):
        t = 5_000_000.0
        self.assertTrue(xd.focus_action("start", {"work": 25, "brk": 5}, now=t))
        self.assertEqual(xd.focus_state()["phase"], "work")
        xd.focus_tick(t + 100)
        self.assertEqual(xd.focus_state()["phase"], "work")                            # not finished yet
        xd.focus_tick(t + 25 * 60 + 1)
        st = xd.focus_state()
        self.assertEqual((st["phase"], st["sessions"]), ("break", 1))
        xd.focus_tick(t + 25 * 60 + 5 * 60 + 5)
        self.assertEqual(xd.focus_state()["phase"], "idle")
        texts = [i["text"] for i in xd.notifications_since(0)["items"]]
        self.assertTrue(texts[0].startswith("🍅 Focus session done"))
        self.assertTrue(texts[1].startswith("Break over"))

    def test_no_break_goes_straight_to_idle_and_stop_works(self):
        t = 6_000_000.0
        xd.focus_action("start", {"work": 1, "brk": 0}, now=t)
        xd.focus_tick(t + 61)
        self.assertEqual((xd.focus_state()["phase"], xd.focus_state()["sessions"]), ("idle", 1))
        xd.focus_action("start", {"work": 30}, now=t)
        xd.focus_action("stop", None)
        self.assertEqual(xd.focus_state()["phase"], "idle")

    def test_values_are_clamped_and_bad_actions_refused(self):
        xd.focus_action("start", {"work": 99999, "brk": -3}, now=1.0)
        st = xd.focus_state()
        self.assertEqual((st["work"], st["brk"]), (120, 0))
        self.assertFalse(xd.focus_action("explode", None))

    def test_distracting_apps_only_paused_during_a_work_session(self):
        t = time.time()
        self.assertTrue(xd.focus_action("block_add", "game.desktop"))
        self.assertFalse(xd.focus_action("block_add", "nope.desktop"))
        self.assertFalse(xd.focus_action("block_add", "../x.desktop"))
        self.assertEqual(xd.focus_blocklist(), [])                                      # idle: nothing paused
        xd.focus_action("start", {"work": 25, "brk": 5}, now=t)
        self.assertEqual(xd.focus_blocklist(), ["game.desktop"])
        xd.focus_action("stop", None)
        self.assertEqual(xd.focus_blocklist(), [])
        xd.focus_action("block_remove", "game.desktop")
        self.assertEqual(xd.focus_state()["block"], [])

    def test_view_has_names_and_choices(self):
        xd.focus_action("block_add", "game.desktop")
        v = xd.focus_view()
        self.assertEqual(v["blocked"], [{"id": "game.desktop", "name": "Fun Game"}])
        self.assertNotIn("game.desktop", [c["id"] for c in v["choices"]])


class LimitWarnings(unittest.TestCase):
    def test_one_warning_per_app_at_five_minutes(self):
        idx = {"a.desktop": {"name": "App A", "cands": {"a"}}}
        u = {"date": "x", "sec": {"a.desktop": 25 * 60}}                  # 30 min limit, 5 min left
        w = xd.limit_warnings({"a.desktop": 30}, u, idx)
        self.assertEqual(w, ["App A: about 5 minutes left today"])
        self.assertEqual(xd.limit_warnings({"a.desktop": 30}, u, idx), [])           # not repeated
        self.assertEqual(xd.limit_warnings({"a.desktop": 30}, {"sec": {"a.desktop": 10 * 60}}, idx), [])   # too early
        self.assertEqual(xd.limit_warnings({"a.desktop": 30}, {"sec": {"a.desktop": 30 * 60}}, idx), [])   # already used up
        self.assertEqual(xd.limit_warnings({"a.desktop": 5}, {"sec": {"a.desktop": 60}}, idx), [])           # tiny limits are not nagged


class SpotlightQuickActions(Spotlight):
    """todo / remind shortcuts typed into Spotlight (inherits the same GTK-free function loader)."""

    def kinds(self, q, edu=False):
        return [x["kind"] for x in self.res(q, edu=edu)]

    def test_todo_shortcut(self):
        r = self.res("todo buy milk")
        self.assertEqual((r[0]["kind"], r[0]["text"], r[0]["label"]), ("todo", "buy milk", "Add to To-Do: buy milk"))
        self.assertEqual(self.kinds("TODO   call dad", edu=True)[0], "todo")           # works in Kids Mode too
        self.assertNotIn("todo", self.kinds("todo"))                                    # nothing to add yet
        self.assertNotIn("todo", self.kinds("todolist app"))

    def test_remind_shortcut_forms(self):
        for q, n, text in (("remind 10 call mum", 10, "call mum"), ("remind me in 5 min drink water", 5, "drink water"),
                           ("Remind me 30 minutes check oven", 30, "check oven"), ("remind in 2 m stretch", 2, "stretch")):
            r = self.res(q)[0]
            self.assertEqual((r["kind"], r["minutes"], r["text"]), ("remind", n, text), q)
        self.assertIn("min: call mum", self.res("remind 10 call mum")[0]["label"])

    def test_remind_rejects_nonsense(self):
        for q in ("remind 0 x", "remind 99999 x", "remind me later", "remind 10", "reminder 10 x"):
            self.assertNotIn("remind", self.kinds(q), q)

    def test_shortcuts_come_before_apps_and_web(self):
        self.assertEqual(self.kinds("todo fire")[0], "todo")


class ToastReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = staticmethod(load("xshell-winbar").new_notifications)

    def test_first_read_only_reports_position(self):
        self.assertEqual(self.f({"seq": 7, "items": [{"id": 7, "text": "x"}]}, None), ([], 7))

    def test_only_newer_messages(self):
        data = {"seq": 3, "items": [{"id": 1, "text": "a"}, {"id": 2, "text": "b"}, {"id": 3, "text": "c"}]}
        self.assertEqual(self.f(data, 1), (["b", "c"], 3))
        self.assertEqual(self.f(data, 3), ([], 3))

    def test_missing_or_broken_file_is_harmless(self):
        for bad in ({}, None, "x", {"seq": "no"}, {"seq": 2, "items": "no"}, {"seq": 2, "items": [{"id": "x", "text": 1}, 5]}):
            self.assertEqual(self.f(bad, 0)[0], [], bad)


class BootSplash(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(__file__), "..", "live-build", "config")
    THEME = os.path.join(ROOT, "includes.chroot", "usr", "share", "plymouth", "themes", "db8")

    def read(self, *p):
        with open(os.path.join(*p)) as f:
            return f.read()

    def test_theme_files_and_images(self):
        from PIL import Image
        for n in ("db8.plymouth", "db8.script", "logo.png", "bar_track.png", "bar_fill.png"):
            self.assertTrue(os.path.isfile(os.path.join(self.THEME, n)), n)
        self.assertEqual(Image.open(os.path.join(self.THEME, "logo.png")).size, (616, 300))
        t, f = Image.open(os.path.join(self.THEME, "bar_track.png")), Image.open(os.path.join(self.THEME, "bar_fill.png"))
        self.assertEqual(t.mode, "RGBA")
        self.assertEqual(f.mode, "RGBA")
        self.assertLess(f.size[1], t.size[1])                 # the fill sits inside the track

    def test_theme_descriptor(self):
        import configparser
        c = configparser.ConfigParser()
        c.read(os.path.join(self.THEME, "db8.plymouth"))
        self.assertEqual(c["Plymouth Theme"]["ModuleName"], "script")
        self.assertTrue(c["script"]["ScriptFile"].endswith("/themes/db8/db8.script"))
        self.assertTrue(c["script"]["ImageDir"].endswith("/themes/db8"))

    def test_script_shows_logo_bar_and_finishes_at_100_percent(self):
        sc = self.read(self.THEME, "db8.script")
        self.assertEqual(sc.count("{"), sc.count("}"))
        self.assertEqual(sc.count("("), sc.count(")"))
        self.assertIn('Image("logo.png")', sc)
        self.assertIn('Image("bar_track.png")', sc)
        self.assertIn('Image("bar_fill.png")', sc)
        self.assertIn("Window.SetBackgroundTopColor(1.0, 0.0, 0.0)", sc)         # the logo's own red
        for hook in ("SetRefreshFunction", "SetBootProgressFunction", "SetQuitFunction"):
            self.assertIn("Plymouth." + hook, sc)
        quit_body = sc[sc.index("fun quit_cb"):sc.index("Plymouth.SetQuitFunction")]
        self.assertIn("set_bar(1)", quit_body)

    def test_logo_is_the_uploaded_one(self):
        import hashlib
        up = "/mnt/user-data/uploads/DB8_Logo_Final.png"
        if os.path.exists(up):
            h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
            self.assertEqual(h(up), h(os.path.join(self.THEME, "logo.png")))

    def test_build_wiring(self):
        self.assertIn("plymouth", self.read(self.ROOT, "package-lists", "bootsplash.list.chroot").split())
        conf = self.read(self.ROOT, "includes.chroot", "etc", "plymouth", "plymouthd.conf")
        self.assertIn("Theme=db8", conf)
        hook = os.path.join(self.ROOT, "hooks", "normal", "0200-db8-bootsplash.hook.chroot")
        self.assertTrue(os.access(hook, os.X_OK))
        txt = self.read(hook)
        self.assertIn("plymouth-set-default-theme db8", txt)
        self.assertIn("update-initramfs -u", txt)
        self.assertTrue(txt.rstrip().endswith("exit 0"))                           # a splash problem must never fail the ISO build
        boot = self.read(self.ROOT, "..", "auto", "config")
        self.assertIn("quiet splash", boot)


class MoreTime(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications5")
        os.makedirs(self.d, exist_ok=True)
        with open(os.path.join(self.d, "game.desktop"), "w") as f:
            f.write("[Desktop Entry]\nType=Application\nName=Fun Game\nExec=fungame\n")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []
        xd._didx = (0.0, {})
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        xd.applimit_action("edu", "set", {"id": "game.desktop", "min": 30})

    def tearDown(self):
        xd.glob.glob = self.orig
        xd._didx = (0.0, {})

    def test_pin_must_be_exactly_six_digits_and_is_stored_hashed(self):
        for bad in ("12345", "1234567", "12345a", "", " 123456", None, 123456, "１２３４５６"):
            self.assertFalse(xd.set_limit_pin(bad), bad)
        self.assertFalse(xd.pin_is_set())
        self.assertTrue(xd.set_limit_pin("482915"))
        self.assertTrue(xd.pin_is_set())
        self.assertNotIn("482915", open(ENV["XSHELL_LIMITPIN"]).read())                  # never stored in the clear

    def test_checking_the_pin(self):
        self.assertEqual(xd.check_pin("111111"), (False, False))                           # none set yet
        xd.set_limit_pin("482915")
        self.assertEqual(xd.check_pin("482915"), (True, False))
        self.assertEqual(xd.check_pin("482916"), (False, False))
        self.assertEqual(xd.check_pin("48291"), (False, False))
        self.assertEqual(xd.check_pin(None), (False, False))
        self.assertEqual(xd.check_pin("４８２９１５"), (False, False))                          # full-width digits never match

    def test_five_wrong_pins_lock_even_the_right_one(self):
        xd.set_limit_pin("482915")
        for _ in range(4):
            self.assertEqual(xd.check_pin("000000"), (False, False))
        self.assertEqual(xd.check_pin("000000"), (False, True))
        self.assertEqual(xd.check_pin("482915"), (False, True))
        xd._pinfail["until"] = time.time() - 1
        self.assertEqual(xd.check_pin("482915"), (True, False))

    def test_pin_lockout_is_separate_from_the_password_lockout(self):
        xd.set_limit_pin("482915")
        xd._fail["until"] = time.time() + 300
        self.assertEqual(xd.check_pin("482915"), (True, False))

    def test_targets_list_firefox_only_in_edu_and_all_app_limits(self):
        edu = {t["id"]: t for t in xd.more_time_targets("edu")}
        self.assertEqual(set(edu), {"firefox", "game.desktop"})
        self.assertEqual(edu["game.desktop"]["limit"], 30)
        self.assertEqual(xd.more_time_targets("work"), [])                                  # no work limits set

    def test_grant_extends_an_app_limit_for_today_only(self):
        self.assertTrue(xd.grant_more_time("edu", "game.desktop", 15))
        u = xd.app_usage()
        self.assertEqual(xd.app_extra(u, "game.desktop"), 15)
        self.assertEqual({t["id"]: t["limit"] for t in xd.more_time_targets("edu")}["game.desktop"], 45)
        xd.jsave(ENV["XSHELL_APPUSE"], {"date": "2000-01-01", "sec": {}, "extra": {"game.desktop": 99}})
        self.assertEqual(xd.app_extra(xd.app_usage(), "game.desktop"), 0)                   # a new day starts again from the plain limit

    def test_extra_time_lets_the_app_run_again(self):
        idx, u = xd.desktop_index(), {"date": "x", "sec": {"game.desktop": 30 * 60}}
        win = [{"app": "game", "pid": 1, "focused": True}]
        self.assertEqual(len(xd.enforce_app_limits({"game.desktop": 30}, win, 10, idx, u)[0]), 1)     # used up: closed
        u["extra"] = {"game.desktop": 15}
        self.assertEqual(xd.enforce_app_limits({"game.desktop": 30}, win, 10, idx, u)[0], [])         # extended: allowed
        self.assertEqual(u["sec"]["game.desktop"], 30 * 60 + 10)

    def test_enforce_reports_which_apps_were_closed(self):
        idx, u, hit = xd.desktop_index(), {"date": "x", "sec": {"game.desktop": 30 * 60}}, []
        xd.enforce_app_limits({"game.desktop": 30}, [{"app": "game", "pid": 1, "focused": False}], 5, idx, u, hit)
        self.assertEqual(hit, ["game.desktop"])
        hit.clear()
        xd.enforce_app_limits({"game.desktop": 30}, [], 5, idx, u, hit)                      # nothing running, nothing closed
        self.assertEqual(hit, [])

    def test_granting_clears_the_warning_flags_so_they_can_come_again(self):
        xd.jsave(ENV["XSHELL_APPUSE"], {"date": time.strftime("%Y-%m-%d"), "sec": {}, "warned": ["game.desktop"], "expired": ["game.desktop"]})
        xd.grant_more_time("edu", "game.desktop", 10)
        u = xd.app_usage()
        self.assertEqual((u["warned"], u["expired"]), ([], []))

    def test_warnings_use_the_extended_limit(self):
        idx = {"a.desktop": {"name": "A", "cands": {"a"}}}
        u = {"sec": {"a.desktop": 25 * 60}, "extra": {"a.desktop": 30}}                      # 60 min allowed now, 35 left
        self.assertEqual(xd.limit_warnings({"a.desktop": 30}, u, idx), [])

    def test_firefox_grant_adds_to_the_bonus_and_resets_the_toast_flag(self):
        xd.save_usage({"date": time.strftime("%Y-%m-%d"), "sec": 99999, "told": True})
        before = xd.edu_limit()
        self.assertTrue(xd.grant_more_time("edu", "firefox", 30))
        self.assertEqual(xd.edu_limit(), before + 30)
        self.assertNotIn("told", xd.usage())
        self.assertFalse(xd.grant_more_time("work", "firefox", 30))                          # the Firefox limit exists only in EDU Mode

    def test_grant_limits_and_refusals(self):
        self.assertTrue(xd.grant_more_time("edu", "game.desktop", 4))                       # too small: clamped up to the 5 minute minimum
        self.assertEqual(xd.app_extra(xd.app_usage(), "game.desktop"), 5)
        for bad in (("edu", "nope.desktop", 15), ("edu", "../x.desktop", 15), ("edu", "", 15), ("edu", None, 15), ("edu", "game.desktop", "x")):
            self.assertFalse(xd.grant_more_time(*bad), bad)

    def test_daily_cap_is_240_extra_minutes(self):
        for _ in range(5):
            xd.grant_more_time("edu", "game.desktop", 120)
        self.assertEqual(xd.app_extra(xd.app_usage(), "game.desktop"), 240)

    def test_each_grant_raises_a_toast(self):
        xd.grant_more_time("edu", "game.desktop", 15)
        self.assertIn("Added 15 minutes to Fun Game", xd.notifications_since(0)["items"][-1]["text"])

    def test_launch_gate_counts_extra_time(self):
        xd.jsave(ENV["XSHELL_APPUSE"], {"date": time.strftime("%Y-%m-%d"), "sec": {"game.desktop": 30 * 60}})
        self.assertTrue(xd.app_time_up("edu", "game.desktop"))
        xd.grant_more_time("edu", "game.desktop", 10)
        self.assertFalse(xd.app_time_up("edu", "game.desktop"))

    def test_pin_can_be_set_through_the_parent_and_limits_actions(self):
        self.assertTrue(xd.parent_action("applimit_pin", "135790"))
        self.assertTrue(xd.pin_is_set())
        self.assertTrue(xd.applimits_state("edu")["pin_set"])
        self.assertFalse(xd.parent_action("applimit_pin", "12"))
        self.assertTrue(xd.applimit_action("work", "pin", "246802"))
        self.assertEqual(xd.check_pin("246802"), (True, False))


class MoreTimeUi(unittest.TestCase):
    """GTK is not available in the tests, so check the wiring in the source."""

    @classmethod
    def setUpClass(cls):
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()

    def test_button_panel_and_pin_entry(self):
        self.assertIn('btn("⏱ More time"', self.src)
        self.assertIn('self.open_panel("moretime")', self.src)
        self.assertIn('self.pst.add_named(b, "moretime")', self.src)
        self.assertIn("def on_moretime", self.src)                       # open_panel calls on_<panel name>
        self.assertIn("self.build_more()", self.src)
        self.assertIn("set_max_length(6)", self.src)
        self.assertIn("digits_only", self.src)
        self.assertIn('"/api/moretime"', self.src)

    def test_button_is_shown_on_the_desktop_in_both_modes(self):
        self.assertIn("self.morebtn.set_visible(desk)", self.src)
        self.assertIn('self.morebtn.set_visible(self.page == "desk")', self.src)

    def test_pin_setup_is_in_the_app_limits_tab_for_both_modes(self):
        tab = self.src[self.src.index("    def ptab_limits"):self.src.index("    def work_call")]
        self.assertIn('call("applimit_pin"', tab)
        self.assertIn("Limit PIN", tab)
        self.assertIn("work_call", self.src)

    def test_refused_launch_messages_point_to_the_button(self):
        dm = open(os.path.join(BIN, "xshelld")).read()
        self.assertEqual(dm.count("Tap More time to ask for extra."), 2)           # Firefox and per-app limits
        self.assertIn("Tap ⏱ More time on the desktop", dm)                          # the toasts


class Appearance(unittest.TestCase):
    def setUp(self):
        reset()
        self.pics = os.path.join(TMP, "pics")
        os.makedirs(self.pics, exist_ok=True)
        for f in os.listdir(self.pics):
            p = os.path.join(self.pics, f)
            os.remove(p)

    def put(self, name, size=100, age=0):
        p = os.path.join(self.pics, name)
        with open(p, "wb") as f:
            f.write(b"x" * size)
        if age:
            os.utime(p, (time.time() - age, time.time() - age))
        return p

    def test_only_real_images_are_listed_newest_first(self):
        self.put("old.png", age=500)
        self.put("new.JPG", age=10)
        self.put("notes.txt")
        self.put("empty.png", size=0)
        os.symlink("/etc/passwd", os.path.join(self.pics, "link.png"))
        names = [x["name"] for x in xd.list_images()]
        self.assertEqual(names, ["new.JPG", "old.png"])

    def test_huge_files_are_skipped_and_list_is_capped(self):
        big = self.put("big.png", size=1)
        os.truncate(big, 41 * 2**20)
        for i in range(50):
            self.put(f"p{i}.png")
        got = xd.list_images()
        self.assertNotIn("big.png", [x["name"] for x in got])
        self.assertEqual(len(got), 40)

    def test_missing_folders_are_fine(self):
        self.assertEqual(xd.list_images(), [])

    def test_prefs_accept_only_valid_values(self):
        self.assertTrue(xd.set_prefs({"wallpaper": 5}))
        self.assertTrue(xd.set_prefs({"theme": "light"}))
        self.assertTrue(xd.set_prefs({"wallpaper_custom": True, "wallpaper_file": "wallpaper-1700000000.jpg"}))
        pr = xd.jload(ENV["XSHELL_PREFS"], {})
        self.assertEqual((pr["wallpaper"], pr["theme"], pr["wallpaper_custom"], pr["wallpaper_file"]), (5, "light", True, "wallpaper-1700000000.jpg"))
        for bad in ({"wallpaper": 6}, {"wallpaper": -1}, {"wallpaper": True}, {"wallpaper": "1"}, {"theme": "rainbow"}, {"theme": None},
                    {"wallpaper_custom": "yes"}, {"wallpaper_file": "../../etc/passwd"}, {"wallpaper_file": "wallpaper-1.jpg"},
                    {"wallpaper_file": "wallpaper-1700000000.jpg/../x"}, {}):
            self.assertFalse(xd.set_prefs(bad), bad)
        self.assertEqual(xd.jload(ENV["XSHELL_PREFS"], {}), pr)                                  # nothing changed by the bad ones

    def test_prefs_keep_other_settings_when_one_changes(self):
        xd.set_prefs({"wallpaper": 2, "theme": "light"})
        xd.set_prefs({"theme": "classic"})
        self.assertEqual(xd.jload(ENV["XSHELL_PREFS"], {})["wallpaper"], 2)


class InterfaceTheme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ast
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()
        tree = ast.parse(cls.src)
        pick = lambda name: next(n.value for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == name)
        cls.red = ast.literal_eval(pick("RED"))
        cls.themes = eval(compile(ast.Expression(pick("THEMES")), "themes", "eval"), {"RED": cls.red})
        cls.walls = ast.literal_eval(pick("WALLS")) if not any(isinstance(n, ast.Name) for n in ast.walk(pick("WALLS"))) else None
        cls.nwalls = len(pick("WALLS").elts)

    @staticmethod
    def rgb(c):
        import re
        c = c.strip()
        m = re.match(r"rgba?\((\d+),(\d+),(\d+)", c.replace(" ", ""))
        if m:
            return tuple(int(x) for x in m.groups())
        c = c.lstrip("#")
        c = "".join(ch * 2 for ch in c) if len(c) == 3 else c
        return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))

    def contrast(self, a, b):
        def lum(c):
            f = lambda v: v / 255 / 12.92 if v / 255 <= .03928 else ((v / 255 + .055) / 1.055) ** 2.4
            r, g, bl = (f(v) for v in self.rgb(c))
            return .2126 * r + .7152 * g + .0722 * bl
        hi, lo = sorted((lum(a), lum(b)), reverse=True)
        return (hi + .05) / (lo + .05)

    def test_both_themes_define_the_same_colours(self):
        self.assertEqual(set(self.themes), {"classic", "light"})
        self.assertEqual(set(self.themes["classic"]), set(self.themes["light"]))

    def test_every_theme_colour_is_used_by_the_stylesheet(self):
        css = self.src[self.src.index("    def apply_css"):self.src.index("    # ---------- helpers")]
        for key in self.themes["light"]:
            self.assertIn("t['" + key + "']", css, key)

    def test_light_theme_text_is_readable(self):
        t = self.themes["light"]
        for bgk, fgk in (("panel", "panel_fg"), ("apps", "apps_fg"), ("tile", "tile_fg"), ("spot", "spot_fg"), ("btn", "btn_fg"),
                         ("chip", "chip_fg"), ("entry", "entry_fg")):
            self.assertGreaterEqual(self.contrast(t[bgk], t[fgk]), 4.5, f"{bgk} / {fgk}")

    def test_light_theme_is_actually_lighter(self):
        lum = lambda c: sum(self.rgb(c)) / 3
        c, l = self.themes["classic"], self.themes["light"]
        for key in ("panel", "apps", "tile", "entry"):
            self.assertGreater(lum(l[key]), lum(c[key]), key)

    def test_classic_look_is_unchanged(self):
        c = self.themes["classic"]
        self.assertEqual((c["panel"], c["tile"], c["entry"], c["btn"], c["btn_fg"]), (self.red, "#000", "#000", "#fff", "#000"))

    def test_uploaded_wallpaper_is_scaled_to_cover_and_presets_match_the_daemon_limit(self):
        self.assertIn("background-size: cover", self.src)
        self.assertEqual(self.nwalls - 1, 5)                                  # presets 0..5, the same range set_prefs accepts

    def test_filename_rule_matches_the_daemon(self):
        import re
        ui = re.search(r'fullmatch\(r"(wallpaper-[^"]+)"', self.src).group(1)
        self.assertEqual(ui, xd.WALL_NAME.pattern.strip("^$"))

    def test_settings_has_the_new_controls(self):
        for text in ("Upload your own wallpaper", "Remove it", '"Classic"', '"Light"', "/api/wallpaper/list"):
            self.assertIn(text, self.src)


class InstallerShortcut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()

    def test_buttons_in_setup_and_store_only_on_the_live_usb_in_work_mode(self):
        self.assertEqual(self.src.count('btn("Install EDUDB8OS to this computer…", self.open_installer)'), 2)
        self.assertIn('self.inst_btn.set_visible(bool(self.info.get("live")) and not edu)', self.src)
        self.assertIn('self.store_inst.set_visible(bool(self.info.get("live")) and not edu)', self.src)

    def test_it_opens_the_same_installer_the_tile_does(self):
        fn = self.src[self.src.index("    def open_installer"):self.src.index("    def load_catalog")]
        self.assertIn('api("/api/launch", cmd="install")', fn)


class RealDebInstaller(unittest.TestCase):
    def setUp(self):
        self.dl = os.path.join(TMP, "dl2")
        os.makedirs(self.dl, exist_ok=True)

    def build(self, name, pkg="hello-test", ver="1.2.3-1", arch="amd64", comp="xz", desc="A test package", raw=None):
        import subprocess
        root = os.path.join(TMP, "rd-" + name)
        os.makedirs(root + "/DEBIAN", exist_ok=True)
        ctl = (f"Package: {pkg}\nVersion: {ver}\nArchitecture: {arch}\nMaintainer: T <t@e.com>\nDepends: libc6 (>= 2.17),\n libgtk-3-0,\n libnss3\n"
               f"Description: {desc}\n More detail here.\n")
        with open(root + "/DEBIAN/control", "wb") as f:
            f.write(raw if raw is not None else ctl.encode("utf-8"))
        out = os.path.join(self.dl, name)
        subprocess.run(["dpkg-deb", f"-Z{comp}", "--build", root, out], check=True, capture_output=True)
        return out

    # --- reading packages
    def test_non_ascii_descriptions_no_longer_break_it(self):
        latin1 = ("Package: latin-pkg\nVersion: 1\nArchitecture: amd64\nMaintainer: Ren\xe9 <r@e.com>\nDescription: Caf\xe9 \xae\n").encode("latin-1")
        for name, kw in (("latin1.deb", {"raw": latin1, "pkg": "latin-pkg"}), ("utf8.deb", {"desc": "Café ™ — naïve"})):
            i = xd.deb_info(self.build(name, **kw))
            self.assertTrue(i["ok"], name)
        self.assertIn("Caf", xd.deb_info(self.build("latin1.deb", raw=latin1))["desc"])

    def test_every_usual_compression_and_short_names(self):
        for comp in ("gzip", "xz", "zstd"):
            self.assertTrue(xd.deb_info(self.build(f"{comp}.deb", comp=comp))["ok"], comp)
        for pkg in ("r", "libstdc++-dev", "g++", "python3.12", "0ad"):                     # all legal Debian package names
            self.assertTrue(xd.deb_info(self.build("n.deb", pkg=pkg))["ok"], pkg)

    def test_pure_python_reader_works_when_dpkg_deb_does_not(self):
        orig = xd.dpkg_control
        xd.dpkg_control = lambda p: (_ for _ in ()).throw(ValueError("dpkg-deb broke"))
        try:
            for comp in ("gzip", "xz"):
                i = xd.deb_info(self.build(f"fb-{comp}.deb", comp=comp, pkg="fallback-pkg"))
                self.assertTrue(i["ok"], comp)
                self.assertEqual((i["package"], i["version"]), ("fallback-pkg", "1.2.3-1"))
        finally:
            xd.dpkg_control = orig

    def test_details_shown_to_the_user(self):
        i = xd.deb_info(self.build("details.deb"))
        self.assertEqual((i["desc"], i["arch"], i["native"]), ("A test package", "amd64", xd.deb_info(self.build("d2.deb"))["native"]))
        self.assertIn("libc6 (>= 2.17)", i["depends"])
        self.assertEqual(i["name"], "details.deb")

    # --- exact reasons instead of "not valid"
    def test_reasons(self):
        def reason(data, name):
            p = os.path.join(self.dl, name)
            with open(p, "wb") as f:
                f.write(data)
            r = xd.deb_info(p)
            self.assertFalse(r["ok"], name)
            return r["reason"]
        self.assertIn("web page", reason(b"<!DOCTYPE html><html>Access denied</html>", "page.deb"))
        self.assertIn("empty", reason(b"", "empty.deb"))
        self.assertIn("not a Debian package", reason(b"hello world, not a package", "junk.deb"))
        self.assertIn("damaged", reason(b"!<arch>\n" + b"x" * 200, "trunc.deb"))
        self.assertIn("ends in .deb", xd.deb_info("/etc/hostname")["reason"])
        other = "arm64" if xd.deb_info(self.build("n.deb"))["native"] != "arm64" else "amd64"
        r = xd.deb_info(self.build("wrong-arch.deb", arch=other))
        self.assertFalse(r["ok"])
        self.assertIn("for " + other, r["reason"])

    # --- install / upgrade / reinstall / downgrade
    def test_install_actions_follow_the_installed_version(self):
        orig = xd.installed_version
        try:
            for installed, want in (("", "install"), ("1.0-1", "upgrade"), ("1.2.3-1", "reinstall"), ("9.0-1", "downgrade")):
                xd.installed_version = lambda pkg, v=installed: v
                self.assertEqual(xd.deb_info(self.build("act.deb"))["action"], want, installed)
        finally:
            xd.installed_version = orig

    # --- the install commands
    def run_install(self, results, **kw):
        calls = []

        class R:
            def __init__(self, rc, out=""):
                self.returncode, self.stdout, self.stderr = rc, out, ""
        queue = list(results)
        now_installed, lists = kw.pop("now_installed", True), kw.pop("lists", True)
        orig_run, orig_inst, orig_lists = xd.subprocess.run, xd.installed_pkgs, xd.apt_lists_present
        xd.subprocess.run = lambda cmd, **k: (calls.append(cmd), R(*queue.pop(0)) if queue else R(0))[1]
        xd.installed_pkgs = lambda names: set(names) if now_installed else set()
        xd.apt_lists_present = lambda: lists
        try:
            return xd.install_deb("/home/u/Downloads/x.deb", {"package": "hello-test"}, **kw), calls
        finally:
            xd.subprocess.run, xd.installed_pkgs, xd.apt_lists_present = orig_run, orig_inst, orig_lists

    def test_install_uses_apt_with_dependencies_and_no_sandbox_trouble(self):
        (ok, log), calls = self.run_install([(0, "done")])
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        c = calls[0]
        self.assertEqual(c[:4], ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive"])
        self.assertIn("/usr/bin/apt-get", c)
        self.assertIn("install", c)
        self.assertIn("APT::Sandbox::User=root", c)                                   # a .deb in the home folder installs without _apt permission errors
        self.assertEqual(c[-2:], ["--", "/home/u/Downloads/x.deb"])
        self.assertNotIn("--allow-downgrades", c)

    def test_package_lists_are_refreshed_first_on_a_fresh_system(self):
        (ok, _), calls = self.run_install([(0, ""), (0, "")], lists=False)
        self.assertEqual(calls[0][-1], "update")
        self.assertIn("install", calls[1])

    def test_falls_back_to_dpkg_then_repairs_dependencies(self):
        (ok, log), calls = self.run_install([(100, "E: failed"), (1, "dependency problems"), (0, "fixed")])
        self.assertTrue(ok)
        self.assertEqual([c[-1] if c[-1] != "x.deb" else "" for c in calls][1:], ["/home/u/Downloads/x.deb", "-y"])
        self.assertIn("/usr/bin/dpkg", calls[1])
        self.assertEqual(calls[2][-3:], ["install", "-f", "-y"])

    def test_failure_is_reported_when_the_package_did_not_end_up_installed(self):
        (ok, _), _ = self.run_install([(100, ""), (1, ""), (100, "")], now_installed=False)
        self.assertFalse(ok)

    def test_downgrade_only_when_asked(self):
        (_, _), calls = self.run_install([(0, "")], downgrade=True)
        self.assertIn("--allow-downgrades", calls[0])

    def test_apt_problem_picks_the_useful_line(self):
        self.assertIn("Unable to locate package", xd.apt_problem("Reading...\nE: Unable to locate package foo\nbye"))
        self.assertEqual(xd.apt_problem(""), "")

    def test_folders_searched_include_usb_drives_and_documents(self):
        saved = os.environ.pop("XSHELL_DEBDIRS")
        try:
            dirs = xd.deb_dirs()
        finally:
            os.environ["XSHELL_DEBDIRS"] = saved
        for tail in ("Downloads", "Desktop", "Documents"):
            self.assertTrue(any(d.endswith("/" + tail) for d in dirs), tail)

    def test_ui_shows_the_reason_and_has_a_typed_path_box(self):
        ui = open(os.path.join(BIN, "xshell-ui")).read()
        self.assertIn('i.get("reason")', ui)
        self.assertNotIn("That is not a valid .deb file.", ui)                     # the vague message is gone
        self.assertIn("/path/to/file.deb", ui)
        self.assertIn("Check this file", ui)
        for verb in ("upgrade", "reinstall", "downgrade"):
            self.assertIn(f'"{verb}"', ui)


class UsageHistory(unittest.TestCase):
    def setUp(self):
        reset()
        xd._didx = (time.time(), {"fx.desktop": {"name": "Firefox", "cands": {"firefox-esr", "fx"}},
                                  "foot.desktop": {"name": "Terminal", "cands": {"foot"}}})
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})

    def tearDown(self):
        xd._didx = (0.0, {})

    def test_report_totals_merge_names_and_ignore_tiny_usage(self):
        xd.record_usage("firefox-esr", 600)
        xd.record_usage("Firefox-ESR", 300)
        xd.record_usage("foot", 120)
        xd.record_usage("weirdapp", 59)
        rep = xd.usage_report()
        self.assertEqual(len(rep["days"]), 7)
        today = rep["days"][-1]
        self.assertEqual(today["total_min"], 17)
        self.assertEqual(today["top"], [{"name": "Firefox", "min": 15}, {"name": "Terminal", "min": 2}])   # under a minute is not listed

    def test_junk_is_not_recorded(self):
        for app, sec in (("", 5), (None, 5), ("x", 0), ("x", -3), (5, 5)):
            xd.record_usage(app, sec)
        self.assertEqual(xd._hist_buf, {})

    def test_written_at_most_once_a_minute_unless_forced(self):
        xd.record_usage("foot", 100)
        xd._hist_at[0] = time.time()
        xd.flush_usage()
        self.assertTrue(xd._hist_buf)                       # too soon: still waiting in memory
        xd.flush_usage(force=True)
        self.assertEqual(xd._hist_buf, {})
        self.assertEqual(list(xd.jload(ENV["XSHELL_HIST"], {})["days"].values())[0]["foot"], 100)

    def test_keeps_thirty_days(self):
        old = {f"2000-01-{d:02d}": {"foot": 60} for d in range(1, 29)}
        old.update({f"2000-02-{d:02d}": {"foot": 60} for d in range(1, 16)})
        xd.jsave(ENV["XSHELL_HIST"], {"days": old})
        xd.record_usage("foot", 60)
        xd.flush_usage(force=True)
        self.assertEqual(len(xd.jload(ENV["XSHELL_HIST"], {})["days"]), 30)

    def test_earlier_days_are_reported(self):
        now = time.time()
        yday = time.strftime("%Y-%m-%d", time.localtime(now - 86400))
        xd.jsave(ENV["XSHELL_HIST"], {"days": {yday: {"foot": 3600}}})
        rep = xd.usage_report(now=now)
        self.assertEqual((rep["days"][-2]["total_min"], rep["days"][-1]["total_min"]), (60, 0))

    def test_tracking_is_always_on_for_kids_and_opt_in_for_work(self):
        self.assertTrue(xd.usage_tracking_on("edu"))
        self.assertFalse(xd.usage_tracking_on("work"))
        self.assertFalse(xd.usage_tracking_on())                       # the account is in Work Mode
        self.assertTrue(xd.set_prefs({"usage_tracking": True}))
        self.assertTrue(xd.usage_tracking_on("work"))
        self.assertFalse(xd.set_prefs({"usage_tracking": "yes"}))

    def test_included_in_the_limits_panel_state(self):
        st = xd.applimits_state("work")
        self.assertEqual(len(st["usage"]["days"]), 7)
        self.assertIn("tracking_pref", st)


class Calendar(unittest.TestCase):
    BASE = time.mktime((2030, 6, 10, 9, 0, 0, 0, 0, -1))      # 10 June 2030, 09:00

    def setUp(self):
        reset()

    def texts(self):
        return [i["text"] for i in xd.notifications_since(0)["items"]]

    def test_validation(self):
        for args in (("", "2030-06-10", "10:00"), (None, "2030-06-10", "10:00"), ("x", "2030-02-30", "10:00"), ("x", "10/06/2030", "10:00"),
                     ("x", "2030-06-10", "24:00"), ("x", "2030-06-10", "9:00"), ("x", None, "10:00"), ("x", "2030-06-10", None)):
            self.assertIsNone(xd.add_event(*args), args)
        self.assertEqual(xd.add_event("  Dentist  ", "2030-06-10", "10:00"), 1)
        self.assertEqual(xd.add_event("Gym", "2030-06-11", "07:00", remind=99999), 2)
        self.assertEqual(xd.clean_events(xd.jload(ENV["XSHELL_EVENTS"], {})["items"])[1]["remind"], 1440)

    def test_agenda_window_is_today_to_thirty_days(self):
        xd.add_event("yesterday", "2030-06-09", "12:00")
        xd.add_event("earlier today", "2030-06-10", "08:00")
        xd.add_event("tomorrow", "2030-06-11", "15:00")
        xd.add_event("far away", "2030-08-01", "15:00")
        self.assertEqual([e["title"] for e in xd.list_events(now=self.BASE)], ["earlier today", "tomorrow"])
        self.assertEqual([e["title"] for e in xd.list_events(days=90, now=self.BASE)][-1], "far away")

    def test_toast_before_and_at_the_start_and_never_twice(self):
        xd.add_event("Dentist", "2030-06-10", "10:00", remind=15)
        self.assertEqual(xd.due_events(self.BASE + 40 * 60), [])                                  # 09:40 is too early
        self.assertEqual(xd.due_events(self.BASE + 46 * 60), ["📅 Dentist at 10:00 (in 14 min)"])
        self.assertEqual(xd.due_events(self.BASE + 50 * 60), [])
        self.assertEqual(xd.due_events(self.BASE + 60 * 60 + 30), ["📅 Now: Dentist"])
        self.assertEqual(xd.due_events(self.BASE + 61 * 60), [])
        self.assertEqual(self.texts(), ["📅 Dentist at 10:00 (in 14 min)", "📅 Now: Dentist"])

    def test_no_reminder_when_remind_is_zero(self):
        xd.add_event("Quiet", "2030-06-10", "10:00", remind=0)
        self.assertEqual(xd.due_events(self.BASE + 55 * 60), [])
        self.assertEqual(xd.due_events(self.BASE + 60 * 60 + 5), ["📅 Now: Quiet"])

    def test_events_long_past_are_silent_and_dropped_after_a_week(self):
        xd.add_event("missed", "2030-06-10", "06:00", remind=15)
        self.assertEqual(xd.due_events(self.BASE), [])                                           # three hours ago: no pointless toast
        self.assertEqual(len(xd.clean_events(xd.jload(ENV["XSHELL_EVENTS"], {})["items"])), 1)
        xd.due_events(self.BASE + 8 * 86400)
        self.assertEqual(xd.jload(ENV["XSHELL_EVENTS"], {})["items"], [])

    def test_delete(self):
        a, b = xd.add_event("a", "2030-06-10", "10:00"), xd.add_event("b", "2030-06-10", "11:00")
        xd.delete_event(a)
        self.assertEqual([e["title"] for e in xd.list_events(now=self.BASE)], ["b"])
        self.assertEqual(xd.add_event("c", "2030-06-10", "12:00"), b + 1)


class Clipboard(unittest.TestCase):
    def setUp(self):
        reset()

    def test_history_rules(self):
        self.assertTrue(xd.clip_add("hello\n"))
        self.assertTrue(xd.clip_add("world"))
        self.assertTrue(xd.clip_add("hello"))                                    # a repeat moves to the front, no duplicate
        self.assertEqual(xd.clip_items(), ["hello", "world"])
        for bad in ("", "   \n", "x" * 2001, None, 5, b"bytes"):
            self.assertFalse(xd.clip_add(bad), bad)
        for i in range(40):
            xd.clip_add(f"item {i}")
        self.assertEqual(len(xd.clip_items()), 30)
        self.assertEqual(xd.clip_items()[0], "item 39")

    def test_history_file_is_private(self):
        xd.clip_add("secret-ish")
        self.assertEqual(os.stat(ENV["XSHELL_CLIP"]).st_mode & 0o777, 0o600)

    def fake(self, types, text, text_rc=0, types_rc=0):
        class R:
            def __init__(self, rc, out):
                self.returncode, self.stdout, self.stderr = rc, out, ""
        return lambda cmd, **k: R(types_rc, types) if "--list-types" in cmd else R(text_rc, text)

    def poll(self, last, **kw):
        orig = xd.subprocess.run
        xd.subprocess.run = self.fake(**kw)
        try:
            return xd.clip_poll_once(last)
        finally:
            xd.subprocess.run = orig

    def test_poll_records_new_text_once(self):
        self.assertEqual(self.poll(None, types="text/plain\ntext/plain;charset=utf-8\n", text="copied text".encode()), "copied text")
        self.assertEqual(xd.clip_items(), ["copied text"])
        self.assertEqual(self.poll("copied text", types="text/plain\n", text=b"copied text"), "copied text")
        self.assertEqual(xd.clip_items(), ["copied text"])

    def test_password_manager_copies_and_images_are_never_recorded(self):
        self.poll(None, types="text/plain\nx-kde-passwordManagerHint\n", text=b"hunter2")
        self.poll(None, types="image/png\n", text=b"\x89PNG")
        self.poll(None, types="text/plain\n", text=b"", text_rc=1)
        self.assertEqual(xd.clip_items(), [])

    def test_a_copied_generated_password_stays_out_of_the_history(self):
        orig = xd.subprocess.run
        xd.subprocess.run = lambda cmd, **k: type("R", (), {"returncode": 0, "stdout": b"", "stderr": b""})()
        try:
            self.assertTrue(xd.clip_copy("Pa55w0rd!xyz", remember=False))
        finally:
            xd.subprocess.run = orig
        self.assertEqual(self.poll(None, types="text/plain\n", text=b"Pa55w0rd!xyz"), "Pa55w0rd!xyz")
        self.assertEqual(xd.clip_items(), [])

    def test_copy_validation(self):
        for bad in ("", None, 5, "x" * 2001):
            self.assertFalse(xd.clip_copy(bad), bad)

    def test_snippets_are_cleaned(self):
        out = xd.clean_snippets([{"title": "  Sig ", "text": "Best,\nSam"}, {"text": "no title here"}, {"title": "empty", "text": "  "}, "x", {"text": 5}] + [{"text": "t"}] * 60)
        self.assertEqual(out[0], {"title": "Sig", "text": "Best,\nSam"})
        self.assertEqual(out[1]["title"], "no title here")
        self.assertEqual(len(out), 50)


class Converter(unittest.TestCase):
    def test_conversions(self):
        for q, want in (("10 km in miles", "6.21371 mi"), ("12 inches in cm", "30.48 cm"), ("1 lb to oz", "16 oz"), ("0.5 l in ml", "500 ml"),
                        ("2 hours in min", "120 min"), ("5 km/h in mph", "3.10686 mph"), ("1 gib in mib", "1024 mib"), ("1 gb to mb", "1000 mb"),
                        ("1 acre in m2", "4046.86 m2"), ("10 KM IN MI", "6.21371 mi"), ("3 cups to ml", "709.765 ml"), ("-5 c to f", "23 °F")):
            self.assertEqual(xd.convert_units(q), want, q)

    def test_temperature(self):
        self.assertEqual(xd.convert_units("100 f to c"), "37.7778 °C")
        self.assertEqual(xd.convert_units("0 c in k"), "273.15 K")
        self.assertEqual(xd.convert_units("-40 c in f"), "-40 °F")
        self.assertEqual(xd.convert_units("300 kelvin to celsius"), "26.85 °C")

    def test_refuses_nonsense(self):
        for bad in ("5 km in kg", "5 foo in bar", "hello", "10 km", "in km", "", None, 5, "1e5 m in km", "5 c in m", "1 m in", "ten km in mi"):
            self.assertIsNone(xd.convert_units(bad), bad)
        self.assertIsNone(xd.convert_units("9" * 400 + " m in km"))           # overflows to infinity

    def test_password_generator(self):
        import string
        for n in (8, 16, 64):
            pw = xd.gen_password(n)
            self.assertEqual(len(pw), n)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw) and any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw) and any(c in "!@#$%^&*-_=+" for c in pw))
        self.assertEqual((len(xd.gen_password(3)), len(xd.gen_password(500)), len(xd.gen_password("x")), len(xd.gen_password(None))), (8, 64, 16, 16))
        self.assertEqual(len({xd.gen_password(16) for _ in range(30)}), 30)


class BackupRestore(unittest.TestCase):
    def setUp(self):
        reset()
        shutil.rmtree(ENV["XSHELL_BACKUPDIR"], ignore_errors=True)
        self.files = {"todos": ENV["XSHELL_TODOS"], "reminders": ENV["XSHELL_REMIND"], "events": ENV["XSHELL_EVENTS"], "snippets": ENV["XSHELL_SNIPPETS"],
                      "focus": ENV["XSHELL_FOCUS"], "prefs": ENV["XSHELL_PREFS"]}
        for k, p in self.files.items():
            if os.path.exists(p):
                os.remove(p)
        for f in os.listdir(os.path.dirname(ENV["XSHELL_PREFS"])):
            if f.startswith("wallpaper-"):
                os.remove(os.path.join(os.path.dirname(ENV["XSHELL_PREFS"]), f))

    def seed(self):
        xd.jsave(self.files["todos"], {"items": [{"text": "keep me", "done": False}]})
        xd.jsave(self.files["prefs"], {"theme": "light"})
        open(ENV["XSHELL_NOTES"], "w").write("my notes")
        wp = os.path.join(os.path.dirname(ENV["XSHELL_PREFS"]), "wallpaper-1700000000.jpg")
        open(wp, "wb").write(b"\xff\xd8jpeg")
        return wp

    def test_round_trip(self):
        wp = self.seed()
        path, n = xd.make_backup()
        self.assertEqual(n, 4)
        self.assertIn(path, [b["path"] for b in xd.list_backups()])
        xd.jsave(self.files["todos"], {"items": []})
        open(ENV["XSHELL_NOTES"], "w").write("changed")
        os.remove(wp)
        self.assertEqual(xd.restore_backup(path), 4)
        self.assertEqual(xd.jload(self.files["todos"], {})["items"][0]["text"], "keep me")
        self.assertEqual(open(ENV["XSHELL_NOTES"]).read(), "my notes")
        self.assertTrue(os.path.exists(wp))

    def test_never_contains_passwords_pins_or_limits(self):
        self.seed()
        for p in (ENV["XSHELL_ACC"], ENV["XSHELL_LIMITPIN"], ENV["XSHELL_APPLIMITS"], ENV["XSHELL_EDUCFG"], ENV["XSHELL_APPUSE"]):
            xd.jsave(p, {"secret": "do-not-back-up"})
        path, _ = xd.make_backup()
        with tarfile.open(path) as t:
            names = t.getnames()
        self.assertTrue(all(xd.BACKUP_MEMBER.match(n) for n in names), names)
        self.assertFalse(any(k in n for n in names for k in ("account", "limitpin", "applimits", "edu", "appusage")))

    def test_nothing_to_back_up(self):
        if os.path.exists(ENV["XSHELL_NOTES"]):
            os.remove(ENV["XSHELL_NOTES"])
        self.assertIsNone(xd.make_backup())

    def test_restore_only_accepts_listed_backups_and_survives_junk(self):
        self.assertIsNone(xd.restore_backup("/etc/passwd"))
        self.assertIsNone(xd.restore_backup(None))
        os.makedirs(ENV["XSHELL_BACKUPDIR"], exist_ok=True)
        bad = os.path.join(ENV["XSHELL_BACKUPDIR"], "EDUDB8OS-backup-20300101-000000.tar.gz")
        open(bad, "wb").write(b"not a tarball")
        self.assertIsNone(xd.restore_backup(bad))

    def test_hostile_archive_cannot_write_outside_or_overwrite_with_junk(self):
        self.seed()
        os.makedirs(ENV["XSHELL_BACKUPDIR"], exist_ok=True)
        evil = os.path.join(ENV["XSHELL_BACKUPDIR"], "EDUDB8OS-backup-20300102-000000.tar.gz")
        outside = os.path.join(TMP, "outside-evidence")
        with tarfile.open(evil, "w:gz") as t:
            def add(name, data, typ=tarfile.REGTYPE, link=""):
                ti = tarfile.TarInfo(name)
                ti.size, ti.type, ti.linkname = (len(data) if typ == tarfile.REGTYPE else 0), typ, link
                t.addfile(ti, io.BytesIO(data) if typ == tarfile.REGTYPE else None)
            add("../outside-evidence", b"pwned")
            add("xshell-config/../../outside-evidence", b"pwned")
            add("/etc/passwd", b"pwned")
            add("notes.txt", b"", tarfile.SYMTYPE, "/etc/passwd")                      # a link pretending to be the notes file
            add("xshell-config/todos.json", b"{ this is not json")                      # broken JSON must not replace good data
            add("xshell-config/account.json", b"{}")                                    # not on the list
            add("xshell-config/focus.json", b'{"work": 30}')                            # the one legitimate member
        self.assertEqual(xd.restore_backup(evil), 1)
        self.assertFalse(os.path.exists(outside))
        self.assertEqual(xd.jload(self.files["todos"], {})["items"][0]["text"], "keep me")
        self.assertEqual(xd.jload(self.files["focus"], {}), {"work": 30})
        self.assertEqual(open(ENV["XSHELL_NOTES"]).read(), "my notes")


class SystemInfo(unittest.TestCase):
    def setUp(self):
        reset()
        for root in (os.path.dirname(ENV["XSHELL_TRASH"]), os.path.dirname(ENV["XSHELL_THUMBS"])):
            shutil.rmtree(root, ignore_errors=True)

    def test_meminfo_parser(self):
        mi = xd.parse_meminfo("MemTotal:        4096000 kB\nMemAvailable:    1024000 kB\nHugePages_Total:       0\nbroken line\n")
        self.assertEqual((mi["MemTotal"], mi["MemAvailable"], mi["HugePages_Total"]), (4096000, 1024000, 0))

    def test_sysinfo_shape(self):
        i = xd.sysinfo()
        for k in ("mem_total_mb", "mem_free_mb", "disk", "home", "load", "cpus", "uptime_min", "kernel", "release", "version", "live"):
            self.assertIn(k, i)
        self.assertGreater(i["disk"]["total_gb"], 0)
        self.assertEqual(len(i["load"]), 3)
        self.assertEqual(i["release"], "Beta 7.2")
        self.assertEqual(i["version"], 72)

    def test_cleanup_empties_only_the_trash_and_thumbnail_folders(self):
        for base, sub in ((ENV["XSHELL_TRASH"], "files"), (ENV["XSHELL_THUMBS"], "large")):
            os.makedirs(os.path.join(base, sub), exist_ok=True)
            open(os.path.join(base, sub, "junk.bin"), "wb").write(b"x" * 2 * 2**20)
            open(os.path.join(base, "top.bin"), "wb").write(b"x" * 2**20)
        sizes = xd.cleanup_sizes()
        self.assertEqual((sizes["trash"], sizes["thumbs"]), (3.0, 3.0))
        self.assertTrue(xd.do_cleanup("trash"))
        self.assertTrue(xd.do_cleanup("thumbs"))
        self.assertEqual((xd.cleanup_sizes()["trash"], xd.cleanup_sizes()["thumbs"]), (0.0, 0.0))
        self.assertTrue(os.path.isdir(ENV["XSHELL_TRASH"]))                              # the folder itself stays

    def test_cleanup_refuses_other_folders_and_links(self):
        other = os.path.join(TMP, "trashroot2", "Documents")
        os.makedirs(other, exist_ok=True)
        open(os.path.join(other, "important.txt"), "w").write("keep")
        self.assertFalse(xd._empty_dir(other, "Trash"))
        self.assertFalse(xd._empty_dir("/", "Trash"))
        self.assertFalse(xd._empty_dir(TMP + "/does-not-exist/Trash", "Trash"))
        link = os.path.join(TMP, "trashroot2", "Trash")
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(other, link)
        self.assertFalse(xd._empty_dir(link, "Trash"))
        self.assertTrue(os.path.exists(os.path.join(other, "important.txt")))
        self.assertFalse(xd.do_cleanup("home"))
        self.assertFalse(xd.do_cleanup("../etc"))

    def test_package_cache_uses_apt_clean(self):
        calls = []
        orig = xd.subprocess.run
        xd.subprocess.run = lambda cmd, **k: (calls.append(cmd), type("R", (), {"returncode": 0})())[1]
        try:
            self.assertTrue(xd.do_cleanup("apt"))
        finally:
            xd.subprocess.run = orig
        self.assertEqual(calls[0], ["sudo", "-n", "apt-get", "clean"])


class TempSites(unittest.TestCase):
    NOW = 1_900_000_000.0

    def setUp(self):
        reset()
        self.allow = os.path.join(TMP, "root", "etc", "xfceproxy", "extra-allow")

    def allowed(self):
        with open(self.allow) as f:
            return f.read().split()

    def test_grant_allows_the_site_and_it_expires(self):
        xd.parent_action("add", "khanacademy.org")
        self.assertTrue(xd.grant_site("WWW.Wikipedia.org", 30, now=self.NOW))
        self.assertEqual(self.allowed(), ["khanacademy.org", "wikipedia.org"])
        self.assertFalse(xd.prune_temp_sites(self.NOW + 60))                           # still within the 30 minutes
        self.assertTrue(xd.prune_temp_sites(self.NOW + 31 * 60))
        self.assertEqual(self.allowed(), ["khanacademy.org"])                         # the parent's own list is untouched

    def test_extending_keeps_the_later_time_and_minutes_are_clamped(self):
        xd.grant_site("example.org", 60, now=self.NOW)
        xd.grant_site("example.org", 5, now=self.NOW)
        self.assertEqual(xd.temp_sites(xd.jload(ENV["XSHELL_EDUCFG"], {}), self.NOW + 1)["example.org"], self.NOW + 3600)
        xd.grant_site("big.example.org", 99999, now=self.NOW)
        self.assertEqual(xd.temp_sites(xd.jload(ENV["XSHELL_EDUCFG"], {}), self.NOW + 1)["big.example.org"], self.NOW + 480 * 60)
        xd.grant_site("tiny.example.org", 1, now=self.NOW)
        self.assertEqual(xd.temp_sites(xd.jload(ENV["XSHELL_EDUCFG"], {}), self.NOW + 1)["tiny.example.org"], self.NOW + 5 * 60)

    def test_bad_input(self):
        for site in ("", "localhost", "a b.com", "http://x.com", "x.com/path", None, 5):
            self.assertFalse(xd.grant_site(site, 30, now=self.NOW), site)
        self.assertFalse(xd.grant_site("ok.example.org", "x", now=self.NOW))

    def test_at_most_twenty(self):
        for i in range(25):
            xd.grant_site(f"site{i}.example.org", 30 + i, now=self.NOW)
        self.assertEqual(len(xd.jload(ENV["XSHELL_EDUCFG"], {})["temp_sites"]), 20)

    def test_listed_in_the_parent_view_and_announced(self):
        xd.grant_site("example.org", 30)
        st = xd.parent_state()
        self.assertEqual([t["host"] for t in st["temp_sites"]], ["example.org"])
        self.assertTrue(re.match(r"^\d\d:\d\d$", st["temp_sites"][0]["until"]))
        self.assertIn("example.org is allowed until", xd.notifications_since(0)["items"][-1]["text"])


class ReleaseLabel(unittest.TestCase):
    def test_version_is_a_whole_number_so_older_updaters_still_understand_it(self):
        raw = open(os.path.join(ENV["XSHELL_WEB"], "VERSION")).read().strip()
        self.assertRegex(raw, r"^[0-9]+$")
        self.assertGreater(int(raw), 7)                        # newer than Beta 7, so Beta 7 installs are offered it
        self.assertEqual(xd.local_ver(), int(raw))

    def test_release_label(self):
        self.assertEqual(xd.release_label(), "Beta 7.2")
        self.assertEqual(xd.target("usr/share/xshell/RELEASE"), ("/usr/share/xshell/RELEASE", 0o644))

    def test_package_lists_and_catalog_include_wl_clipboard(self):
        root = os.path.join(BIN, "..", "..", "..", "..")                      # live-build/config
        self.assertIn("wl-clipboard", open(os.path.join(root, "package-lists", "productivity.list.chroot")).read().split())
        self.assertIn("wl-clipboard", open(os.path.join(ENV["XSHELL_WEB"], "packages.txt")).read().split())
        self.assertIn("wl-clipboard", xd.catalog_names())


class SpotlightConvertAndPassword(Spotlight):
    def test_convert_detection(self):
        f = self.ns["looks_like_convert"]
        for yes in ("10 km in miles", "100 f to c", "5 km/h in mph", "2.5 kg as lb", "1 acre in m2", "-5 c to f", ".5 l in ml", "12 INCHES TO CM"):
            self.assertTrue(f(yes), yes)
        for no in ("firefox", "10 km", "km in miles", "12*8", "go to settings", "5 apples", "10 in", ""):
            self.assertFalse(f(no), no)

    def test_converted_answer_comes_first_and_pending_is_left_out(self):
        r = self.res("10 km in miles", calc={"10 km in miles": "6.21371 mi"})
        self.assertEqual((r[0]["kind"], r[0]["label"], r[0]["result"]), ("convert", "10 km in miles = 6.21371 mi", "6.21371 mi"))
        self.assertNotIn("convert", [x["kind"] for x in self.res("10 km in miles")])
        self.assertNotIn("convert", [x["kind"] for x in self.res("10 km in kg", calc={"10 km in kg": None})])

    def test_a_sum_that_is_also_a_conversion_is_treated_as_a_conversion(self):
        r = self.res("5 km/h in mph", calc={"5 km/h in mph": "3.10686 mph"})
        self.assertEqual([x["kind"] for x in r if x["kind"] in ("calc", "convert")], ["convert"])

    def test_password_requests(self):
        n = self.ns["password_length"]
        self.assertEqual((n("pass"), n("password"), n("pw"), n("PASS 20"), n("password 12")), (16, 16, 16, 20, 12))
        self.assertEqual((n("pass 3"), n("pass 99")), (8, 64))                 # clamped like the daemon does
        for no in ("passport", "pass word", "pass 20 chars", "passwords", "firefox", "pass x"):
            self.assertIsNone(n(no), no)

    def test_password_row(self):
        r = self.res("pass 12", calc={"pass 12": "aB3$xY9!kLm2"})
        self.assertEqual((r[0]["kind"], r[0]["result"]), ("password", "aB3$xY9!kLm2"))
        self.assertIn("Enter copies it", r[0]["label"])
        self.assertNotIn("password", [x["kind"] for x in self.res("pass 12")])        # nothing shown until the daemon has made one


class UiHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ast
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()
        tree = ast.parse(cls.src)
        nodes = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in ("shorten", "text_bar", "fmt_min"))
                 or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("SHORTCUTS", "TRICKS"))]
        cls.ns = {}
        exec(compile(ast.Module(nodes, []), "helpers", "exec"), cls.ns)

    def test_shorten(self):
        f = self.ns["shorten"]
        self.assertEqual(f("short"), "short")
        self.assertEqual(f("line one\nline two"), "line one ⏎ line two")
        self.assertEqual(len(f("x" * 200)), 70)
        self.assertTrue(f("x" * 200).endswith("…"))
        self.assertEqual(f("abcdef", 4), "abc…")

    def test_text_bar(self):
        f = self.ns["text_bar"]
        self.assertEqual(f(0.25, 8), "██░░░░░░")
        self.assertEqual((f(0, 4), f(1, 4), f(-5, 4), f(9, 4)), ("░░░░", "████", "░░░░", "████"))
        self.assertEqual(len(f(0.5)), 20)

    def test_fmt_min(self):
        f = self.ns["fmt_min"]
        self.assertEqual((f(0), f(45), f(60), f(125), f(600)), ("0m", "45m", "1h 00m", "2h 05m", "10h 00m"))

    def test_shortcut_sheet_lists_the_real_shortcuts(self):
        keys = {k: d for k, d in self.ns["SHORTCUTS"]}
        for k in ("Ctrl + Alt", "Action + Space", "Action + Home", "Action + F", "Ctrl + S", "Esc"):
            self.assertIn(k, keys)
        self.assertIn("Save", keys["Ctrl + S"])
        # every trick listed really is understood by the code
        trick = dict(self.ns["TRICKS"])
        self.assertEqual(xd.convert_units("10 km in miles"), "6.21371 mi")
        self.assertIn("10 km in miles", trick)
        self.assertNotIn("Super", self.src.split("SHORTCUTS = ")[1].split("def spotlight_results")[0])


class NewScreensWiring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()

    def test_every_new_panel_is_built_registered_and_openable(self):
        for name in ("calendar", "clipboard", "system", "shortcuts"):
            self.assertIn(f'self.build_{name}()', self.src, name)
            self.assertIn(f'self.pst.add_named(', self.src)
            self.assertIn(f'"{name}"', self.src.split("def build_parent")[0], name)       # tile and panel lists
        for name in ("calendar", "clipboard", "system"):
            self.assertIn(f"def on_{name}(self)", self.src, name)                          # open_panel calls on_<panel>
        tiles = self.src[self.src.index('SPECIAL = {'):self.src.index("def api(")] if 'SPECIAL = {' in self.src else self.src
        for glyph in ("📅", "📋", "🖥", "⌨"):
            self.assertIn(glyph, tiles)

    def test_clipboard_tile_is_work_mode_only(self):
        self.assertIn('([] if edu else ["clipboard", "notes", "shot"])', self.src)

    def test_usage_tab_in_both_panels_and_tracking_toggle_for_work(self):
        self.assertIn('(self.ptab_usage(r["applimits"]), "Usage")', self.src)
        self.assertIn('self.ptab_usage(r, work=True)', self.src)
        self.assertIn("usage_tracking=w.get_active()", self.src)

    def test_unblock_website_section_is_kids_mode_only(self):
        self.assertIn('api("/api/unblock", pin=pin, site=site, minutes=n)', self.src)
        self.assertIn("self.mt_site_box.hide()", self.src)

    def test_backup_restore_needs_two_clicks(self):
        self.assertIn("Click again to restore", self.src)
        self.assertIn('api("/api/backup/restore", path=path)', self.src)
        self.assertIn('api("/api/backup/create")', self.src)

    def test_release_label_is_shown(self):
        self.assertIn("EDUDB8OS {self.upd['release']}", self.src)
        self.assertIn("EDUDB8OS {r['release']}", self.src)

    def test_the_new_ui_calls_only_endpoints_the_daemon_has(self):
        import re
        dm = open(os.path.join(BIN, "xshelld")).read()
        used = set(re.findall(r'api\("(/api/[a-z/]+)"', self.src))
        have = set()
        for line in dm.splitlines():                                      # both `p == "/api/x"` and `p in ("/api/x", "/api/y")`
            if re.search(r'\bp (==|in)\s', line):
                have |= set(re.findall(r'"(/api/[a-z/]+)"', line))
        self.assertEqual(sorted(used - have), [], "the UI calls endpoints the daemon does not serve")


class Habits(unittest.TestCase):
    NOW = time.mktime((2030, 6, 10, 12, 0, 0, 0, 0, -1))        # Mon 10 June 2030

    def setUp(self):
        reset()

    def day(self, back=0):
        return time.strftime("%Y-%m-%d", time.localtime(self.NOW - back * 86400))

    def test_add_delete_and_limits(self):
        self.assertIsNone(xd.add_habit("   "))
        self.assertIsNone(xd.add_habit(None))
        a = xd.add_habit("  Read 20 minutes  ")
        b = xd.add_habit("x" * 100)
        self.assertEqual((a, b), (1, 2))
        self.assertEqual(len(xd.clean_habits(xd.jload(ENV["XSHELL_HABITS"], {})["items"])[1]["name"]), 60)
        xd.delete_habit(a)
        self.assertEqual([h["id"] for h in xd.clean_habits(xd.jload(ENV["XSHELL_HABITS"], {})["items"])], [2])
        for i in range(40):
            xd.add_habit(f"h{i}")
        self.assertEqual(len(xd.clean_habits(xd.jload(ENV["XSHELL_HABITS"], {})["items"])), 30)

    def test_tick_today_untick_and_fix_yesterday_only(self):
        h = xd.add_habit("Stretch")
        self.assertTrue(xd.toggle_habit(h, now=self.NOW))
        self.assertTrue(xd.habits_view(self.NOW)[0]["done_today"])
        self.assertFalse(xd.toggle_habit(h, now=self.NOW))                                  # a second tick removes it
        self.assertTrue(xd.toggle_habit(h, day=self.day(1), now=self.NOW))                  # yesterday may be fixed
        self.assertIsNone(xd.toggle_habit(h, day=self.day(2), now=self.NOW))                # but history cannot be rewritten
        self.assertIsNone(xd.toggle_habit(h, day=self.day(-1), now=self.NOW))               # nor the future
        self.assertIsNone(xd.toggle_habit(999, now=self.NOW))
        self.assertIsNone(xd.toggle_habit("x", now=self.NOW))

    def test_streaks(self):
        today = self.day()
        self.assertEqual(xd.habit_streaks([], today), (0, 0))
        run = [self.day(i) for i in (4, 3, 2, 1, 0)]                                         # five days ending today
        self.assertEqual(xd.habit_streaks(run, today), (5, 5))
        self.assertEqual(xd.habit_streaks(run[:-1], today), (4, 4))                          # today not ticked yet: the streak is still alive
        self.assertEqual(xd.habit_streaks([self.day(i) for i in (6, 5, 4, 3)], today), (0, 4))   # broken two days ago: current 0, best 4
        gap = [self.day(i) for i in (10, 9, 8, 7, 6, 3, 2, 1)]
        self.assertEqual(xd.habit_streaks(gap, today), (3, 5))

    def test_view_has_the_last_seven_days(self):
        h = xd.add_habit("Walk")
        xd.toggle_habit(h, now=self.NOW)
        xd.toggle_habit(h, day=self.day(1), now=self.NOW)
        v = xd.habits_view(self.NOW)[0]
        self.assertEqual(v["week"], [False] * 5 + [True, True])
        self.assertEqual((v["streak"], v["best"], v["total"]), (2, 2, 2))

    def test_garbage_in_the_file_is_ignored(self):
        xd.jsave(ENV["XSHELL_HABITS"], {"items": [{"id": 1, "name": "Ok", "done": ["2030-06-10", "2030-06-10", "not-a-date", "2030-13-45", 5, None]},
                                                  {"name": ""}, "x", {"id": 2, "name": "No done list"}]})
        items = xd.clean_habits(xd.jload(ENV["XSHELL_HABITS"], {})["items"])
        self.assertEqual([h["name"] for h in items], ["Ok", "No done list"])
        self.assertEqual(items[0]["done"], ["2030-06-10"])


class FocusHistoryAndRewards(unittest.TestCase):
    def setUp(self):
        reset()
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})

    def finish_session(self, t=7_000_000.0):
        xd.focus_action("start", {"work": 25, "brk": 5}, now=t)
        xd.focus_tick(t + 25 * 60 + 1)

    def test_sessions_are_counted_per_day_for_the_week_chart(self):
        t = time.time()
        xd.record_focus_session(25, t)
        xd.record_focus_session(30, t)
        xd.record_focus_session(25, t - 86400)
        week = xd.focus_week(t)
        self.assertEqual(len(week), 7)
        self.assertEqual((week[-1]["sessions"], week[-1]["min"]), (2, 55))
        self.assertEqual((week[-2]["sessions"], week[-2]["min"]), (1, 25))
        self.assertEqual(week[0]["sessions"], 0)

    def test_history_keeps_sixty_days(self):
        xd.jsave(ENV["XSHELL_FHIST"], {"days": {f"2000-{m:02d}-{d:02d}": {"sessions": 1, "min": 25} for m in range(1, 6) for d in range(1, 29)}})
        xd.record_focus_session(25)
        self.assertEqual(len(xd.jload(ENV["XSHELL_FHIST"], {})["days"]), 60)

    def test_finishing_a_session_records_it(self):
        self.finish_session(7_000_000.0)
        self.assertEqual(xd.focus_week(7_000_000.0 + 25 * 60 + 1)[-1]["sessions"], 1)              # recorded on the day it finished

    def test_reward_adds_firefox_minutes_and_a_toast(self):
        xd.parent_action("reward", 10)
        before = xd.edu_limit()
        self.finish_session()
        self.assertEqual(xd.edu_limit(), before + 10)
        self.assertIn("+10 minutes of Firefox time earned", xd.notifications_since(0)["items"][-1]["text"])
        v = xd.focus_view()
        self.assertEqual((v["reward_min"], v["reward_today"]), (10, 10))

    def test_reward_stops_at_sixty_minutes_a_day(self):
        xd.parent_action("reward", 30)
        before = xd.edu_limit()
        for i in range(4):
            self.finish_session(7_000_000.0 + i * 5000)
        self.assertEqual(xd.edu_limit(), before + 60)
        self.assertEqual(xd.earn_reward(), 0)

    def test_no_reward_when_off_or_in_work_mode(self):
        before = xd.edu_limit()
        self.finish_session()
        self.assertEqual(xd.edu_limit(), before)                                       # reward is off by default
        xd.parent_action("reward", 15)
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        self.finish_session(8_000_000.0)
        self.assertEqual(xd.edu_limit(), before)

    def test_reward_setting_is_clamped_and_in_the_parent_view(self):
        xd.parent_action("reward", 999)
        self.assertEqual(xd.parent_state()["reward_min"], 30)
        xd.parent_action("reward", -5)
        self.assertEqual(xd.parent_state()["reward_min"], 0)

    def test_reward_clears_the_time_is_up_toast_flag(self):
        xd.save_usage({"date": time.strftime("%Y-%m-%d"), "sec": 99999, "told": True})
        xd.parent_action("reward", 10)
        xd.earn_reward()
        self.assertNotIn("told", xd.usage())


class InfoAnswers(unittest.TestCase):
    TODAY = datetime_date = None

    @classmethod
    def setUpClass(cls):
        import datetime
        cls.dt = datetime
        cls.today = datetime.date(2030, 6, 10)
        cls.utc = datetime.datetime(2030, 6, 10, 12, 0, tzinfo=datetime.timezone.utc)

    def a(self, q):
        return xd.info_answer(q, today=self.today, utc=self.utc)

    def fmt(self, y, m, d):
        return self.dt.date(y, m, d).strftime("%a %d %b %Y")

    def test_days_until_and_since(self):
        self.assertEqual(self.a("days until 2030-06-20"), f"10 days (until {self.fmt(2030, 6, 20)})")
        self.assertEqual(self.a("days to 2030-06-11"), f"1 day (until {self.fmt(2030, 6, 11)})")
        self.assertEqual(self.a("days until 2030-06-10"), "Today!")
        self.assertEqual(self.a("days until 2030-06-01"), f"9 days ago ({self.fmt(2030, 6, 1)})")
        self.assertEqual(self.a("days since 2030-05-31"), f"10 days ({self.fmt(2030, 5, 31)} to today)")
        self.assertIsNone(self.a("days since 2030-07-01"))                                  # that is in the future

    def test_dates_from_now_and_ago(self):
        self.assertEqual(self.a("in 3 days"), self.fmt(2030, 6, 13))
        self.assertEqual(self.a("3 days from now"), self.fmt(2030, 6, 13))
        self.assertEqual(self.a("in 2 weeks"), self.fmt(2030, 6, 24))
        self.assertEqual(self.a("2 weeks ago"), self.fmt(2030, 5, 27))
        self.assertEqual(self.a("1 day ago"), self.fmt(2030, 6, 9))
        self.assertIsNone(self.a("3 days"))                                                  # needs "in" or "from now"

    def test_weekday_of_a_date(self):
        self.assertEqual(self.a("weekday of 2030-01-01"), "Tuesday 01 January 2030")
        self.assertEqual(self.a("what day is 2030-12-25"), "Wednesday 25 December 2030")

    def test_world_time(self):
        self.assertEqual(self.a("time in tokyo"), "Tokyo: Mon 21:00 (UTC+9)")
        self.assertEqual(self.a("time in new york"), "New York: Mon 08:00 (UTC-4)")
        self.assertEqual(self.a("time in kolkata"), "Kolkata: Mon 17:30 (UTC+5:30)")
        self.assertEqual(self.a("time in london"), "London: Mon 13:00 (UTC+1)")
        self.assertEqual(self.a("TIME   IN   Tokyo"), "Tokyo: Mon 21:00 (UTC+9)")
        self.assertTrue(self.a("time in asia/tokyo").endswith("Mon 21:00 (UTC+9)"))

    def test_nonsense_is_refused(self):
        for bad in ("time in atlantis", "time in ", "time in 12", "days until 2030-02-30", "days until tomorrow", "hello", "", None, 5,
                    "weekday of 2030-13-01", "in 999999 days", "time in ../../etc/passwd", "time in " + "a" * 80):
            self.assertIsNone(self.a(bad), bad)


class FindEverything(unittest.TestCase):
    def setUp(self):
        reset()
        self.home = ENV["XSHELL_FINDROOT"]
        shutil.rmtree(self.home, ignore_errors=True)
        os.makedirs(os.path.join(self.home, "Documents", "School"), exist_ok=True)
        os.makedirs(os.path.join(self.home, ".hidden"), exist_ok=True)
        os.makedirs(os.path.join(self.home, "a", "b", "c", "d", "e"), exist_ok=True)

    def touch(self, rel, age=0):
        p = os.path.join(self.home, rel)
        open(p, "w").write("x")
        if age:
            os.utime(p, (time.time() - age, time.time() - age))
        return p

    def seed(self):
        xd.jsave(ENV["XSHELL_TODOS"], {"items": [{"text": "Buy milk", "done": False}, {"text": "Call dentist", "done": False}]})
        xd.add_reminder("Pick up milk", minutes=30)
        xd.add_event("Dentist visit", time.strftime("%Y-%m-%d"), "23:59")
        xd.add_habit("Drink milk")
        xd.jsave(ENV["XSHELL_SNIPPETS"], {"items": [{"title": "Order", "text": "two cartons of milk"}]})
        open(ENV["XSHELL_NOTES"], "w").write("shopping list\nmilk and eggs\nbread\n")

    def test_finds_across_your_own_data_in_work_mode(self):
        self.seed()
        r = xd.find_everything("milk")
        kinds = [(x["kind"], x["panel"]) for x in r]
        for want in (("To-Do", "todo"), ("Reminder", "remind"), ("Habit", "habits"), ("Snippet", "clipboard"), ("Note", "notes")):
            self.assertIn(want, kinds)
        self.assertEqual([x["text"] for x in xd.find_everything("dentist")], ["Call dentist", "Dentist visit"])

    def test_every_word_must_match_and_case_is_ignored(self):
        self.seed()
        self.assertEqual([x["text"] for x in xd.find_everything("BUY MILK")], ["Buy milk"])
        self.assertEqual(xd.find_everything("milk zebra"), [])
        self.assertEqual(xd.find_everything("x"), [])
        self.assertEqual(xd.find_everything(""), [])
        self.assertEqual(xd.find_everything(None), [])

    def test_kids_mode_never_searches_notes_snippets_or_files(self):
        self.seed()
        self.touch("Documents/milk-diary.txt")
        kinds = {x["kind"] for x in xd.find_everything("milk", edu=True)}
        self.assertEqual(kinds, {"To-Do", "Reminder", "Habit"})

    def test_file_search_rules(self):
        self.touch("Documents/School/essay-final.docx", age=500)
        self.touch("Documents/essay-draft.docx", age=10)
        self.touch(".hidden/essay-secret.txt")
        self.touch(".essay-dotfile")
        self.touch("a/b/c/d/e/essay-too-deep.txt")
        os.symlink(os.path.join(self.home, "Documents", "essay-draft.docx"), os.path.join(self.home, "essay-link.docx"))
        got = xd.find_files(["essay"])
        self.assertEqual([f["text"] for f in got], ["essay-draft.docx", "essay-final.docx"])        # newest first; hidden, links and too-deep skipped
        self.assertEqual(got[0]["where"], "Documents")
        self.assertEqual(xd.find_files(["essay", "final"])[0]["text"], "essay-final.docx")

    def test_results_are_capped(self):
        for i in range(30):
            self.touch(f"Documents/report{i}.txt")
        self.assertEqual(len(xd.find_files(["report"])), 5)
        self.assertEqual(len(xd.find_everything("report")), 5)

    def test_open_only_ordinary_files_inside_the_home_folder(self):
        calls = []
        orig = xd.spawn
        xd.spawn = lambda cmd: (calls.append(cmd), True)[1]
        try:
            ok = self.touch("Documents/notes.txt")
            self.assertTrue(xd.open_path(ok))
            self.assertEqual(calls[-1], ["xdg-open", os.path.realpath(ok)])
            outside = os.path.join(TMP, "outside-file.txt")
            open(outside, "w").write("x")
            os.symlink(outside, os.path.join(self.home, "sneaky.txt"))
            for bad in (outside, "/etc/passwd", os.path.join(self.home, "Documents"), os.path.join(self.home, "sneaky.txt"), "relative.txt",
                        os.path.join(self.home, "Documents", "missing.txt"), os.path.join(self.home, "..", "outside-file.txt"), None, 5, ""):
                self.assertFalse(xd.open_path(bad), bad)
            self.assertEqual(len(calls), 1)
        finally:
            xd.spawn = orig


class DoNotDisturb(unittest.TestCase):
    def setUp(self):
        reset()

    def test_quiet_only_in_work_mode_and_only_when_on(self):
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        xd.notify("loud")
        xd.set_prefs({"dnd": True})
        xd.notify("hushed")
        items = xd.notifications_since(0)["items"]
        self.assertEqual([bool(i.get("quiet")) for i in items], [False, True])
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        xd.notify("kids always see this")
        self.assertFalse(xd.notifications_since(0)["items"][-1].get("quiet"))             # a limit warning is never hidden from a child

    def test_history_is_newest_first_and_includes_hushed_messages(self):
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        xd.set_prefs({"dnd": True})
        xd.notify("one")
        xd.notify("two")
        h = xd.notify_history()
        self.assertEqual([x["text"] for x in h], ["two", "one"])
        self.assertTrue(all(x["quiet"] and re.match(r"^\d\d:\d\d$", x["time"]) for x in h))

    def test_clear_keeps_numbering(self):
        xd.notify("a")
        xd.notify("b")
        xd.clear_notifications()
        self.assertEqual(xd.notify_history(), [])
        xd.notify("c")
        self.assertEqual(xd.notifications_since(0)["items"][0]["id"], 3)

    def test_the_window_bar_skips_hushed_messages(self):
        f = load("xshell-winbar").new_notifications
        data = {"seq": 3, "items": [{"id": 1, "text": "shown"}, {"id": 2, "text": "hushed", "quiet": True}, {"id": 3, "text": "shown too"}]}
        self.assertEqual(f(data, 0), (["shown", "shown too"], 3))


class ScreenAndKeyboard(unittest.TestCase):
    SAMPLE = "! model\n  pc105  Generic 105-key\n\n! layout\n  us              English (US)\n  gb              English (UK)\n  fr              French\n  de              German\n  bad!code        Nope\n\n! variant\n  intl    us: English (intl)\n\n! option\n  grp   Switching\n"

    def setUp(self):
        reset()
        open(ENV["XSHELL_XKB"], "w").write(self.SAMPLE)

    def capture(self):
        calls, orig = [], xd.run
        xd.run = lambda cmd, timeout=15: (calls.append(cmd), None)[1]
        return calls, orig

    def test_parse_layouts_reads_only_the_layout_section(self):
        self.assertEqual(xd.parse_layouts(self.SAMPLE), [("us", "English (US)"), ("gb", "English (UK)"), ("fr", "French"), ("de", "German")])
        self.assertEqual(xd.parse_layouts(""), [])

    def test_list_layouts_falls_back_when_the_file_is_missing(self):
        os.remove(ENV["XSHELL_XKB"])
        self.assertIn(("us", "English (US)"), xd.list_layouts())
        self.assertGreaterEqual(len(xd.list_layouts()), 5)

    def test_the_real_system_list_parses_if_present(self):
        real = "/usr/share/X11/xkb/rules/base.lst"
        if os.path.exists(real):
            codes = dict(xd.parse_layouts(open(real, encoding="utf-8", errors="replace").read()))
            self.assertIn("us", codes)
            self.assertGreater(len(codes), 30)

    def test_scale_values(self):
        calls, orig = self.capture()
        try:
            for good in (1, 1.0, 1.25, 1.5, 1.75, 2, 2.0):
                self.assertTrue(xd.set_scale(good), good)
            self.assertEqual(calls[2], ["swaymsg", "output", "*", "scale", "1.25"])
            self.assertEqual(calls[-1], ["swaymsg", "output", "*", "scale", "2"])
            n = len(calls)
            for bad in (0, 0.5, 3, "fast", None, True, [], -1):
                self.assertFalse(xd.set_scale(bad), bad)
            self.assertEqual(len(calls), n)                                              # nothing was sent to sway for a bad value
        finally:
            xd.run = orig
        self.assertEqual(xd.jload(ENV["XSHELL_PREFS"], {})["scale"], 2.0)

    def test_layout_must_be_a_real_one(self):
        calls, orig = self.capture()
        try:
            self.assertTrue(xd.set_layout("fr"))
            self.assertEqual(calls[-1], ["swaymsg", "input", "type:keyboard", "xkb_layout", "fr"])
            n = len(calls)
            for bad in ("zz", "fr; exec rm -rf /", "", None, 5, "bad!code"):
                self.assertFalse(xd.set_layout(bad), bad)
            self.assertEqual(len(calls), n)
        finally:
            xd.run = orig
        self.assertEqual(xd.jload(ENV["XSHELL_PREFS"], {})["layout"], "fr")

    def test_prefs_validation(self):
        for good in ({"scale": 1.5}, {"layout": "gb"}, {"dnd": True}):
            self.assertTrue(xd.set_prefs(good), good)
        for bad in ({"scale": 2.5}, {"scale": "2"}, {"layout": "UK"}, {"layout": "a b"}, {"layout": "x"}, {"dnd": "yes"}):
            self.assertFalse(xd.set_prefs(bad), bad)

    def test_saved_choices_are_re_applied_at_startup(self):
        xd.set_prefs({"scale": 1.5, "layout": "de"})
        calls, orig = self.capture()
        try:
            xd.apply_display_prefs()
        finally:
            xd.run = orig
        self.assertEqual(calls, [["swaymsg", "output", "*", "scale", "1.5"], ["swaymsg", "input", "type:keyboard", "xkb_layout", "de"]])

    def test_nothing_is_sent_when_nothing_was_saved(self):
        calls, orig = self.capture()
        try:
            xd.apply_display_prefs()
        finally:
            xd.run = orig
        self.assertEqual(calls, [])


class SpotlightInfoAndFind(Spotlight):
    def test_info_detection(self):
        f = self.ns["looks_like_info"]
        for yes in ("days until 2026-12-25", "days since 2020-01-01", "in 10 days", "3 weeks from now", "2 weeks ago", "weekday of 2030-01-01",
                    "what day is 2030-12-25", "time in tokyo", "TIME IN New York", "time at asia/tokyo", "  days   until  2026-12-25 "):
            self.assertTrue(f(yes), yes)
        for no in ("3 days", "days until tomorrow", "time", "time in", "firefox", "days", "10 days to weeks", "timer 5", "in 10 lbs"):
            self.assertFalse(f(no), no)

    def test_find_query(self):
        f = self.ns["find_query"]
        self.assertEqual((f("find milk"), f("FIND   two words"), f("find   x  y ")), ("milk", "two words", "x  y"))
        for no in ("find", "find x", "finder", "findmilk", "fin milk", "", "refind milk"):
            self.assertIsNone(f(no), no)

    def test_info_row(self):
        r = self.res("time in tokyo", calc={"time in tokyo": "Tokyo: Mon 21:00 (UTC+9)"})
        self.assertEqual((r[0]["kind"], r[0]["label"]), ("info", "time in tokyo = Tokyo: Mon 21:00 (UTC+9)"))
        self.assertNotIn("info", [x["kind"] for x in self.res("time in tokyo")])

    def test_found_rows(self):
        items = [{"kind": "To-Do", "text": "Buy milk", "panel": "todo"}, {"kind": "File", "text": "milk-diary.txt", "path": "/home/u/Documents/milk-diary.txt", "where": "Documents"},
                 {"kind": "File", "text": "milk.txt", "path": "/home/u/milk.txt", "where": "."}]
        r = self.res("find milk", calc={"find milk": items})
        found = [x for x in r if x["kind"] == "found"]
        self.assertEqual([x["label"] for x in found], ["To-Do: Buy milk", "File: milk-diary.txt   (Documents)", "File: milk.txt"])
        self.assertEqual(self.res("find milk", calc={"find milk": []})[0]["kind"] != "found", True)
        self.assertNotIn("found", [x["kind"] for x in self.res("find milk")])                    # nothing shown until the daemon answered


class NewScreens72(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ast
        cls.src = open(os.path.join(BIN, "xshell-ui")).read()
        cls.tree = ast.parse(cls.src)

    def test_no_method_is_defined_twice(self):
        import ast
        shell = next(n for n in self.tree.body if isinstance(n, ast.ClassDef) and n.name == "Shell")
        names = [n.name for n in shell.body if isinstance(n, ast.FunctionDef)]
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])

    def test_new_panels_are_built_and_openable(self):
        for name in ("habits", "notifs"):
            self.assertIn(f"self.build_{name}()", self.src)
            self.assertIn(f'self.pst.add_named(b, "{name}")', self.src)
            self.assertIn(f'"{name}"', self.src.split("def build_parent")[0])
        self.assertIn("def on_habits(self)", self.src)
        self.assertIn("def on_notifs(self)", self.src)
        for glyph in ("🔥", "🔔"):
            self.assertIn(glyph, self.src)

    def test_toasts_skip_hushed_messages_but_the_history_shows_them(self):
        self.assertIn('if not i.get("quiet")', self.src)
        self.assertIn("(hidden)", self.src)
        self.assertIn("api/prefs/set\", dnd=w.get_active()", self.src.replace("'", '"').replace('("/api/prefs/set", dnd', '"api/prefs/set", dnd').replace("api(\"/api/prefs/set\", dnd", "api/prefs/set\", dnd"))

    def test_do_not_disturb_checkbox_is_work_mode_only(self):
        self.assertIn('self.dnd_chk.set_visible(bool(r.get("work")))', self.src)

    def test_settings_has_screen_size_and_keyboard(self):
        for text in ("Screen size", '"100%"', '"200%"', "Keyboard layout", "/api/display/scale", "/api/keyboard/set", "/api/shell/restart"):
            self.assertIn(text, self.src)
        self.assertIn("bg(lambda: api(\"/api/keyboard\"), self.kb_fill)", self.src)

    def test_parent_can_set_the_reward_and_the_focus_page_shows_it(self):
        self.assertIn('self.pcall("reward", rw.get_value_as_int(), self.parent_after)', self.src)
        self.assertIn("Earn time with focus", self.src)
        self.assertIn("This week", self.src)
        self.assertIn("r['reward_min']", self.src)

    def test_scale_choices_match_the_daemon(self):
        import re
        ui = [float(x) / 100 for x in re.findall(r'"(\d+)%"\)', self.src)]
        self.assertEqual(ui, list(xd.SCALES))


class WinBar(unittest.TestCase):
    """The pure logic of xshell-winbar, fed a sway-shaped tree."""

    def tree(self, closed=()):
        def view(i, pid, app, name, focused=False):
            return {"id": i, "pid": pid, "app_id": app, "name": name, "focused": focused, "nodes": [], "floating_nodes": [], "type": "floating_con" if i in (12, 14) else "con"}
        ws2 = {"type": "workspace", "name": "2", "nodes": [view(11, 111, "firefox-esr", "Scratch", True)], "floating_nodes": [view(14, 114, "foot", "term")]}
        scratch = {"type": "workspace", "name": "__i3_scratch", "nodes": [], "floating_nodes": [view(12, 112, "pcmanfm", "Files")]}
        ws1 = {"type": "workspace", "name": "1", "nodes": [view(10, 100, "xshell", "EDUDB8OS")], "floating_nodes": []}
        out = {"nodes": [{"nodes": [ws1, ws2]}, {"nodes": [scratch]}]}
        return out

    def parse(self, tree):
        return wb.parse_windows(tree, shell_check=lambda pid: pid == 100)

    def test_lists_apps_skips_shell_and_marks_minimized(self):
        w = {x["id"]: x for x in self.parse(self.tree())}
        self.assertEqual(set(w), {11, 12, 14})
        self.assertTrue(w[12]["hidden"])
        self.assertFalse(w[11]["hidden"])
        self.assertTrue(w[11]["focused"])

    def test_target_follows_focus_then_last_used(self):
        wins = self.parse(self.tree())
        self.assertEqual(wb.pick_target(wins, None), 11)
        for x in wins:
            x["focused"] = False          # the bar itself has focus now
        self.assertEqual(wb.pick_target(wins, 14), 14)
        self.assertEqual(wb.pick_target(wins, 12), 11)    # 12 is minimized, so fall back to a visible app
        self.assertIsNone(wb.pick_target([], 11))

    def test_closing_last_visible_app_returns_to_desktop(self):
        wins = self.parse(self.tree())
        self.assertFalse(wb.should_go_home(wins))
        only_min = [x for x in wins if x["hidden"]]
        self.assertTrue(wb.should_go_home(only_min))      # only a minimized app remains
        self.assertTrue(wb.should_go_home([]))

    def test_floating_flag_and_size_button_label(self):
        w = {x["id"]: x for x in self.parse(self.tree())}
        self.assertFalse(w[11]["floating"])
        self.assertTrue(w[14]["floating"])
        self.assertEqual(wb.size_label(w[11]), "❐ Smaller")
        self.assertEqual(wb.size_label(w[14]), "▣ Bigger")
        self.assertEqual(wb.size_label(None), "❐ Smaller")

    def test_label(self):
        w = {"name": "foot", "title": "x" * 40, "hidden": True}
        self.assertEqual(len(wb.label_for(w)), 24)
        self.assertTrue(wb.label_for(w).startswith("– "))


class Api(unittest.TestCase):
    """Drive the real HTTP handler the way xshell-ui does."""

    @classmethod
    def setUpClass(cls):
        reset()
        if os.path.exists(ENV["XSHELL_ACC"]):
            os.remove(ENV["XSHELL_ACC"])
        cls.srv = xd.ThreadingHTTPServer(("127.0.0.1", xd.PORT), xd.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def post(self, endpoint, /, **body):          # positional-only, so a body field can be called anything (url, path, ...)
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", endpoint, json.dumps(body), {"X-Token": xd.TOKEN, "Origin": f"http://127.0.0.1:{xd.PORT}", "Content-Type": "application/json"})
        return json.loads(c.getresponse().read())

    def test_shutdown_is_graceful_and_kill_stays_separate(self):
        import inspect
        src = inspect.getsource(xd.shutdown)
        self.assertIn('"poweroff"]', src)
        self.assertNotIn("--force", src)                     # a normal shutdown, not the forced one
        self.assertIn("--force", inspect.getsource(xd.kill))
        self.assertEqual(self.post("/api/shutdown"), {"ok": True})   # XSHELL_DRY is set, so nothing really happens
        self.assertEqual(self.post("/api/kill"), {"ok": True})

    def test_beta72_endpoints_over_http(self):
        reset()
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        # habits
        self.assertTrue(self.post("/api/habits/add", name="Read 20 minutes")["ok"])
        self.assertFalse(self.post("/api/habits/add", name="  ")["ok"])
        h = self.post("/api/habits")["items"]
        self.assertEqual((h[0]["name"], h[0]["done_today"], h[0]["streak"]), ("Read 20 minutes", False, 0))
        self.assertTrue(self.post("/api/habits/toggle", id=h[0]["id"])["ok"])
        h = self.post("/api/habits")["items"]
        self.assertEqual((h[0]["done_today"], h[0]["streak"]), (True, 1))
        self.assertFalse(self.post("/api/habits/toggle", id=999)["ok"])
        self.post("/api/habits/delete", id=h[0]["id"])
        self.assertEqual(self.post("/api/habits")["items"], [])
        # info answers and find
        self.assertTrue(self.post("/api/info", expr="days until 2099-01-01")["ok"])
        self.assertTrue(self.post("/api/info", expr="time in tokyo")["result"].startswith("Tokyo: "))
        self.assertFalse(self.post("/api/info", expr="time in atlantis")["ok"])
        xd.jsave(ENV["XSHELL_TODOS"], {"items": [{"text": "Buy milk", "done": False}]})
        self.assertEqual([i["text"] for i in self.post("/api/find", q="milk")["items"]], ["Buy milk"])
        self.assertEqual(self.post("/api/find", q="x")["items"], [])
        # opening files stays inside the home folder
        self.assertFalse(self.post("/api/open", path="/etc/passwd")["ok"])
        # notification history and Do Not Disturb
        xd.set_prefs({"dnd": True})
        xd.notify("quiet one")
        hist = self.post("/api/notify/history")
        self.assertEqual((hist["items"][0]["text"], hist["items"][0]["quiet"], hist["dnd"], hist["work"]), ("quiet one", True, True, True))
        self.post("/api/notify/clear")
        self.assertEqual(self.post("/api/notify/history")["items"], [])
        # screen size and keyboard
        self.assertTrue(self.post("/api/display/scale", scale=1.5)["ok"])
        self.assertFalse(self.post("/api/display/scale", scale=9)["ok"])
        kb = self.post("/api/keyboard")
        self.assertEqual((kb["current"], kb["scale"]), ("us", 1.5))
        self.assertIn("us", [x["code"] for x in kb["layouts"]])
        self.assertTrue(self.post("/api/keyboard/set", layout="us")["ok"])
        self.assertFalse(self.post("/api/keyboard/set", layout="zz")["ok"])
        self.assertTrue(self.post("/api/shell/restart")["ok"])                         # XSHELL_DRY keeps the tests from killing anything

    def test_kids_mode_over_http_for_find_and_open(self):
        reset()
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        os.makedirs(ENV["XSHELL_FINDROOT"], exist_ok=True)
        f = os.path.join(ENV["XSHELL_FINDROOT"], "milk-diary.txt")
        open(f, "w").write("x")
        xd.jsave(ENV["XSHELL_TODOS"], {"items": [{"text": "Buy milk", "done": False}]})
        self.assertEqual([i["kind"] for i in self.post("/api/find", q="milk")["items"]], ["To-Do"])     # no files for kids
        self.assertFalse(self.post("/api/open", path=f)["ok"])

    def test_moretime_flow_over_http(self):
        reset()
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        opts = self.post("/api/moretime/options")
        self.assertFalse(opts["pin_set"])
        self.assertEqual([t["id"] for t in opts["targets"]][:1], ["firefox"])
        r = self.post("/api/moretime", pin="482915", target="firefox", minutes=15)
        self.assertFalse(r["ok"])
        self.assertIn("No Limit PIN", r["msg"])                                             # nothing can be added until a PIN exists
        xd.set_limit_pin("482915")
        before = self.post("/api/edu")["limit"]
        bad = self.post("/api/moretime", pin="000000", target="firefox", minutes=15)
        self.assertEqual((bad["ok"], bad["msg"]), (False, "Wrong PIN."))
        self.assertEqual(self.post("/api/edu")["limit"], before)                            # a wrong PIN changes nothing
        good = self.post("/api/moretime", pin="482915", target="firefox", minutes=15)
        self.assertTrue(good["ok"])
        self.assertEqual(self.post("/api/edu")["limit"], before + 15)
        self.assertFalse(self.post("/api/moretime", pin="482915", target="nope.desktop", minutes=15)["ok"])
        for _ in range(5):
            self.post("/api/moretime", pin="111111", target="firefox", minutes=15)
        locked = self.post("/api/moretime", pin="482915", target="firefox", minutes=15)
        self.assertEqual((locked["ok"], locked["locked"]), (False, True))
        xd._pinfail.update(n=0, until=0.0)

    def test_new_tools_over_http_in_work_mode(self):
        reset()
        shutil.rmtree(ENV["XSHELL_BACKUPDIR"], ignore_errors=True)
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        self.assertEqual(self.post("/api/convert", expr="10 km in miles"), {"ok": True, "result": "6.21371 mi"})
        self.assertFalse(self.post("/api/convert", expr="5 km in kg")["ok"])
        self.assertEqual((len(self.post("/api/genpass", length=20)["result"]), len(self.post("/api/genpass", length=3)["result"])), (20, 8))
        # calendar
        today = time.strftime("%Y-%m-%d")
        self.assertTrue(self.post("/api/events/add", title="Dentist", date=today, time="23:59", remind=15)["ok"])
        self.assertFalse(self.post("/api/events/add", title="x", date="nope", time="10:00")["ok"])
        ev = self.post("/api/events")["items"]
        self.assertEqual([e["title"] for e in ev], ["Dentist"])
        self.post("/api/events/delete", id=ev[0]["id"])
        self.assertEqual(self.post("/api/events")["items"], [])
        # snippets and clipboard
        self.assertTrue(self.post("/api/snippets/save", items=[{"title": "Sig", "text": "Best, Sam"}, {"text": ""}])["ok"])
        self.assertEqual(self.post("/api/snippets")["items"], [{"title": "Sig", "text": "Best, Sam"}])
        xd.clip_add("copied once")
        c = self.post("/api/clip")
        self.assertEqual((c["items"], c["kids"]), (["copied once"], False))
        self.assertFalse(self.post("/api/clip/copy", kind="history", index=99)["ok"])
        self.assertFalse(self.post("/api/clip/copy", kind="bogus")["ok"])
        self.post("/api/clip/clear")
        self.assertEqual(self.post("/api/clip")["items"], [])
        # system
        sysinfo = self.post("/api/system")
        self.assertEqual(sysinfo["release"], "Beta 7.2")
        self.assertEqual(set(sysinfo["clean"]), {"trash", "thumbs", "apt"})
        self.assertFalse(self.post("/api/system/clean", what="home")["ok"])
        # backup
        xd.jsave(ENV["XSHELL_TODOS"], {"items": [{"text": "x", "done": False}]})
        made = self.post("/api/backup/create")
        self.assertTrue(made["ok"], made)
        self.assertIn(made["path"], [b["path"] for b in self.post("/api/backup/list")])
        self.assertTrue(self.post("/api/backup/restore", path=made["path"])["ok"])
        self.assertFalse(self.post("/api/backup/restore", path="/etc/passwd")["ok"])

    def test_kids_mode_restrictions_over_http(self):
        reset()
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        xd.clip_add("private thing")
        c = self.post("/api/clip")
        self.assertEqual((c["items"], c["kids"]), ([], True))                         # kids never see clipboard history
        for ep, body in (("/api/backup/create", {}), ("/api/backup/restore", {"path": "x"}), ("/api/system/clean", {"what": "trash"})):
            r = self.post(ep, **body)
            self.assertFalse(r["ok"], ep)
        self.assertEqual(self.post("/api/backup/list"), [])

    def test_unblock_a_website_with_the_pin_over_http(self):
        reset()
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        allow = os.path.join(TMP, "root", "etc", "xfceproxy", "extra-allow")
        r = self.post("/api/unblock", pin="482915", site="wikipedia.org", minutes=30)
        self.assertIn("No Limit PIN", r["msg"])
        xd.set_limit_pin("482915")
        self.assertEqual(self.post("/api/unblock", pin="000000", site="wikipedia.org", minutes=30)["msg"], "Wrong PIN.")
        self.assertFalse(os.path.exists(allow) and "wikipedia.org" in open(allow).read())     # a wrong PIN allows nothing
        good = self.post("/api/unblock", pin="482915", site="wikipedia.org", minutes=30)
        self.assertTrue(good["ok"])
        self.assertIn("wikipedia.org", open(allow).read().split())
        self.assertFalse(self.post("/api/unblock", pin="482915", site="not a site", minutes=30)["ok"])
        for _ in range(5):
            self.post("/api/unblock", pin="111111", site="x.example.org", minutes=30)
        self.assertTrue(self.post("/api/unblock", pin="482915", site="y.example.org", minutes=30)["locked"])
        xd._pinfail.update(n=0, until=0.0)
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})
        self.assertIn("Kids Mode", self.post("/api/unblock", pin="482915", site="z.example.org", minutes=30)["msg"])

    def test_productivity_api(self):
        self.assertEqual(self.post("/api/calc", expr="3*(4+1)"), {"ok": True, "result": "15"})
        self.assertFalse(self.post("/api/calc", expr="__import__('os')")["ok"])
        self.assertTrue(self.post("/api/todos/save", items=[{"text": "Write report", "done": False}])["ok"])
        self.assertEqual(self.post("/api/todos")["items"], [{"text": "Write report", "done": False}])
        self.assertIsInstance(self.post("/api/catalog"), list)
        # never removes anything unless it is a catalog app in Work Mode (here the mode is EDU or empty, and "bash" is not a catalog app)
        self.assertEqual(self.raw("/api/uninstall", pkg="bash"), 400)
        self.assertEqual(self.raw("/api/uninstall", pkg="../../x"), 400)

    def test_deb_api_always_says_why(self):
        for path in ("/etc/passwd", "", "relative.deb", "/nope/missing.deb"):
            r = self.post("/api/deb/info", path=path)
            self.assertEqual(r["ok"], False, path)
            self.assertTrue(r["reason"], path)                           # a reason, never just "not valid"
        self.assertIsInstance(self.post("/api/deb/list"), list)
        self.assertFalse(self.post("/api/deb/install", path="/etc/passwd")["ok"])

    def test_a_real_deb_is_accepted_over_http(self):
        import subprocess
        root = os.path.join(TMP, "httpdeb")
        os.makedirs(root + "/DEBIAN", exist_ok=True)
        open(root + "/DEBIAN/control", "w").write("Package: google-chrome-stable\nVersion: 126.0.1\nArchitecture: amd64\nMaintainer: x <x@e.com>\nDescription: The web browser from Google\n")
        out = os.path.join(ENV["XSHELL_DEBDIRS"], "google-chrome-stable_current_amd64.deb")
        os.makedirs(ENV["XSHELL_DEBDIRS"], exist_ok=True)
        subprocess.run(["dpkg-deb", "--build", root, out], check=True, capture_output=True)
        r = self.post("/api/deb/info", path=out)
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["package"], r["version"], r["arch"]), ("google-chrome-stable", "126.0.1", "amd64"))
        self.assertIn("google-chrome-stable_current_amd64.deb", [x["name"] for x in self.post("/api/deb/list")])

    def raw(self, endpoint, /, **body):
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", endpoint, json.dumps(body), {"X-Token": xd.TOKEN, "Origin": f"http://127.0.0.1:{xd.PORT}", "Content-Type": "application/json"})
        return c.getresponse().status

    def test_flow(self):
        reset()
        if os.path.exists(ENV["XSHELL_ACC"]):                 # this test sets the account up itself, whatever ran before it
            os.remove(ENV["XSHELL_ACC"])
        self.assertTrue(self.post("/api/setup", name="Kid", password="parent-pass", mode="edu")["ok"])
        self.assertFalse(self.post("/api/parent", password="nope", action="get")["ok"])
        r = self.post("/api/parent", password="parent-pass", action="limits", value={"weekday": 20, "weekend": 60})
        self.assertTrue(r["ok"])
        self.assertEqual((r["limit_weekday"], r["limit_weekend"]), (20, 60))
        r = self.post("/api/parent", password="parent-pass", action="hours", value={"enabled": True, "apps": True, "start": "00:00", "end": "00:01"})
        self.assertTrue(r["ok"])
        # bedtime is now (unless the test runs at exactly 00:00): launching must be refused
        if not xd.in_hours(xd.jload(ENV["XSHELL_EDUCFG"], {})):
            self.assertIn("bedtime", self.post("/api/launch", url="https://scratch.mit.edu")["msg"].lower())
            self.assertFalse(self.post("/api/edu")["open"])
        self.assertTrue(self.post("/api/parent", password="parent-pass", action="installs", value=False)["ok"])
        self.assertEqual(self.post("/api/search", q="tux"), [])
        self.assertFalse(self.post("/api/install", pkg="tuxpaint")["ok"])
        for _ in range(5):
            self.post("/api/parent", password="bad", action="get")
        self.assertTrue(self.post("/api/parent", password="parent-pass", action="get")["locked"])

    def test_requires_token(self):
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", "/api/parent", "{}", {"Origin": f"http://127.0.0.1:{xd.PORT}"})
        self.assertEqual(c.getresponse().status, 403)


if __name__ == "__main__":
    unittest.main()
