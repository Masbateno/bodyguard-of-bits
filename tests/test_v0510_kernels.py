"""v0.51.0 — the kernels installed, in bob --manage-config: newest first, the
one running marked; an old one removed through the package manager by the
person's own sudo or doas — never the one running, never before the newest
was booted, and with apt never when its simulation takes another package.

No host is read: /boot, /lib/modules, the release running, dpkg-query,
apt-get and the command run are the test's own."""

from __future__ import annotations

import pytest

from bob import kernels as K
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC

OLD, MID, NEW = "6.1.0-10-amd64", "6.1.0-9-amd64", "6.1.0-11-amd64"


@pytest.fixture(autouse=True)
def host(monkeypatch):
    state = {"boot": {f"vmlinuz-{r}" for r in (OLD, MID, NEW)} | {"config-" + NEW},
             "modules": {OLD, MID, NEW, "5.10.0-1-amd64"}, "running": NEW, "ran": [],
             "simulate": None, "words": ["sudo"]}

    def listdir(path):
        if path == "/boot":
            return sorted(state["boot"])
        if path == "/lib/modules":
            return sorted(state["modules"])
        raise FileNotFoundError(path)
    monkeypatch.setattr(K, "_listdir", listdir)
    monkeypatch.setattr(K, "_exists", lambda path: False)
    monkeypatch.setattr(K, "_running", lambda: state["running"])
    monkeypatch.setattr(K, "manager", lambda: "apt")

    def k_run(argv):
        if argv[:2] == ["dpkg-query", "-S"]:
            rel = argv[2].split("vmlinuz-", 1)[1] if "vmlinuz-" in argv[2] else ""
            return (0, f"linux-image-{rel}: {argv[2]}\n") if rel else (1, "no path found")
        if argv[:2] == ["dpkg-query", "-W"]:
            rel = argv[-1].strip("linux-*").strip("*")
            return 0, f"linux-image-{rel} ii \n"
        if argv[:3] == ["apt-get", "-s", "purge"]:
            got = state["simulate"] or [f"Purg {p} [1]" for p in argv[3:]]
            return 0, "\n".join(got) + "\n"
        raise AssertionError(argv)
    monkeypatch.setattr(K, "_run", k_run)
    monkeypatch.setattr("bob.tui.services.prefix", lambda: state["words"])

    def run_command(stdscr, argv):
        state["ran"].append(argv)
        rel = argv[-1].replace("linux-image-", "")
        state["boot"].discard(f"vmlinuz-{rel}")
        state["modules"].discard(rel)
        return 0, ""
    monkeypatch.setattr("bob.tui.switch.run_command", run_command)
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def test_newest_first_the_running_one_and_the_leftover_folder_said():
    ks = K.installed("apt")
    assert [k.release for k in ks] == [NEW, OLD, MID, "5.10.0-1-amd64"]
    assert ks[0].running and ks[0].newest and ks[0].packages == [f"linux-image-{NEW}"]
    assert not ks[-1].image and ks[-1].packages == []


def test_the_running_kernel_is_never_removed():
    ks = K.installed("apt")
    assert K.refusal(ks[0], ks, "apt") == "running"
    assert K.refusal(ks[1], ks, "apt") == ""


def test_nothing_is_removed_before_the_newest_was_booted(host):
    host["running"] = OLD
    ks = K.installed("apt")
    assert {K.refusal(k, ks, "apt") for k in ks if not k.running} == {"newest_not_booted"}


def test_pacman_and_apk_not_proposed_a_leftover_never():
    ks = K.installed("apt")
    assert K.refusal(ks[1], ks, "pacman") == "one_per_package"
    assert K.refusal(ks[-1], ks, "apt") == "no_package"


def test_the_commands_bob_proposes_and_no_other():
    assert K.is_proposed(["apt-get", "purge", "-y", "linux-image-6.1.0-9-amd64"])
    assert K.is_proposed(["dnf", "remove", "-y", "kernel-core-6.17.1-300.fc44.x86_64"])
    for bad in (["apt-get", "purge", "-y"], ["apt-get", "purge", "-y", "-o", "x"], ["apt-get", "install", "-y", "x"],
                ["rm", "-rf", "/boot"], ["apt-get", "purge", "-y", "a;b"]):
        assert not K.is_proposed(bad)


def test_the_list_marks_the_running_and_says_why_not():
    scr = run("6", "4", ESC, ESC, "q")
    rows = next(f for f in flat(scr) if "The kernels found in /boot" in f)
    assert f"1 {NEW} running · newest" in rows and f"the one running: {NEW}" in rows
    assert "5.10.0-1-amd64 no image (leftover folder)" in rows and "no package owns it" in rows


def test_d_on_the_running_kernel_is_refused():
    scr = run("6", "4", "d", ESC, ESC, "q")
    assert seen(scr, "The kernel running: never removed.")


def test_an_old_kernel_removed_after_the_simulation_and_the_confirmations(host):
    scr = run("6", "4", DOWN, DOWN, "d", "x", "y", ESC, ESC, "q")      # MID, the third row
    assert host["ran"] == [["sudo", "apt-get", "purge", "-y", f"linux-image-{MID}"]]
    assert seen(scr, f"The package manager's simulation (apt-get -s purge) removes: linux-image-{MID}.")
    assert seen(scr, f"✔ {MID} removed.")


def test_a_removal_that_takes_another_package_is_refused(host):
    host["simulate"] = [f"Purg linux-image-{MID} [1]", "Remv linux-image-amd64 [1]"]
    scr = run("6", "4", DOWN, DOWN, "d", ESC, ESC, "q")
    assert host["ran"] == [] and seen(scr, "The removal would take other packages with it: linux-image-amd64 — refused.")


def test_the_last_fallback_is_said(host):
    host["boot"].discard(f"vmlinuz-{OLD}")
    host["modules"].discard(OLD)
    scr = run("6", "4", DOWN, ENTER, ESC, ESC, ESC, "q")
    assert seen(scr, "After it, only the kernel running is left")


def test_without_sudo_nor_doas_nothing_runs(host):
    host["words"] = None
    scr = run("6", "4", DOWN, "d", ESC, ESC, "q")
    assert host["ran"] == [] and seen(scr, "Neither sudo nor doas here")


def test_the_removal_is_written_to_the_admin_journal(host, monkeypatch):
    written = []
    monkeypatch.setattr("bob.journals.record", lambda cat, kind, **kw: written.append((cat, kind, kw)))
    run("6", "4", DOWN, DOWN, "d", "x", "y", ESC, ESC, "q")
    assert written and written[0][:2] == ("noyaux", "kernel_removed")
    assert written[0][2]["release"] == MID and written[0][2]["effect"] == "done" and written[0][2]["rc"] == 0


def test_no_at_the_last_question_runs_nothing(host):
    scr = run("6", "4", DOWN, DOWN, "d", "x", "n", ESC, ESC, "q")
    assert host["ran"] == [] and seen(scr, "Nothing changed.")
