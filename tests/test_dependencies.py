import urllib.request

from scanner.checks.dependencies import UnpinnedDependencyCheck, VulnerableDependencyCheck


def test_flags_unpinned_but_not_pinned_dependency(sample_target):
    findings = UnpinnedDependencyCheck().run(sample_target)

    assert len(findings) == 2
    evidence = {f.evidence for f in findings}
    assert any("requests" in e for e in evidence)
    assert any("flask>=2.0" in e for e in evidence)
    assert not any("pinned-package" in e for e in evidence)


def test_vulnerable_dependency_check_is_offline_by_default(sample_target):
    # offline=True is the default precisely so a plain scan never depends on
    # network access — verify the default, not just an explicit offline=True.
    findings = VulnerableDependencyCheck().run(sample_target)
    assert findings == []


def test_vulnerable_dependency_check_degrades_quietly_on_network_failure(sample_target, monkeypatch):
    def _boom(*args, **kwargs):
        raise OSError("no network available in test")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)

    findings = VulnerableDependencyCheck(offline=False).run(sample_target)
    assert findings == []


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_checks_every_requirements_variant_not_just_the_exact_name(tmp_path):
    # BVA on the filename: the exact name still counts, the common variants
    # (suffix after "requirements", and files inside a requirements/ dir)
    # are now in scope too.
    for name in [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements_test.txt",
        "requirements/base.txt",
    ]:
        _write(tmp_path / name, "unpinned-pkg\n")

    findings = UnpinnedDependencyCheck().run(tmp_path)
    assets = sorted(f.affected_asset.replace("\\", "/") for f in findings)
    assert assets == [
        "requirements-dev.txt",
        "requirements.txt",
        "requirements/base.txt",
        "requirements_test.txt",
    ]


def test_ignores_files_that_only_look_like_requirements(tmp_path):
    # Just outside the boundary: wrong extension, extra suffix, or a
    # different stem that merely contains the word.
    for name in ["requirements.in", "requirements.txt.bak", "myrequirements.txt", "notes.txt"]:
        _write(tmp_path / name, "unpinned-pkg\n")

    assert UnpinnedDependencyCheck().run(tmp_path) == []
