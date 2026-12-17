from scanner.checks.encryption import EncryptionAtRestCheck


def test_flags_disabled_sslmode(sample_target):
    findings = EncryptionAtRestCheck().run(sample_target)

    assert len(findings) == 1
    assert findings[0].affected_asset == "db_config.py"
    assert "sslmode=disable" in findings[0].evidence


def test_does_not_flag_properly_configured_connection(tmp_path):
    fixture = tmp_path / "db_config.py"
    fixture.write_text('DATABASE_URL = "postgresql://user:pw@db:5432/app?sslmode=require"\n')

    findings = EncryptionAtRestCheck().run(tmp_path)
    assert findings == []


def test_runs_on_dockerfiles(tmp_path):
    (tmp_path / "Dockerfile").write_text("ENV DATABASE_URL=postgresql://db:5432/app?sslmode=disable\n")

    findings = EncryptionAtRestCheck().run(tmp_path)
    assert [f.affected_asset for f in findings] == ["Dockerfile"]


def test_skips_markdown_docs(tmp_path):
    # Docs describe settings; they don't configure anything. Secrets are
    # the one check that reads .md, since a pasted key leaks by being there.
    (tmp_path / "README.md").write_text("Never use `sslmode=disable` or `ssl=false`.\n")

    assert EncryptionAtRestCheck().run(tmp_path) == []
