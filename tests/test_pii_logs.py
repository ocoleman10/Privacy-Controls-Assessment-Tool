from scanner.checks.pii_logs import PiiInLogsCheck


def test_flags_pii_suggestive_variable_and_literal_email(sample_target):
    findings = PiiInLogsCheck().run(sample_target)

    assert len(findings) == 2
    assert all(f.affected_asset == "app.py" for f in findings)

    evidence = " ".join(f.evidence for f in findings)
    assert "ssn" in evidence
    assert "Email address" in evidence


def test_ignores_pii_shaped_values_outside_a_log_call(tmp_path):
    fixture = tmp_path / "app.py"
    fixture.write_text('ssn = "123-45-6789"\ncontact = "someone@example.com"\n')

    findings = PiiInLogsCheck().run(tmp_path)
    assert findings == []


def test_skips_markdown_docs(tmp_path):
    (tmp_path / "README.md").write_text('Bad: `logger.info("ssn %s", ssn)`\n')

    assert PiiInLogsCheck().run(tmp_path) == []


def test_module_level_logging_calls_count_as_log_calls(tmp_path):
    (tmp_path / "app.py").write_text('logging.info("user %s", ssn)\n')

    assert len(PiiInLogsCheck().run(tmp_path)) == 1
