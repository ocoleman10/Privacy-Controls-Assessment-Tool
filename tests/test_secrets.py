from scanner.checks.secrets import HardcodedSecretsCheck


def test_flags_hardcoded_secrets_in_app_py(sample_target):
    findings = HardcodedSecretsCheck().run(sample_target)

    # Three lines in the fixture are meant to trigger this check: the fake
    # AWS key and the fake db_password literal in app.py, and the unquoted
    # API_KEY value in .env. A fourth line pulls its value from os.environ
    # and must never appear here.
    assert len(findings) == 3
    assert sorted(f.affected_asset for f in findings) == [".env", "app.py", "app.py"]

    evidence = " ".join(f.evidence for f in findings)
    assert "AWS Access Key ID" in evidence
    assert "credential-shaped name" in evidence


def test_does_not_flag_placeholder_or_env_sourced_values(sample_target, tmp_path):
    fixture = tmp_path / "config.py"
    fixture.write_text(
        "\n".join(
            [
                "password = 'changeme'",
                "api_key = os.environ['API_KEY']",
                "secret = \"\"",
            ]
        )
    )

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert findings == []


def test_flags_unquoted_values_in_config_style_files(tmp_path):
    (tmp_path / ".env").write_text("OPENSKY_CLIENT_SECRET=abc123def\n")
    (tmp_path / "config.yml").write_text("api_key: abc123def\n")

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert sorted(f.affected_asset for f in findings) == [".env", "config.yml"]


def test_unquoted_value_length_boundary(tmp_path):
    # 6 characters is the minimum the quoted form already requires; keep
    # the same boundary for the unquoted form.
    (tmp_path / "five.env").write_text("secret=abc12\n")
    (tmp_path / "six.env").write_text("secret=abc123\n")

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert [f.affected_asset for f in findings] == ["six.env"]


def test_unquoted_empty_and_placeholder_values_stay_quiet(tmp_path):
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "API_KEY=",
                "API_KEY=changeme",
                "API_KEY=${API_KEY}",
            ]
        )
    )
    (tmp_path / "ci.yml").write_text(
        "password: <your-password>\napi_key: ${{ secrets.API_KEY }}\n"
    )

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_unquoted_right_hand_side_in_code_is_an_expression_not_a_secret(tmp_path):
    (tmp_path / "app.py").write_text(
        "password = get_password()\napi_key = settings.API_KEY\n"
    )

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_on_off_words_are_not_secrets(tmp_path):
    # true/false/yes/no are already under the 6-character floor; enabled
    # and disabled are long enough to get past it, so they need the
    # placeholder list.
    (tmp_path / "settings.yml").write_text("auth_token: disabled\nsecret: enabled\n")

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_plain_env_lookups_and_harmless_defaults_stay_quiet(tmp_path):
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                'a = os.getenv("API_KEY")',
                'b = os.getenv("API_KEY", "")',
                'c = os.getenv("API_KEY", "changeme")',
                'd = os.getenv("API_KEY", "abc12")',
                'e = os.getenv("HOST", "localhost")',
                'f = os.getenv("API_KEY", default=None)',
            ]
        )
    )

    assert HardcodedSecretsCheck().run(tmp_path) == []


def test_flags_a_hardcoded_secret_used_as_an_env_lookup_default(tmp_path):
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                'a = os.getenv("API_KEY", "abc123")',
                "b = os.environ.get(\"DB_PASSWORD\", 'real-secret-value')",
                'c = os.getenv("API_KEY", default="abc123def")',
            ]
        )
    )
    (tmp_path / "config.js").write_text('const key = process.env.API_KEY || "abc123def";\n')

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert sorted((f.affected_asset, f.line) for f in findings) == [
        ("config.js", 1),
        ("settings.py", 1),
        ("settings.py", 2),
        ("settings.py", 3),
    ]
    assert all("environment lookup" in f.evidence for f in findings)


def test_provider_key_is_flagged_even_on_an_env_lookup_line(tmp_path):
    (tmp_path / "settings.py").write_text('k = os.getenv("AWS_KEY", "AKIAFAKEEXAMPLE00000")\n')

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert any("AWS Access Key ID" in f.evidence for f in findings)


def test_scans_docs_html_sql_and_every_dockerfile_name(tmp_path):
    quoted = 'API_KEY = "abc123def"\n'
    for name in ["README.md", "page.html", "seed.sql"]:
        (tmp_path / name).write_text(quoted)
    # Dockerfiles are config-style, so the unquoted ENV form counts there.
    # The lowercase one sits in its own folder: Windows filenames are
    # case-insensitive, so "Dockerfile" and "dockerfile" would be one file.
    (tmp_path / "lower").mkdir()
    for name in ["Dockerfile", "lower/dockerfile", "Dockerfile.prod", "api.dockerfile"]:
        (tmp_path / name).write_text("ENV OPENSKY_CLIENT_SECRET=abc123def\n")

    findings = HardcodedSecretsCheck().run(tmp_path)
    assert sorted(f.affected_asset.replace("\\", "/") for f in findings) == sorted(
        ["README.md", "page.html", "seed.sql", "Dockerfile", "lower/dockerfile", "Dockerfile.prod", "api.dockerfile"]
    )


def test_names_that_only_contain_dockerfile_are_not_scanned(tmp_path):
    for name in ["mydockerfile", "Dockerfiles"]:
        (tmp_path / name).write_text("ENV OPENSKY_CLIENT_SECRET=abc123def\n")

    assert HardcodedSecretsCheck().run(tmp_path) == []
