from scanner.checks.secret_logs import SecretInLogsCheck


def _scan(tmp_path, lines, name="app.py"):
    (tmp_path / name).write_text("\n".join(lines) + "\n")
    return SecretInLogsCheck().run(tmp_path)


def test_flags_credential_named_values_interpolated_into_log_calls(tmp_path):
    findings = _scan(
        tmp_path,
        [
            'logger.info(f"token {access_token}")',
            'logger.info("token %s", token)',
            "print(password)",
            'logger.debug("key=%s", api_key)',
            'logging.info("auth: %s", authorization)',
            'log.warning(f"{self.client_secret}")',
        ],
    )
    assert [f.line for f in findings] == [1, 2, 3, 4, 5, 6]
    assert all(f.check_id == "PCAT-SECRET-LOG" for f in findings)


def test_words_inside_the_message_text_are_not_values(tmp_path):
    # The credential word only appears in literal text, not as a variable.
    assert _scan(
        tmp_path,
        [
            'logger.info("token refreshed")',
            'logger.info("password reset for %s", user_id)',
        ],
    ) == []


def test_look_alike_names_stay_quiet(tmp_path):
    # Boundary on the name: the credential word has to END the identifier.
    assert _scan(
        tmp_path,
        [
            'logger.info("used %d", token_count)',
            'logger.info(f"{password_hash}")',
            'logger.info("budget %d", max_tokens)',
        ],
    ) == []


def test_credential_names_outside_a_log_call_stay_quiet(tmp_path):
    assert _scan(tmp_path, ["access_token = fetch_token()", "send(password)"]) == []


def test_skips_markdown_docs(tmp_path):
    assert _scan(tmp_path, ['Bad: `logger.info("%s", access_token)`'], name="README.md") == []
