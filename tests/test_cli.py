from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from iamlint.cli import main
from iamlint.parser import PolicyError, parse_policy

EXAMPLES = Path(__file__).parent.parent / "examples"
ADMIN = '{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}'


def test_risky_examples_fail_and_safe_examples_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLES / "risky")]) == 1
    assert main([str(EXAMPLES / "safe")]) == 0
    assert "No findings." in capsys.readouterr().out


def test_statement_line_numbers() -> None:
    path = EXAMPLES / "risky" / "ci-deploy-policy.json"
    policy = parse_policy(path.read_text(encoding="utf-8"), "p")
    assert [s.line for s in policy.statements] == [4, 10]


@pytest.mark.parametrize(
    "wrapper",
    [
        lambda doc: {"PolicyVersion": {"Document": doc}},
        lambda doc: {"Role": {"AssumeRolePolicyDocument": doc}},
        lambda doc: {"Policy": json.dumps(doc)},
    ],
)
def test_aws_cli_output_is_unwrapped(wrapper) -> None:  # type: ignore[no-untyped-def]
    text = json.dumps(wrapper(json.loads(ADMIN)))
    assert len(parse_policy(text, "p").statements) == 1


@pytest.mark.parametrize("text", ["{", "[]", "{}", '{"Statement": [1]}', '{"Statement": [{}]}'])
def test_invalid_documents_raise(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(text, "p")


def test_unreadable_file_is_an_error_even_with_other_results(tmp_path: Path) -> None:
    (tmp_path / "ok.json").write_text(ADMIN, encoding="utf-8")
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    assert main([str(tmp_path)]) == 2


def test_missing_file_and_empty_directory(tmp_path: Path) -> None:
    assert main([str(tmp_path / "nope.json")]) == 2
    assert main([str(tmp_path)]) == 2


def test_stdin_bom_and_fail_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(ADMIN))
    assert main(["-", "--fail-on", "never"]) == 0
    path = tmp_path / "bom.json"
    path.write_text(ADMIN, encoding="utf-8-sig")
    assert main([str(path), "--fail-on", "critical"]) == 1
    assert main([str(path), "--ignore", "iam001"]) == 0


def test_unknown_ignored_rule_is_rejected() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["x.json", "--ignore", "NOPE"])
    assert exit_info.value.code == 2


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "sarif"])
def test_every_format_renders(fmt: str, tmp_path: Path) -> None:
    out = tmp_path / "report"
    main([str(EXAMPLES / "risky"), "-f", fmt, "-o", str(out)])
    report = out.read_text(encoding="utf-8")
    assert "TRUST002" in report
    if fmt == "sarif":
        run = json.loads(report)["runs"][0]
        declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
        assert {r["ruleId"] for r in run["results"]} == declared


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-rules"]) == 0
    assert "IAM005" in capsys.readouterr().out


@pytest.mark.parametrize(
    "text",
    [
        "[" * 100_000,
        '{"Statement":{"Effect":"Allow","Condition":{"StringEquals":"x"}}}',
        '{"Statement":{"Effect":"Allow","Condition":"x"}}',
        '{"Statement":{"Effect":"Allow","Principal":["x"]}}',
    ],
)
def test_malformed_shapes_exit_with_input_error(text: str, tmp_path: Path) -> None:
    path = tmp_path / "p.json"
    path.write_text(text, encoding="utf-8")
    assert main([str(path)]) == 2


def test_unwritable_output_is_an_error(tmp_path: Path) -> None:
    assert main([str(EXAMPLES / "safe"), "-o", str(tmp_path / "no" / "r.txt")]) == 2


@pytest.mark.parametrize("fmt", ["text", "markdown"])
def test_control_characters_are_escaped(
    fmt: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "p.json"
    statement = '{"Sid":"a\\u001b[2J","Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:*"}'
    path.write_text('{"Version":"2012-10-17","Statement":' + statement + "}", encoding="utf-8")
    main([str(path), "-f", fmt])
    assert chr(27) not in capsys.readouterr().out


@pytest.mark.parametrize(
    "text",
    [
        '{"Statement":{"Effect":"Allow","Actions":"*","Resource":"*"}}',
        '{"Statement":' + "1" * 5000 + "}",
        json.dumps({"Policy": "[" * 100_000}),
    ],
)
def test_bad_input_never_passes_or_crashes(text: str, tmp_path: Path) -> None:
    path = tmp_path / "p.json"
    path.write_text(text, encoding="utf-8")
    assert main([str(path)]) == 2


def test_stdin_is_decoded_as_utf8_with_bom(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = io.BytesIO(ADMIN.encode("utf-8-sig"))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(raw, encoding="cp1252"))
    assert main(["-"]) == 1


def test_oversized_stdin_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(ADMIN + " " * 2 * 1024 * 1024))
    assert main(["-"]) == 2


def test_characters_outside_the_console_encoding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "p.json"
    path.write_text(ADMIN.replace('"Effect"', '"Sid":"\\u6f22","Effect"'), encoding="utf-8")
    raw = io.BytesIO()
    monkeypatch.setattr("sys.stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    assert main([str(path)]) == 1
    sys.stdout.flush()
    assert b"\\u6f22" in raw.getvalue()


def test_sarif_locations_are_valid_uris(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "a b.json"
    path.write_text(ADMIN, encoding="utf-8")
    for given, expected in (("a b.json", "a%20b.json"), (str(path), path.as_uri())):
        main([given, "-f", "sarif"])
        results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
        location = results[0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == expected


@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
@pytest.mark.parametrize("readable", [None, '{"Version":"2012-10-17","Statement":[]}', ADMIN])
def test_partial_analysis_is_never_reported_as_clean(
    fmt: str, readable: str | None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    if readable:
        (tmp_path / "ok.json").write_text(readable, encoding="utf-8")
    assert main([str(tmp_path), "-f", fmt]) == 2
    out = capsys.readouterr().out
    assert "No findings." not in out
    assert ('"incomplete": true' if fmt == "json" else "INCOMPLETE: 1 input(s)") in out
    assert ("IAM001" in out) is (readable == ADMIN)


def test_partial_analysis_writes_no_sarif(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    (tmp_path / "ok.json").write_text(ADMIN, encoding="utf-8")
    out = tmp_path / "r.sarif"
    assert main([str(tmp_path), "-f", "sarif", "-o", str(out)]) == 2
    assert not out.exists()
    assert main([str(tmp_path), "-f", "sarif"]) == 2
    assert capsys.readouterr().out == ""
