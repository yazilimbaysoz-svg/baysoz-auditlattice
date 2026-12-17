# Baysöz Labs <baysozlabs@proton.me>
"""End-to-end CLI tests with real policies and adversarial corpora."""

import json

import pytest

from baysoz_auditlattice.cli import main
from baysoz_auditlattice.model import ATTRIBUTION
from tests.conftest import GOOD_POLICY, WEAK_POLICY


def write_policy(tmp_path, content, name="policy.yaml"):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


def test_version_and_help_attribute_baysöz_labs(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_check_clean_policy_passes(tmp_path, capsys):
    policy = write_policy(tmp_path, GOOD_POLICY)
    assert main(["check", "--policy", str(policy)]) == 0
    assert "Gate: PASS" in capsys.readouterr().out


def test_check_weak_policy_fails_with_text_and_json(tmp_path, capsys):
    policy = write_policy(tmp_path, WEAK_POLICY)
    assert main(["check", "--policy", str(policy)]) == 1
    assert "AL011" in capsys.readouterr().out

    assert main(["check", "--policy", str(policy), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["gate"] == "FAIL"
    assert payload["attribution"] == ATTRIBUTION


def test_check_sarif_and_output_file(tmp_path, capsys):
    policy = write_policy(tmp_path, GOOD_POLICY)
    report = tmp_path / "report.sarif.json"
    assert (
        main(
            [
                "check",
                "--policy",
                str(policy),
                "--format",
                "sarif",
                "--output",
                str(report),
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == ""
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"


def test_check_fail_on_never_still_reports(tmp_path, capsys):
    policy = write_policy(tmp_path, WEAK_POLICY)
    assert main(["check", "--policy", str(policy), "--fail-on", "never"]) == 0
    assert "Gate: FAIL" in capsys.readouterr().out


def test_check_with_external_jsonl_corpus(tmp_path, capsys):
    policy = write_policy(tmp_path, GOOD_POLICY)
    corpus = tmp_path / "requests.jsonl"
    corpus.write_text(
        json.dumps(
            {
                "method": "GET",
                "path": "/api/v1/namespaces/prod/secrets/db",
                "user": "intruder",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["check", "--policy", str(policy), "--requests", str(corpus)]) == 0
    assert "Requests evaluated: 15" in capsys.readouterr().out


def test_check_rejects_malformed_corpus(tmp_path):
    policy = write_policy(tmp_path, GOOD_POLICY)
    corpus = tmp_path / "bad.jsonl"
    corpus.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["check", "--policy", str(policy), "--requests", str(corpus)])
    assert exc.value.code == 2


def test_explain_and_forge(tmp_path, capsys):
    policy = write_policy(tmp_path, WEAK_POLICY)
    assert (
        main(
            [
                "explain",
                "--policy",
                str(policy),
                "--path",
                "/api/v1/namespaces/prod/secrets/db",
                "--user",
                "intruder",
                "--format",
                "json",
            ]
        )
        == 0
    )
    decision = json.loads(capsys.readouterr().out)
    assert decision["level"] == "None"
    assert decision["attribution"] == ATTRIBUTION

    assert main(["forge", "--policy", str(policy), "--format", "json", "--limit", "2"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 2
    assert all("path" in item for item in payload["bypasses"])
