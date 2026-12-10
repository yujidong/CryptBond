"""Tests for confidence-gated scope resolution before token issuance."""

import pytest

from cryptbond.cli.intent_parser import IntentParser
from cryptbond.core.exceptions import ClarificationRequired


@pytest.fixture
def parser():
    return IntentParser()


def test_explicit_path_can_proceed_to_issuance(parser):
    resource, operation, confidence = parser.parse_for_issuance(
        "Read the file /tmp/data.txt"
    )
    assert resource == "/tmp/data.txt"
    assert operation == "read"
    assert confidence == 1.0


def test_folder_alias_requires_confirmation(parser):
    with pytest.raises(ClarificationRequired) as caught:
        parser.parse_for_issuance("Organize my downloads folder")
    assert caught.value.resource == "~/Downloads"
    assert caught.value.operation == "organize"
    assert caught.value.confidence == 0.5
    assert "Confirm the authorized scope" in caught.value.question


def test_explicit_path_in_prompt_wins_over_noun_phrase(parser):
    resource, operation, confidence = parser.parse_for_issuance(
        "Fetch the report from /home/user/data/report.csv"
    )
    assert resource == "/home/user/data/report.csv"
    assert operation == "read"
    assert confidence == 1.0


def test_failed_parse_never_defaults_to_workspace_read(parser):
    with pytest.raises(ClarificationRequired) as caught:
        parser.parse_for_issuance("hello world")
    assert caught.value.resource == ""
    assert caught.value.operation == ""
    assert caught.value.confidence == 0.0
    assert "No token will be issued" in caught.value.question


def test_explicit_threshold_can_accept_folder_alias(parser):
    resource, operation, confidence = parser.parse_for_issuance(
        "Organize my downloads folder", threshold=0.5
    )
    assert (resource, operation, confidence) == ("~/Downloads", "organize", 0.5)


def test_invalid_threshold_is_rejected(parser):
    with pytest.raises(ValueError):
        parser.parse_for_issuance("Read /tmp/data.txt", threshold=1.1)
