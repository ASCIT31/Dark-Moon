"""A credential held as a mapping value must not reach the model (structured tool output)."""
import json

from src.privacy.gateway import CommandGateway
from src.privacy.vault import PrivacyVault

SECRET = "SyntheticSecret-4821!"  # invented test value


def _sanitized(value, name):
    return json.dumps(CommandGateway().sanitize_result(value, PrivacyVault(session_id=f"t-{name}")))


def test_flat_mapping_value_is_tokenized():
    assert SECRET not in _sanitized({"password": SECRET}, "flat")


def test_nested_mapping_value_is_tokenized():
    assert SECRET not in _sanitized({"auth": {"token": SECRET, "user": "bob"}}, "nested")


def test_list_of_mappings_is_tokenized():
    assert SECRET not in _sanitized([{"api_key": SECRET}], "list")


def test_benign_mapping_values_are_unchanged():
    assert json.loads(_sanitized({"status": "open", "port": "22"}, "benign")) == {"status": "open", "port": "22"}
