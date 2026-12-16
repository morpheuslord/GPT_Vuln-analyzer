import pytest
from pydantic import ValidationError

from gva.tools.api.models import ApiInputs, Identity, ReplayRequest


def make(**kw):
    return ApiInputs(base_url="https://api.test", spec_path="spec.yaml", **kw)


def test_inputs_require_a_source():
    with pytest.raises(ValidationError):
        ApiInputs(base_url="https://api.test")


@pytest.mark.parametrize("label", ["A B", "", "x" * 40, "../x", "UPPER"])
def test_identity_label_rejects_weird_chars(label):
    with pytest.raises(ValidationError):
        Identity(label=label)


def test_duplicate_identity_labels_rejected():
    with pytest.raises(ValidationError):
        make(identities=[Identity(label="a"), Identity(label="a")])


@pytest.mark.parametrize("value", ["Bearer abc", "has space", "a.b", "x" * 65, "eyJhbGciOi", "1ABC"])
def test_token_env_must_be_a_name_not_a_secret(value):
    with pytest.raises(ValidationError):
        Identity(label="a", token_env=value)


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        make(surprise=1)


@pytest.mark.parametrize("n", [0, -1, 10**9])
def test_absurd_caps_rejected(n):
    with pytest.raises(ValidationError):
        make(max_requests=n)


def test_replay_request_has_no_auth_field():
    assert not {"headers", "auth", "authorization", "token"} & set(ReplayRequest.model_fields)
    with pytest.raises(ValidationError):
        ReplayRequest(op_id="a", method="GET", path="/", identity="a", oracle="x", headers={"A": "b"})


@pytest.mark.parametrize("prefix", ["v1", "//x", "/a/../b", "/a b", ""])
def test_version_prefix_garbage_rejected(prefix):
    with pytest.raises(ValidationError):
        make(version_prefixes=[prefix])
