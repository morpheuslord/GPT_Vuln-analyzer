import gva


def test_version_is_a_string():
    assert isinstance(gva.__version__, str) and gva.__version__


def test_banner_disabled_before_pydantic_ai_import():
    import os

    assert os.environ.get("PYDANTIC_AI_NO_BANNER") == "1"
