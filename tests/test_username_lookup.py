from src.username_lookup import lookup_username


def test_username_normalization(monkeypatch):
    monkeypatch.setattr("src.username_lookup._check_profile", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("src.username_lookup._github_enrichment", lambda *_args, **_kwargs: {})

    result = lookup_username("@alice")

    assert result.username == "alice"
    assert len(result.profiles) >= 5
