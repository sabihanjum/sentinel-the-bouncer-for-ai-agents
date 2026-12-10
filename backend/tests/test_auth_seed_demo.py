import pytest

from app.auth import seed_demo


def test_demo_seeding_requires_a_private_password(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENV", "development")
    monkeypatch.delenv("SENTINEL_DEMO_PASSWORD", raising=False)

    with pytest.raises(SystemExit, match="SENTINEL_DEMO_PASSWORD"):
        seed_demo.main()


def test_demo_seeding_uses_configured_password_without_printing_it(monkeypatch, capsys):
    password = "test-only-private-value"
    captured_arguments = []
    monkeypatch.setenv("SENTINEL_ENV", "development")
    monkeypatch.setenv("SENTINEL_DEMO_PASSWORD", password)
    monkeypatch.setattr(
        seed_demo,
        "seed_enterprise_demo",
        lambda **kwargs: captured_arguments.append(kwargs),
    )

    seed_demo.main()

    assert captured_arguments == [{"password": password}]
    assert password not in capsys.readouterr().out
