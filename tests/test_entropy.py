import pytest

from core.entropy import calculate_entropy


def test_entropy_empty_password_is_zero() -> None:
    assert calculate_entropy("") == 0.0


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("aaaaaa", 28.2),
        ("abc123", 31.02),
        ("aA1!", 26.22),
    ],
)
def test_entropy_known_values(password: str, expected: float) -> None:
    assert calculate_entropy(password) == pytest.approx(expected, abs=0.01)


def test_entropy_type_validation() -> None:
    with pytest.raises(TypeError):
        calculate_entropy(None)  # type: ignore[arg-type]
