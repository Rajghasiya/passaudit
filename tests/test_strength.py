import pytest

from core.strength import classify_strength


@pytest.mark.parametrize(
    ("entropy", "expected"),
    [
        (0, "Weak"),
        (27.99, "Weak"),
        (28, "Medium"),
        (35.99, "Medium"),
        (36, "Strong"),
        (59.99, "Strong"),
        (60, "Very Strong"),
    ],
)
def test_strength_boundaries(entropy: float, expected: str) -> None:
    assert classify_strength(entropy) == expected


def test_strength_negative_entropy_raises() -> None:
    with pytest.raises(ValueError):
        classify_strength(-1)
