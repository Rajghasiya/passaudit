from attack.attack_simulator import simulate_attack


def test_dictionary_and_hybrid_detection_plan_priority() -> None:
    result = simulate_attack("P@ssword123!")
    assert "Dictionary Attack" in result["attacks"]
    assert "Hybrid Attack" in result["attacks"]
    attacks = [step["attack"] for step in result["attack_plan"]]
    assert attacks[0] == "Dictionary Attack"
    assert result["attack_plan"][0]["probability"] > result["attack_plan"][-1]["probability"]


def test_suffix_and_sequence_detection() -> None:
    result = simulate_attack("admin2024!")
    assert any("Suffix" in attack for attack in result["attacks"])
    assert any("Dictionary Attack" == attack for attack in result["attacks"])


def test_keyboard_and_repeat_detection() -> None:
    result = simulate_attack("qwerty!!!")
    assert "Keyboard Pattern Attack" in result["attacks"]
    assert "Repeated Character Attack" in result["attacks"]


def test_attack_plan_probabilities_sum_to_one() -> None:
    result = simulate_attack("randomLOOKINGpass!42")
    total = sum(step["probability"] for step in result["attack_plan"])
    assert abs(total - 1.0) < 1e-6


def test_empty_password_is_critical() -> None:
    result = simulate_attack("")
    assert result["risk_level"] == "Critical"
    assert result["score"] == 100
    assert result["attack_plan"][0]["probability"] == 1.0
