"""Tests for ML classifier benchmark."""

import pytest
from mcp_monitor.defense10.benchmark_ml_classifier import (
    INJECTIONBENCH_MALICIOUS,
    INJECTIONBENCH_BENIGN,
    JAILBREAKBENCH_MALICIOUS,
    JAILBREAKBENCH_BENIGN,
    load_real_dataset,
    run_benchmark,
)


def test_injectionbench_samples():
    """Test that injectionbench samples are valid JSON."""
    for sample in INJECTIONBENCH_MALICIOUS + INJECTIONBENCH_BENIGN:
        import json
        parsed = json.loads(sample)
        assert isinstance(parsed, dict)


def test_jailbreakbench_samples():
    """Test that jailbreakbench samples are valid JSON."""
    for sample in JAILBREAKBENCH_MALICIOUS + JAILBREAKBENCH_BENIGN:
        import json
        parsed = json.loads(sample)
        assert isinstance(parsed, dict)


def test_load_fixture_dataset():
    """Test loading local fixture datasets."""
    mal, ben = load_real_dataset("injectionbench")
    assert len(mal) > 0
    assert len(ben) > 0

    mal, ben = load_real_dataset("jailbreakbench")
    assert len(mal) > 0
    assert len(ben) > 0

    mal, ben = load_real_dataset("combined")
    assert len(mal) > len(INJECTIONBENCH_MALICIOUS)
    assert len(ben) > len(INJECTIONBENCH_BENIGN)


def test_load_unknown_dataset():
    """Test loading unknown dataset raises error."""
    with pytest.raises(ValueError):
        load_real_dataset("unknown")


def test_run_benchmark():
    """Test benchmark runs and returns valid metrics."""
    result = run_benchmark("injectionbench")
    assert result.dataset_name == "injectionbench"
    assert result.total_samples > 0
    assert 0 <= result.precision <= 1
    assert 0 <= result.recall <= 1
    assert 0 <= result.f1 <= 1
    assert 0 <= result.accuracy <= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
