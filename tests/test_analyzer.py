import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

from analyzer import detect_suspicious

def test_detection_threshold():
    """Test that IPs with 5+ failed attempts are flagged as suspicious."""
    fake_events = [{"action": "DENY", "src": "1.1.1.1"} for _ in range(5)]
    findings = detect_suspicious(fake_events)
    assert "1.1.1.1" in findings, "IP should be flagged after 5 failed attempts"
    assert findings["1.1.1.1"]["failed_attempts"] == 5

def test_no_false_positives():
    """Test that IPs with fewer than 5 attempts are not flagged."""
    fake_events = [{"action": "DENY", "src": "2.2.2.2"} for _ in range(3)]
    findings = detect_suspicious(fake_events)
    assert "2.2.2.2" not in findings, "IP should not be flagged with only 3 attempts"

def test_accept_actions_ignored():
    """Test that ACCEPT actions don't count toward suspicious activity."""
    fake_events = [{"action": "ACCEPT", "src": "3.3.3.3"} for _ in range(10)]
    findings = detect_suspicious(fake_events)
    assert "3.3.3.3" not in findings, "ACCEPT actions should not trigger suspicious detection"

if __name__ == "__main__":
    test_detection_threshold()
    test_no_false_positives()
    test_accept_actions_ignored()
    print("[✔] All tests passed!")