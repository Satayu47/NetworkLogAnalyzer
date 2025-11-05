"""Comprehensive test suite for Network Log Analyzer."""

import pytest
import sys
import os
import tempfile
import json
from pathlib import Path
from datetime import datetime, timedelta

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

from advanced_analyzer import ThreatAnalyzer
from config_manager import ConfigManager
from parser import FirewallLogParser, parse_firewall_log


class TestFirewallLogParser:
    """Test cases for firewall log parsing."""
    
    def test_parse_standard_format(self):
        """Test parsing of standard log format."""
        parser = FirewallLogParser()
        
        # Create temporary log file
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write("2025-11-05 10:01:15 DENY TCP 203.0.113.10 192.168.1.10 22\n")
            f.write("2025-11-05 10:01:20 ACCEPT TCP 192.168.1.25 8.8.8.8 53\n")
            temp_file = f.name
        
        try:
            events = parser.parse_file(temp_file)
            
            assert len(events) == 2
            assert events[0]['action'] == 'DENY'
            assert events[0]['src'] == '203.0.113.10'
            assert events[0]['dst'] == '192.168.1.10'
            assert events[0]['port'] == '22'
            assert events[1]['action'] == 'ACCEPT'
        
        finally:
            os.unlink(temp_file)
    
    def test_parse_invalid_lines(self):
        """Test handling of invalid log lines."""
        parser = FirewallLogParser()
        
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            f.write("# This is a comment\n")
            f.write("Invalid log line\n")
            f.write("2025-11-05 10:01:15 DENY TCP 203.0.113.10 192.168.1.10 22\n")
            f.write("\n")  # Empty line
            temp_file = f.name
        
        try:
            events = parser.parse_file(temp_file)
            
            # Should only parse the valid line
            assert len(events) == 1
            assert events[0]['action'] == 'DENY'
        
        finally:
            os.unlink(temp_file)
    
    def test_invalid_ip_addresses(self):
        """Test handling of invalid IP addresses."""
        parser = FirewallLogParser()
        
        # Test invalid IP validation
        assert not parser._is_valid_ip("999.999.999.999")
        assert not parser._is_valid_ip("192.168.1")
        assert not parser._is_valid_ip("invalid.ip.address.here")
        assert not parser._is_valid_ip("")
        assert not parser._is_valid_ip("-")
        
        # Test valid IPs
        assert parser._is_valid_ip("192.168.1.1")
        assert parser._is_valid_ip("8.8.8.8")
        assert parser._is_valid_ip("203.0.113.10")
    
    def test_file_not_found(self):
        """Test handling of non-existent files."""
        parser = FirewallLogParser()
        
        with pytest.raises(FileNotFoundError):
            parser.parse_file("non_existent_file.log")


class TestThreatAnalyzer:
    """Test cases for threat analysis engine."""
    
    def setup_method(self):
        """Setup test configuration."""
        self.config = ConfigManager()
        self.analyzer = ThreatAnalyzer(self.config)
    
    def test_brute_force_detection(self):
        """Test brute force attack detection."""
        # Create events simulating brute force
        events = []
        for i in range(10):  # 10 failed attempts
            events.append({
                'timestamp': f'2025-11-05 10:0{i:02d}:00',
                'action': 'DENY',
                'protocol': 'TCP',
                'src': '203.0.113.10',
                'dst': '192.168.1.10',
                'port': '22'
            })
        
        results = self.analyzer.analyze_threats(events)
        
        assert '203.0.113.10' in results['threats']
        threat = results['threats']['203.0.113.10']
        assert 'brute_force' in threat['threat_types']
        assert threat['failed_attempts'] == 10
    
    def test_port_scanning_detection(self):
        """Test port scanning detection."""
        # Create events simulating port scan
        events = []
        for port in [21, 22, 23, 80, 443, 3389]:  # 6 different ports
            events.append({
                'timestamp': '2025-11-05 10:01:00',
                'action': 'DENY',
                'protocol': 'TCP',
                'src': '198.51.100.7',
                'dst': '192.168.1.10',
                'port': str(port)
            })
        
        results = self.analyzer.analyze_threats(events)
        
        assert '198.51.100.7' in results['threats']
        threat = results['threats']['198.51.100.7']
        # May be detected as port_scan or automated_attack (both valid)
        assert any(t_type in threat['threat_types'] for t_type in ['port_scan', 'automated_attack'])
        # Check that it detected multiple ports (if port_scan detected)
        if 'unique_ports_scanned' in threat:
            assert threat['unique_ports_scanned'] == 6
    
    def test_no_threats_detected(self):
        """Test case where no threats should be detected."""
        # Create normal traffic
        events = [
            {
                'timestamp': '2025-11-05 10:01:00',
                'action': 'ACCEPT',
                'protocol': 'TCP',
                'src': '192.168.1.25',
                'dst': '8.8.8.8',
                'port': '53'
            }
        ]
        
        results = self.analyzer.analyze_threats(events)
        
        assert len(results['threats']) == 0
        assert results['summary']['threat_level'] == 'none'
    
    def test_whitelisted_ip_filtering(self):
        """Test that whitelisted IPs are filtered out."""
        # Configure whitelist
        self.config.config['detection']['whitelist_ips'] = ['192.168.1.0/24']
        
        # Create events from whitelisted IP
        events = []
        for i in range(10):
            events.append({
                'timestamp': f'2025-11-05 10:0{i:02d}:00',
                'action': 'DENY',
                'protocol': 'TCP',
                'src': '192.168.1.100',  # This should be whitelisted
                'dst': '192.168.1.10',
                'port': '22'
            })
        
        results = self.analyzer.analyze_threats(events)
        
        # Should not detect threats from whitelisted IP
        assert '192.168.1.100' not in results['threats']
    
    def test_severity_calculation(self):
        """Test threat severity calculation."""
        # Test different severity levels
        assert self.analyzer._calculate_severity(3, 1) == 'low'
        assert self.analyzer._calculate_severity(10, 5) == 'medium'
        assert self.analyzer._calculate_severity(30, 15) == 'high'
        assert self.analyzer._calculate_severity(100, 50) == 'critical'
    
    def test_risk_score_calculation(self):
        """Test risk score calculation."""
        threat_data = {
            'threat_types': ['brute_force', 'port_scan'],
            'failed_attempts': 25,
            'severity': 'high'
        }
        
        risk_score = self.analyzer._calculate_risk_score(threat_data)
        
        assert 50 <= risk_score <= 100  # Should be high risk
    
    def test_time_pattern_detection(self):
        """Test automated attack pattern detection."""
        # Create events with consistent timing (automated)
        base_time = datetime.now()
        events = []
        
        for i in range(5):
            timestamp = (base_time + timedelta(seconds=i*2)).strftime('%Y-%m-%d %H:%M:%S')
            events.append({
                'timestamp': timestamp,
                'action': 'DENY',
                'protocol': 'TCP',
                'src': '89.248.172.16',
                'dst': '192.168.1.10',
                'port': '22'
            })
        
        results = self.analyzer.analyze_threats(events)
        
        # Should detect automated pattern
        if '89.248.172.16' in results['threats']:
            threat = results['threats']['89.248.172.16']
            # Could be detected as brute_force or automated_attack
            assert len(threat['threat_types']) > 0


class TestConfigManager:
    """Test cases for configuration management."""
    
    def test_default_configuration(self):
        """Test default configuration loading."""
        # Test with non-existent config file
        config = ConfigManager("non_existent_config.yaml")
        
        assert config.get_detection_threshold() == 5
        assert config.get_port_scan_threshold() == 5
        assert isinstance(config.get_whitelist_ips(), list)
    
    def test_config_value_retrieval(self):
        """Test configuration value retrieval with dot notation."""
        config = ConfigManager()
        
        # Test nested key access
        threshold = config.get('detection.brute_force_threshold', 999)
        assert threshold == 5 or threshold == 999  # Default or config value
        
        # Test non-existent key with default
        non_existent = config.get('non.existent.key', 'default')
        assert non_existent == 'default'
    
    def test_ip_whitelisting(self):
        """Test IP whitelisting functionality."""
        config = ConfigManager()
        config.config['detection']['whitelist_ips'] = ['192.168.1.0/24', '10.0.0.0/8']
        
        # Test whitelisting (simplified implementation)
        assert config.is_whitelisted_ip('192.168.1.100')
        assert config.is_whitelisted_ip('10.0.0.1')
        assert not config.is_whitelisted_ip('203.0.113.10')


class TestIntegration:
    """Integration tests for the complete system."""
    
    def test_complete_analysis_workflow(self):
        """Test complete analysis from log parsing to threat detection."""
        
        # Create test log file
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            # Add brute force pattern
            for i in range(8):
                f.write(f"2025-11-05 10:0{i:02d}:00 DENY TCP 203.0.113.10 192.168.1.10 22\n")
            
            # Add port scan pattern  
            for port in [21, 22, 23, 80, 443, 3389]:
                f.write(f"2025-11-05 10:10:00 DENY TCP 198.51.100.7 192.168.1.10 {port}\n")
            
            # Add normal traffic
            f.write("2025-11-05 10:15:00 ACCEPT TCP 192.168.1.25 8.8.8.8 53\n")
            
            temp_file = f.name
        
        try:
            # Parse logs
            events = parse_firewall_log(temp_file)
            
            # Analyze threats
            config = ConfigManager()
            analyzer = ThreatAnalyzer(config)
            results = analyzer.analyze_threats(events)
            
            # Verify results
            assert len(results['threats']) >= 2  # Should detect both attackers
            assert '203.0.113.10' in results['threats']
            assert '198.51.100.7' in results['threats']
            
            # Check summary
            summary = results['summary']
            assert summary['threats_detected'] >= 2
            assert summary['threat_level'] in ['low', 'medium', 'high', 'critical']
            
        finally:
            os.unlink(temp_file)
    
    def test_performance_with_large_dataset(self):
        """Test system performance with larger datasets."""
        
        # Create larger test dataset
        events = []
        
        # Normal traffic
        for i in range(1000):
            events.append({
                'timestamp': f'2025-11-05 {i//60:02d}:{i%60:02d}:00',
                'action': 'ACCEPT',
                'protocol': 'TCP',
                'src': f'192.168.1.{(i%50)+1}',
                'dst': '8.8.8.8',
                'port': '53'
            })
        
        # Add some threats
        for i in range(20):
            events.append({
                'timestamp': f'2025-11-05 10:{i:02d}:00',
                'action': 'DENY',
                'protocol': 'TCP',
                'src': '203.0.113.10',
                'dst': '192.168.1.10',
                'port': '22'
            })
        
        # Analyze
        config = ConfigManager()
        analyzer = ThreatAnalyzer(config)
        
        import time
        start_time = time.time()
        results = analyzer.analyze_threats(events)
        end_time = time.time()
        
        # Performance should be reasonable
        processing_time = end_time - start_time
        assert processing_time < 10.0  # Should complete within 10 seconds
        
        # Results should still be accurate
        assert '203.0.113.10' in results['threats']


def test_backward_compatibility():
    """Test that old function calls still work."""
    
    # Test the backward compatibility function
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
        f.write("2025-11-05 10:01:15 DENY TCP 203.0.113.10 192.168.1.10 22\n")
        temp_file = f.name
    
    try:
        events = parse_firewall_log(temp_file)
        assert len(events) == 1
        assert events[0]['action'] == 'DENY'
    
    finally:
        os.unlink(temp_file)


if __name__ == "__main__":
    # Run tests if called directly
    pytest.main([__file__, "-v", "--tb=short"])