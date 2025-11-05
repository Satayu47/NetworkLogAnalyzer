"""Configuration Manager for Network Log Analyzer."""

import yaml
import os
import logging
from typing import Dict, Any, List
from pathlib import Path


class ConfigManager:
    """Manages configuration settings for the analyzer."""
    
    def __init__(self, config_path: str = None):
        """Initialize configuration manager.
        
        Args:
            config_path: Path to config file. Defaults to config/config.yaml
        """
        if config_path is None:
            config_path = Path(__file__).parent.parent / "config" / "config.yaml"
        
        self.config_path = config_path
        self.config = self._load_config()
        
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        try:
            with open(self.config_path, 'r') as file:
                config = yaml.safe_load(file)
            return config
        except FileNotFoundError:
            logging.warning(f"Config file not found: {self.config_path}")
            return self._get_default_config()
        except yaml.YAMLError as e:
            logging.error(f"Error parsing config file: {e}")
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {
            'detection': {
                'brute_force_threshold': 5,
                'port_scan_threshold': 5,
                'time_window_minutes': 60,
                'whitelist_ips': []
            },
            'threat_levels': {
                'low': {'failed_attempts': [1, 4], 'ports_targeted': [1, 2]},
                'medium': {'failed_attempts': [5, 15], 'ports_targeted': [3, 10]},
                'high': {'failed_attempts': [16, 50], 'ports_targeted': [11, 25]},
                'critical': {'failed_attempts': [51, 999999], 'ports_targeted': [26, 999999]}
            },
            'output': {
                'save_json': True,
                'save_csv': True,
                'generate_charts': True,
                'chart_format': 'png'
            }
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key (supports dot notation)."""
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def get_detection_threshold(self) -> int:
        """Get brute force detection threshold."""
        return self.get('detection.brute_force_threshold', 5)
    
    def get_port_scan_threshold(self) -> int:
        """Get port scan detection threshold."""
        return self.get('detection.port_scan_threshold', 5)
    
    def get_whitelist_ips(self) -> List[str]:
        """Get whitelisted IP ranges."""
        return self.get('detection.whitelist_ips', [])
    
    def is_whitelisted_ip(self, ip: str) -> bool:
        """Check if IP is in whitelist."""
        # Simple implementation - in production would use ipaddress module
        whitelist = self.get_whitelist_ips()
        for whitelist_ip in whitelist:
            if ip.startswith(whitelist_ip.split('/')[0][:3]):  # Simple prefix match
                return True
        return False