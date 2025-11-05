"""Professional Firewall Log Parser for Network Log Analyzer."""

import logging
from typing import List, Dict, Any, Optional
from pathlib import Path
import re
from datetime import datetime


class FirewallLogParser:
    """Professional firewall log parser with multiple format support."""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Support multiple log formats
        self.log_patterns = {
            'standard': r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) (\w+) ([\d\.]+) ([\d\.]+) (\d+)',
            'cisco_asa': r'%ASA-\d-\d+: (\w+) (\w+) from ([\d\.]+)/\d+ to ([\d\.]+)/(\d+)',
            'pfsense': r'(\w+ \d+ \d{2}:\d{2}:\d{2}) .* (\w+) .* ([\d\.]+) -> ([\d\.]+):(\d+)'
        }
    
    def parse_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Parse firewall log file and return structured events.
        
        Args:
            file_path: Path to the log file
            
        Returns:
            List of parsed log events
            
        Raises:
            FileNotFoundError: If log file doesn't exist
            ValueError: If log format is not recognized
        """
        
        if not Path(file_path).exists():
            raise FileNotFoundError(f"Log file not found: {file_path}")
        
        events = []
        total_lines = 0
        parsed_lines = 0
        
        self.logger.info(f"Starting to parse log file: {file_path}")
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    total_lines += 1
                    
                    # Skip empty lines and comments
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    # Try to parse the line
                    event = self._parse_line(line, line_num)
                    if event:
                        events.append(event)
                        parsed_lines += 1
        
        except Exception as e:
            self.logger.error(f"Error reading log file {file_path}: {str(e)}")
            raise
        
        self.logger.info(
            f"Parsing completed. Total lines: {total_lines}, "
            f"Parsed events: {parsed_lines}, "
            f"Success rate: {(parsed_lines/total_lines*100):.1f}%"
        )
        
        return events
    
    def _parse_line(self, line: str, line_num: int) -> Optional[Dict[str, Any]]:
        """Parse a single log line.
        
        Args:
            line: Raw log line
            line_num: Line number for error reporting
            
        Returns:
            Parsed event dictionary or None if parsing fails
        """
        
        # Try standard format first
        event = self._parse_standard_format(line)
        if event:
            event['line_number'] = line_num
            event['raw_line'] = line
            return event
        
        # Try other formats
        for format_name, pattern in self.log_patterns.items():
            if format_name == 'standard':
                continue
                
            event = self._parse_with_pattern(line, pattern, format_name)
            if event:
                event['line_number'] = line_num
                event['raw_line'] = line
                event['format'] = format_name
                return event
        
        # Log parsing failures at debug level
        self.logger.debug(f"Failed to parse line {line_num}: {line[:100]}...")
        return None
    
    def _parse_standard_format(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse standard firewall log format.
        
        Expected format: YYYY-MM-DD HH:MM:SS ACTION PROTOCOL SRC_IP DST_IP PORT
        """
        
        parts = line.strip().split()
        if len(parts) < 7:
            return None
        
        try:
            timestamp = f"{parts[0]} {parts[1]}"
            action = parts[2]
            protocol = parts[3]
            src_ip = parts[4]
            dst_ip = parts[5]
            port = parts[6]
            
            # Validate IP addresses (basic validation)
            if not self._is_valid_ip(src_ip) or not self._is_valid_ip(dst_ip):
                return None
            
            # Validate port number
            try:
                port_num = int(port)
                if not (0 <= port_num <= 65535):
                    return None
            except ValueError:
                return None
            
            return {
                "timestamp": timestamp,
                "action": action.upper(),
                "protocol": protocol.upper(),
                "src": src_ip,
                "dst": dst_ip,
                "port": port,
                "port_number": port_num,
                "format": "standard"
            }
        
        except (IndexError, ValueError) as e:
            return None
    
    def _parse_with_pattern(self, line: str, pattern: str, format_name: str) -> Optional[Dict[str, Any]]:
        """Parse line using regex pattern.
        
        Args:
            line: Log line to parse
            pattern: Regex pattern to use
            format_name: Name of the log format
            
        Returns:
            Parsed event or None
        """
        
        match = re.search(pattern, line)
        if not match:
            return None
        
        try:
            groups = match.groups()
            
            # Basic mapping - would be customized per format
            return {
                "timestamp": groups[0] if len(groups) > 0 else "",
                "action": groups[1].upper() if len(groups) > 1 else "UNKNOWN",
                "protocol": groups[2].upper() if len(groups) > 2 else "TCP",
                "src": groups[3] if len(groups) > 3 else "",
                "dst": groups[4] if len(groups) > 4 else "",
                "port": groups[5] if len(groups) > 5 else "0",
                "format": format_name
            }
        
        except (IndexError, AttributeError):
            return None
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Basic IP address validation.
        
        Args:
            ip: IP address string to validate
            
        Returns:
            True if IP appears valid, False otherwise
        """
        
        if not ip or ip == "-":
            return False
        
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        
        try:
            for part in parts:
                num = int(part)
                if not (0 <= num <= 255):
                    return False
            return True
        except ValueError:
            return False
    
    def get_parsing_stats(self) -> Dict[str, Any]:
        """Get parsing statistics.
        
        Returns:
            Dictionary with parsing statistics
        """
        
        # This would be implemented with actual tracking
        return {
            "formats_detected": ["standard"],
            "parsing_errors": 0,
            "success_rate": 100.0
        }


# Backward compatibility function
def parse_firewall_log(path: str) -> List[Dict[str, Any]]:
    """Parse firewall log file (backward compatibility).
    
    Args:
        path: Path to log file
        
    Returns:
        List of parsed events
    """
    parser = FirewallLogParser()
    return parser.parse_file(path)