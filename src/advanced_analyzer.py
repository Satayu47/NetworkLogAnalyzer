"""Threat detection and analysis for network logs."""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Dict, List, Tuple, Any, Optional
import ipaddress
import logging
from config_manager import ConfigManager


class ThreatAnalyzer:
    """Analyzes network logs for security threats."""
    
    def __init__(self, config_manager: ConfigManager = None):
        """Initialize the analyzer.
        
        Args:
            config_manager: Configuration manager instance
        """
        self.config = config_manager or ConfigManager()
        self.logger = logging.getLogger(__name__)
        
        # Known malicious patterns
        self.known_attack_patterns = {
            'brute_force_ports': [22, 21, 23, 3389, 1433, 3306],
            'web_attack_ports': [80, 443, 8080, 8443],
            'database_ports': [1433, 3306, 5432, 27017, 6379],
            'suspicious_user_agents': ['sqlmap', 'nikto', 'nmap', 'masscan']
        }
    
    def analyze_threats(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Comprehensive threat analysis.
        
        Args:
            events: List of parsed log events
            
        Returns:
            Dict containing threat analysis results
        """
        df = pd.DataFrame(events)
        
        if df.empty:
            return {"threats": {}, "summary": self._empty_summary()}
        
        # Convert timestamp to datetime
        df['datetime'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df['port'] = pd.to_numeric(df['port'], errors='coerce')
        
        # Filter out whitelisted IPs
        df = self._filter_whitelisted_ips(df)
        
        # Multiple detection methods
        threats = {}
        
        # 1. Brute Force Detection
        brute_force_threats = self._detect_brute_force(df)
        threats.update(brute_force_threats)
        
        # 2. Port Scanning Detection  
        port_scan_threats = self._detect_port_scanning(df)
        threats.update(port_scan_threats)
        
        # 3. Time-based Pattern Analysis
        time_based_threats = self._detect_time_patterns(df)
        threats.update(time_based_threats)
        
        # 4. Geographic Analysis (simulated)
        geo_threats = self._detect_geographic_anomalies(df)
        threats.update(geo_threats)
        
        # 5. Protocol Analysis
        protocol_threats = self._detect_protocol_anomalies(df)
        threats.update(protocol_threats)
        
        # Merge and enhance threat data
        enhanced_threats = self._enhance_threat_data(threats, df)
        
        # Generate summary
        summary = self._generate_summary(enhanced_threats, df)
        
        return {
            "threats": enhanced_threats,
            "summary": summary,
            "analysis_metadata": self._get_analysis_metadata(df)
        }
    
    def _filter_whitelisted_ips(self, df: pd.DataFrame) -> pd.DataFrame:
        """Filter out whitelisted IP addresses."""
        if df.empty:
            return df
            
        whitelist = self.config.get_whitelist_ips()
        if not whitelist:
            return df
        
        mask = df['src'].apply(lambda ip: not self.config.is_whitelisted_ip(ip))
        return df[mask]
    
    def _detect_brute_force(self, df: pd.DataFrame) -> Dict[str, Dict]:
        """Detect brute force attacks."""
        threats = {}
        threshold = self.config.get_detection_threshold()
        
        # Focus on DENY events
        deny_df = df[df['action'] == 'DENY'].copy()
        
        if deny_df.empty:
            return threats
        
        # Group by source IP and count failures
        brute_force_candidates = deny_df.groupby('src').agg({
            'action': 'count',
            'port': lambda x: len(set(x)),
            'datetime': ['min', 'max'],
            'dst': lambda x: len(set(x))
        }).reset_index()
        
        brute_force_candidates.columns = ['src_ip', 'failed_attempts', 'unique_ports', 
                                        'first_attempt', 'last_attempt', 'unique_targets']
        
        # Filter by threshold
        suspected_brute_force = brute_force_candidates[
            brute_force_candidates['failed_attempts'] >= threshold
        ]
        
        for _, row in suspected_brute_force.iterrows():
            ip = row['src_ip']
            
            # Calculate attack duration
            duration = (row['last_attempt'] - row['first_attempt']).total_seconds()
            
            threats[ip] = {
                'threat_type': 'brute_force',
                'failed_attempts': int(row['failed_attempts']),
                'unique_ports': int(row['unique_ports']),
                'unique_targets': int(row['unique_targets']),
                'attack_duration_seconds': duration,
                'first_seen': row['first_attempt'].isoformat(),
                'last_seen': row['last_attempt'].isoformat(),
                'severity': self._calculate_severity(row['failed_attempts'], row['unique_ports'])
            }
        
        return threats
    
    def _detect_port_scanning(self, df: pd.DataFrame) -> Dict[str, Dict]:
        """Detect port scanning activities."""
        threats = {}
        threshold = self.config.get_port_scan_threshold()
        
        deny_df = df[df['action'] == 'DENY'].copy()
        
        if deny_df.empty:
            return threats
        
        # Group by source IP and analyze port patterns
        port_patterns = deny_df.groupby('src')['port'].apply(list).reset_index()
        
        for _, row in port_patterns.iterrows():
            ip = row['src']
            ports = row['port']
            unique_ports = len(set(ports))
            
            if unique_ports >= threshold:
                # Analyze port sequence for scanning patterns
                port_sequence = sorted(set(ports))
                is_sequential = self._is_sequential_scan(port_sequence)
                
                # Check for common service discovery patterns
                service_categories = self._categorize_ports(port_sequence)
                
                threats[ip] = {
                    'threat_type': 'port_scan',
                    'unique_ports_scanned': unique_ports,
                    'total_attempts': len(ports),
                    'port_sequence': port_sequence[:20],  # Limit for readability
                    'is_sequential_scan': is_sequential,
                    'service_categories': service_categories,
                    'severity': self._calculate_port_scan_severity(unique_ports, service_categories)
                }
        
        return threats
    
    def _detect_time_patterns(self, df: pd.DataFrame) -> Dict[str, Dict]:
        """Detect suspicious time-based patterns."""
        threats = {}
        
        if df.empty or 'datetime' not in df.columns:
            return threats
        
        # Remove rows with invalid datetime
        valid_df = df.dropna(subset=['datetime'])
        
        if valid_df.empty:
            return threats
        
        # Group by source IP and analyze timing patterns
        for ip in valid_df['src'].unique():
            ip_events = valid_df[valid_df['src'] == ip].sort_values('datetime')
            
            if len(ip_events) < 3:  # Need at least 3 events for pattern analysis
                continue
            
            # Calculate time intervals between events
            time_diffs = ip_events['datetime'].diff().dt.total_seconds().dropna()
            
            if len(time_diffs) == 0:
                continue
            
            # Detect automated/scripted behavior
            avg_interval = np.mean(time_diffs)
            std_interval = np.std(time_diffs)
            
            # Very consistent intervals suggest automation
            if std_interval < 2 and avg_interval < 10:  # Less than 2 sec variance, avg < 10 sec
                threats[ip] = {
                    'threat_type': 'automated_attack',
                    'average_interval_seconds': avg_interval,
                    'timing_consistency': 1 - (std_interval / max(avg_interval, 1)),
                    'total_events': len(ip_events),
                    'attack_duration_minutes': (ip_events['datetime'].max() - 
                                              ip_events['datetime'].min()).total_seconds() / 60,
                    'severity': 'high' if avg_interval < 2 else 'medium'
                }
        
        return threats
    
    def _detect_geographic_anomalies(self, df: pd.DataFrame) -> Dict[str, Dict]:
        """Detect geographic anomalies (simulated - would use real GeoIP in production)."""
        threats = {}
        
        # Simulated geographic analysis based on IP patterns
        for ip in df['src'].unique():
            if self._is_suspicious_geographic_ip(ip):
                threats[ip] = {
                    'threat_type': 'geographic_anomaly',
                    'reason': 'Known suspicious IP range',
                    'severity': 'medium'
                }
        
        return threats
    
    def _detect_protocol_anomalies(self, df: pd.DataFrame) -> Dict[str, Dict]:
        """Detect protocol-based anomalies."""
        threats = {}
        
        # Analyze unusual protocol usage patterns
        protocol_stats = df.groupby(['src', 'protocol']).size().reset_index(name='count')
        
        # Look for excessive UDP usage (common in amplification attacks)
        udp_heavy = protocol_stats[
            (protocol_stats['protocol'] == 'UDP') & 
            (protocol_stats['count'] > 50)
        ]
        
        for _, row in udp_heavy.iterrows():
            ip = row['src']
            threats[ip] = {
                'threat_type': 'protocol_anomaly',
                'protocol': 'UDP',
                'excessive_requests': int(row['count']),
                'severity': 'medium'
            }
        
        return threats
    
    def _enhance_threat_data(self, threats: Dict, df: pd.DataFrame) -> Dict:
        """Enhance threat data with additional context."""
        enhanced = {}
        
        for ip, threat_data in threats.items():
            # Merge multiple threat types for same IP
            if ip in enhanced:
                # Combine threat types
                existing_types = enhanced[ip].get('threat_types', [])
                new_type = threat_data.get('threat_type', 'unknown')
                
                if new_type not in existing_types:
                    existing_types.append(new_type)
                
                enhanced[ip]['threat_types'] = existing_types
                enhanced[ip].update(threat_data)
            else:
                enhanced[ip] = threat_data.copy()
                enhanced[ip]['threat_types'] = [threat_data.get('threat_type', 'unknown')]
            
            # Add IP classification
            enhanced[ip]['ip_classification'] = self._classify_ip(ip)
            
            # Add risk score
            enhanced[ip]['risk_score'] = self._calculate_risk_score(enhanced[ip])
        
        return enhanced
    
    def _calculate_severity(self, failed_attempts: int, unique_ports: int) -> str:
        """Calculate threat severity based on activity metrics."""
        threat_levels = self.config.get('threat_levels')
        
        for level, criteria in threat_levels.items():
            attempts_range = criteria['failed_attempts']
            ports_range = criteria['ports_targeted']
            
            if (attempts_range[0] <= failed_attempts <= attempts_range[1] and
                ports_range[0] <= unique_ports <= ports_range[1]):
                return level
        
        return 'unknown'
    
    def _calculate_port_scan_severity(self, unique_ports: int, service_categories: List[str]) -> str:
        """Calculate port scan severity."""
        if unique_ports > 20:
            return 'critical'
        elif unique_ports > 10 or 'database' in service_categories:
            return 'high'
        elif unique_ports > 5:
            return 'medium'
        else:
            return 'low'
    
    def _calculate_risk_score(self, threat_data: Dict) -> int:
        """Calculate overall risk score (0-100)."""
        base_score = 10
        
        # Add points based on threat types
        threat_types = threat_data.get('threat_types', [])
        for threat_type in threat_types:
            if threat_type == 'brute_force':
                base_score += 30
            elif threat_type == 'port_scan':
                base_score += 25
            elif threat_type == 'automated_attack':
                base_score += 20
            elif threat_type == 'geographic_anomaly':
                base_score += 15
            elif threat_type == 'protocol_anomaly':
                base_score += 10
        
        # Adjust based on activity volume
        failed_attempts = threat_data.get('failed_attempts', 0)
        if failed_attempts > 50:
            base_score += 20
        elif failed_attempts > 20:
            base_score += 10
        
        return min(base_score, 100)
    
    def _is_sequential_scan(self, ports: List[int]) -> bool:
        """Check if ports follow sequential scanning pattern."""
        if len(ports) < 3:
            return False
        
        diffs = [ports[i+1] - ports[i] for i in range(len(ports)-1)]
        avg_diff = sum(diffs) / len(diffs)
        
        return 1 <= avg_diff <= 10  # Sequential if average difference is 1-10
    
    def _categorize_ports(self, ports: List[int]) -> List[str]:
        """Categorize ports by service type."""
        categories = []
        
        web_ports = {80, 443, 8080, 8443}
        db_ports = {1433, 3306, 5432, 27017, 6379}
        remote_ports = {22, 23, 3389}
        email_ports = {25, 110, 143, 993, 995}
        
        if any(p in web_ports for p in ports):
            categories.append('web')
        if any(p in db_ports for p in ports):
            categories.append('database')
        if any(p in remote_ports for p in ports):
            categories.append('remote_access')
        if any(p in email_ports for p in ports):
            categories.append('email')
        
        return categories
    
    def _is_suspicious_geographic_ip(self, ip: str) -> bool:
        """Simple geographic IP analysis (simulated)."""
        # In production, would use real GeoIP database
        suspicious_ranges = ['185.', '89.', '46.']
        return any(ip.startswith(prefix) for prefix in suspicious_ranges)
    
    def _classify_ip(self, ip: str) -> str:
        """Classify IP address type."""
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private:
                return 'private'
            elif ip_obj.is_loopback:
                return 'loopback'
            else:
                return 'public'
        except ValueError:
            return 'unknown'
    
    def _generate_summary(self, threats: Dict, df: pd.DataFrame) -> Dict:
        """Generate analysis summary."""
        total_events = len(df)
        unique_sources = df['src'].nunique()
        deny_events = len(df[df['action'] == 'DENY'])
        
        threat_counts = Counter()
        risk_levels = Counter()
        
        for threat_data in threats.values():
            for threat_type in threat_data.get('threat_types', []):
                threat_counts[threat_type] += 1
            
            severity = threat_data.get('severity', 'unknown')
            risk_levels[severity] += 1
        
        return {
            'total_events_analyzed': total_events,
            'unique_source_ips': unique_sources,
            'denied_events': deny_events,
            'threats_detected': len(threats),
            'threat_breakdown': dict(threat_counts),
            'severity_breakdown': dict(risk_levels),
            'threat_level': self._determine_overall_threat_level(threats)
        }
    
    def _determine_overall_threat_level(self, threats: Dict) -> str:
        """Determine overall threat level."""
        if not threats:
            return 'none'
        
        high_risk_threats = sum(1 for t in threats.values() 
                               if t.get('risk_score', 0) > 70)
        
        if high_risk_threats > 3:
            return 'critical'
        elif high_risk_threats > 1:
            return 'high'
        elif len(threats) > 5:
            return 'medium'
        else:
            return 'low'
    
    def _empty_summary(self) -> Dict:
        """Return summary for empty results."""
        return {
            'total_events_analyzed': 0,
            'unique_source_ips': 0,
            'denied_events': 0,
            'threats_detected': 0,
            'threat_breakdown': {},
            'severity_breakdown': {},
            'threat_level': 'none'
        }
    
    def _get_analysis_metadata(self, df: pd.DataFrame) -> Dict:
        """Get metadata about the analysis."""
        return {
            'analysis_timestamp': datetime.now().isoformat(),
            'events_processed': len(df),
            'time_range': {
                'start': df['datetime'].min().isoformat() if not df.empty and 'datetime' in df.columns else None,
                'end': df['datetime'].max().isoformat() if not df.empty and 'datetime' in df.columns else None
            },
            'analyzer_version': '1.0.0'
        }