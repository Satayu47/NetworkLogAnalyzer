"""Advanced Security Visualizer for Network Log Analyzer."""

import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import numpy as np
from typing import Dict, List, Any
from pathlib import Path
import json


class SecurityVisualizer:
    """Advanced visualization engine for security data."""
    
    def __init__(self):
        """Initialize visualizer with professional styling."""
        # Set matplotlib style
        plt.style.use('seaborn-v0_8-darkgrid')
        sns.set_palette("husl")
        
        # Configure plot settings
        self.figsize = (12, 8)
        self.dpi = 300
        
        # Color schemes
        self.threat_colors = {
            'low': '#28a745',
            'medium': '#ffc107', 
            'high': '#fd7e14',
            'critical': '#dc3545'
        }
    
    def create_comprehensive_report(self, analysis_results: Dict, output_dir: str = ".") -> List[str]:
        """Create comprehensive visual security report.
        
        Args:
            analysis_results: Results from ThreatAnalyzer
            output_dir: Directory to save charts
            
        Returns:
            List of generated chart file paths
        """
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        threats = analysis_results.get('threats', {})
        summary = analysis_results.get('summary', {})
        
        generated_files = []
        
        if not threats:
            # Create "all clear" visualization
            no_threats_file = self._create_no_threats_chart(output_path)
            generated_files.append(no_threats_file)
            return generated_files
        
        # 1. Threat Overview Dashboard
        dashboard_file = self._create_threat_dashboard(threats, summary, output_path)
        generated_files.append(dashboard_file)
        
        # 2. Risk Score Distribution
        risk_file = self._create_risk_distribution(threats, output_path)
        generated_files.append(risk_file)
        
        # 3. Attack Timeline (if temporal data available)
        timeline_file = self._create_attack_timeline(threats, output_path)
        if timeline_file:
            generated_files.append(timeline_file)
        
        # 4. Interactive Threat Map
        interactive_file = self._create_interactive_threat_map(threats, output_path)
        generated_files.append(interactive_file)
        
        # 5. Port Analysis Heatmap
        port_file = self._create_port_analysis(threats, output_path)
        if port_file:
            generated_files.append(port_file)
        
        return generated_files
    
    def _create_threat_dashboard(self, threats: Dict, summary: Dict, output_path: Path) -> str:
        """Create main threat overview dashboard."""
        
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(16, 12))
        fig.suptitle('🛡️ Network Security Threat Analysis Dashboard', 
                     fontsize=16, fontweight='bold')
        
        # 1. Threat Type Distribution (Pie Chart)
        threat_types = {}
        for threat_data in threats.values():
            for threat_type in threat_data.get('threat_types', []):
                threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
        
        if threat_types:
            colors = plt.cm.Set3(np.linspace(0, 1, len(threat_types)))
            wedges, texts, autotexts = ax1.pie(
                threat_types.values(), 
                labels=threat_types.keys(),
                autopct='%1.1f%%',
                colors=colors,
                startangle=90
            )
            ax1.set_title('Threat Type Distribution', fontweight='bold')
        
        # 2. Risk Score Distribution (Histogram)
        risk_scores = [t.get('risk_score', 0) for t in threats.values()]
        ax2.hist(risk_scores, bins=10, alpha=0.7, color='coral', edgecolor='black')
        ax2.set_title('Risk Score Distribution', fontweight='bold')
        ax2.set_xlabel('Risk Score')
        ax2.set_ylabel('Number of IPs')
        ax2.grid(True, alpha=0.3)
        
        # 3. Top Threats (Bar Chart)
        sorted_threats = sorted(threats.items(), 
                               key=lambda x: x[1].get('risk_score', 0), 
                               reverse=True)[:10]
        
        if sorted_threats:
            ips = [ip[-8:] + '...' if len(ip) > 10 else ip for ip, _ in sorted_threats]
            scores = [data.get('risk_score', 0) for _, data in sorted_threats]
            
            bars = ax3.bar(range(len(ips)), scores, 
                          color='red', alpha=0.7, edgecolor='darkred')
            ax3.set_title('Top 10 Threats by Risk Score', fontweight='bold')
            ax3.set_xlabel('IP Addresses')
            ax3.set_ylabel('Risk Score')
            ax3.set_xticks(range(len(ips)))
            ax3.set_xticklabels(ips, rotation=45, ha='right')
            ax3.grid(True, alpha=0.3)
            
            # Add value labels on bars
            for bar, score in zip(bars, scores):
                ax3.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                        f'{score}', ha='center', va='bottom', fontweight='bold')
        
        # 4. Severity Breakdown (Donut Chart)
        severity_counts = {}
        for threat_data in threats.values():
            severity = threat_data.get('severity', 'unknown')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        if severity_counts:
            colors = [self.threat_colors.get(sev, 'gray') for sev in severity_counts.keys()]
            wedges, texts, autotexts = ax4.pie(
                severity_counts.values(),
                labels=severity_counts.keys(),
                autopct='%1.1f%%',
                colors=colors,
                wedgeprops=dict(width=0.5),
                startangle=90
            )
            ax4.set_title('Threat Severity Breakdown', fontweight='bold')
        
        plt.tight_layout()
        
        # Save chart
        dashboard_path = output_path / "threat_dashboard.png"
        plt.savefig(dashboard_path, dpi=self.dpi, bbox_inches='tight')
        plt.close()
        
        return str(dashboard_path)
    
    def _create_risk_distribution(self, threats: Dict, output_path: Path) -> str:
        """Create detailed risk score analysis."""
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
        
        # Extract risk data
        risk_data = []
        for ip, data in threats.items():
            risk_data.append({
                'ip': ip,
                'risk_score': data.get('risk_score', 0),
                'failed_attempts': data.get('failed_attempts', 0),
                'severity': data.get('severity', 'unknown')
            })
        
        df = pd.DataFrame(risk_data)
        
        # 1. Risk vs Failed Attempts Scatter
        severity_colors = {sev: color for sev, color in self.threat_colors.items()}
        
        for severity in df['severity'].unique():
            subset = df[df['severity'] == severity]
            ax1.scatter(subset['failed_attempts'], subset['risk_score'],
                       label=severity.title(), alpha=0.7, s=100,
                       color=severity_colors.get(severity, 'gray'))
        
        ax1.set_xlabel('Failed Attempts')
        ax1.set_ylabel('Risk Score')
        ax1.set_title('Risk Score vs Attack Intensity', fontweight='bold')
        ax1.legend()
        ax1.grid(True, alpha=0.3)
        
        # 2. Risk Score Box Plot by Severity
        severity_order = ['low', 'medium', 'high', 'critical']
        present_severities = [s for s in severity_order if s in df['severity'].values]
        
        if present_severities:
            df_filtered = df[df['severity'].isin(present_severities)]
            box_data = [df_filtered[df_filtered['severity'] == sev]['risk_score'].values 
                       for sev in present_severities]
            
            bp = ax2.boxplot(box_data, labels=[s.title() for s in present_severities],
                            patch_artist=True)
            
            # Color boxes
            for patch, severity in zip(bp['boxes'], present_severities):
                patch.set_facecolor(self.threat_colors.get(severity, 'gray'))
                patch.set_alpha(0.7)
        
        ax2.set_ylabel('Risk Score')
        ax2.set_title('Risk Distribution by Severity', fontweight='bold')
        ax2.grid(True, alpha=0.3)
        
        plt.tight_layout()
        
        # Save chart
        risk_path = output_path / "risk_analysis.png"
        plt.savefig(risk_path, dpi=self.dpi, bbox_inches='tight')
        plt.close()
        
        return str(risk_path)
    
    def _create_attack_timeline(self, threats: Dict, output_path: Path) -> str:
        """Create attack timeline if temporal data is available."""
        
        # Check if we have temporal data
        temporal_threats = {ip: data for ip, data in threats.items() 
                           if 'first_seen' in data}
        
        if not temporal_threats:
            return None
        
        try:
            # Create timeline data
            timeline_data = []
            for ip, data in temporal_threats.items():
                timeline_data.append({
                    'ip': ip,
                    'first_seen': pd.to_datetime(data['first_seen']),
                    'last_seen': pd.to_datetime(data.get('last_seen', data['first_seen'])),
                    'risk_score': data.get('risk_score', 0),
                    'severity': data.get('severity', 'unknown')
                })
            
            df = pd.DataFrame(timeline_data)
            
            # Create timeline plot
            fig, ax = plt.subplots(figsize=(16, 8))
            
            for i, (_, row) in enumerate(df.iterrows()):
                color = self.threat_colors.get(row['severity'], 'gray')
                
                # Draw timeline bar
                ax.barh(i, (row['last_seen'] - row['first_seen']).total_seconds() / 60,
                       left=row['first_seen'], height=0.6,
                       color=color, alpha=0.7, 
                       label=f"{row['ip']} (Risk: {row['risk_score']})")
            
            ax.set_yticks(range(len(df)))
            ax.set_yticklabels([f"{row['ip']} (Risk: {row['risk_score']})" 
                               for _, row in df.iterrows()])
            ax.set_xlabel('Time')
            ax.set_title('Attack Timeline Analysis', fontweight='bold', fontsize=14)
            
            plt.xticks(rotation=45)
            plt.tight_layout()
            
            # Save chart
            timeline_path = output_path / "attack_timeline.png"
            plt.savefig(timeline_path, dpi=self.dpi, bbox_inches='tight')
            plt.close()
            
            return str(timeline_path)
            
        except Exception:
            return None
    
    def _create_interactive_threat_map(self, threats: Dict, output_path: Path) -> str:
        """Create interactive threat visualization using Plotly."""
        
        # Prepare data for interactive chart
        threat_data = []
        for ip, data in threats.items():
            threat_data.append({
                'IP': ip,
                'Risk_Score': data.get('risk_score', 0),
                'Failed_Attempts': data.get('failed_attempts', 0),
                'Unique_Ports': data.get('unique_ports', 0),
                'Severity': data.get('severity', 'unknown').title(),
                'Threat_Types': ', '.join(data.get('threat_types', [])),
                'Classification': data.get('ip_classification', 'unknown')
            })
        
        df = pd.DataFrame(threat_data)
        
        # Create interactive bubble chart
        fig = px.scatter(
            df, 
            x='Failed_Attempts',
            y='Risk_Score',
            size='Unique_Ports',
            color='Severity',
            hover_data=['IP', 'Threat_Types', 'Classification'],
            title='🎯 Interactive Threat Analysis Map',
            labels={
                'Failed_Attempts': 'Failed Attack Attempts',
                'Risk_Score': 'Risk Score (0-100)',
                'Unique_Ports': 'Ports Targeted'
            },
            color_discrete_map={
                'Low': '#28a745',
                'Medium': '#ffc107',
                'High': '#fd7e14', 
                'Critical': '#dc3545'
            }
        )
        
        fig.update_layout(
            font=dict(size=12),
            showlegend=True,
            hovermode='closest'
        )
        
        # Save interactive chart
        interactive_path = output_path / "interactive_threat_map.html"
        fig.write_html(str(interactive_path))
        
        return str(interactive_path)
    
    def _create_port_analysis(self, threats: Dict, output_path: Path) -> str:
        """Create port analysis heatmap."""
        
        # Check if we have port data
        port_data = {}
        for ip, data in threats.items():
            if 'port_sequence' in data:
                ports = data['port_sequence']
                for port in ports[:10]:  # Top 10 ports
                    if port not in port_data:
                        port_data[port] = []
                    port_data[port].append(ip)
        
        if not port_data:
            return None
        
        # Create port-IP matrix
        all_ips = list(threats.keys())
        all_ports = sorted(port_data.keys())
        
        matrix = np.zeros((len(all_ports), len(all_ips)))
        
        for i, port in enumerate(all_ports):
            for j, ip in enumerate(all_ips):
                if ip in port_data[port]:
                    matrix[i][j] = threats[ip].get('risk_score', 0)
        
        # Create heatmap
        plt.figure(figsize=(14, 10))
        
        sns.heatmap(
            matrix,
            xticklabels=[ip[-8:] + '...' for ip in all_ips],
            yticklabels=[f'Port {p}' for p in all_ports],
            cmap='Reds',
            annot=False,
            cbar_kws={'label': 'Risk Score'}
        )
        
        plt.title('Port Attack Patterns Heatmap', fontweight='bold', fontsize=14)
        plt.xlabel('Source IP Addresses')
        plt.ylabel('Targeted Ports')
        plt.xticks(rotation=45, ha='right')
        plt.tight_layout()
        
        # Save chart
        port_path = output_path / "port_analysis_heatmap.png"
        plt.savefig(port_path, dpi=self.dpi, bbox_inches='tight')
        plt.close()
        
        return str(port_path)
    
    def _create_no_threats_chart(self, output_path: Path) -> str:
        """Create visualization for when no threats are detected."""
        
        fig, ax = plt.subplots(figsize=(10, 6))
        
        # Create "all clear" visualization
        ax.text(0.5, 0.6, '✅ ALL CLEAR', 
                horizontalalignment='center', verticalalignment='center',
                fontsize=48, fontweight='bold', color='green',
                transform=ax.transAxes)
        
        ax.text(0.5, 0.4, 'No Security Threats Detected', 
                horizontalalignment='center', verticalalignment='center',
                fontsize=20, color='darkgreen',
                transform=ax.transAxes)
        
        ax.text(0.5, 0.2, 'Your network appears to be secure', 
                horizontalalignment='center', verticalalignment='center',
                fontsize=14, color='gray',
                transform=ax.transAxes)
        
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1)
        ax.axis('off')
        
        plt.tight_layout()
        
        # Save chart
        safe_path = output_path / "security_status_clear.png"
        plt.savefig(safe_path, dpi=self.dpi, bbox_inches='tight')
        plt.close()
        
        return str(safe_path)