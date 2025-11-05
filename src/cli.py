#!/usr/bin/env python3
"""
Network Log Analyzer CLI
Firewall log analysis and threat detection tool.
"""

import click
import sys
import time
import psutil
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.syntax import Syntax
from rich.tree import Tree
from rich.text import Text

# Import our modules
sys.path.append(str(Path(__file__).parent))
from parser import parse_firewall_log
from advanced_analyzer import ThreatAnalyzer
from config_manager import ConfigManager
from advanced_visualizer import SecurityVisualizer
from logger import setup_logging


class NetworkLogAnalyzerCLI:
    """Command line interface for log analysis."""
    
    def __init__(self):
        self.console = Console()
        self.config = ConfigManager()
        self.analyzer = ThreatAnalyzer(self.config)
        self.visualizer = SecurityVisualizer()
        
    def print_banner(self):
        """Display application header."""
        banner = """
    ┌─────────────────────────────────────────────────────┐
    │             Network Log Analyzer v1.0              │
    │                 Security Analysis                   │
    └─────────────────────────────────────────────────────┘
        """
        
        self.console.print(Panel(
            banner,
            style="bold cyan",
            border_style="blue"
        ))
    
    def analyze_log_file(self, log_file: str, output_dir: str = ".", 
                        config_file: Optional[str] = None, verbose: bool = False):
        """Main analysis workflow with rich progress display."""
        
        # Setup logging
        logger = setup_logging(verbose)
        
        # Display banner
        self.print_banner()
        
        # Initialize performance monitoring
        start_time = time.time()
        process = psutil.Process()
        initial_memory = process.memory_info().rss / 1024 / 1024  # MB
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=self.console
        ) as progress:
            
            # Task 1: Load configuration
            config_task = progress.add_task("Loading configuration...", total=1)
            if config_file:
                self.config = ConfigManager(config_file)
            progress.update(config_task, advance=1)
            
            # Task 2: Parse log file
            parse_task = progress.add_task("Parsing log file...", total=1)
            try:
                events = parse_firewall_log(log_file)
                progress.update(parse_task, advance=1)
                
                if not events:
                    self.console.print("[red]❌ No events found in log file![/red]")
                    return
                    
            except FileNotFoundError:
                self.console.print(f"[red]❌ Log file not found: {log_file}[/red]")
                return
            except Exception as e:
                self.console.print(f"[red]❌ Error parsing log file: {str(e)}[/red]")
                return
            
            # Task 3: Threat analysis
            analysis_task = progress.add_task("Analyzing threats...", total=1)
            results = self.analyzer.analyze_threats(events)
            progress.update(analysis_task, advance=1)
            
            # Task 4: Generate visualizations
            viz_task = progress.add_task("Creating visualizations...", total=1)
            chart_files = self.visualizer.create_comprehensive_report(
                results, output_dir
            )
            progress.update(viz_task, advance=1)
            
            # Task 5: Generate reports
            report_task = progress.add_task("Generating reports...", total=1)
            self._save_results(results, output_dir)
            progress.update(report_task, advance=1)
        
        # Calculate performance metrics
        end_time = time.time()
        final_memory = process.memory_info().rss / 1024 / 1024  # MB
        execution_time = end_time - start_time
        memory_used = final_memory - initial_memory
        
        # Display results
        self._display_results(results, execution_time, memory_used, len(events))
        
        # Display file outputs  
        self._display_outputs(output_dir, chart_files)
        
        # Save organized output
        self._organize_output_files(output_dir, chart_files, results)
    
    def _display_results(self, results: dict, execution_time: float, 
                        memory_used: float, total_events: int):
        """Display analysis results in a professional format."""
        
        threats = results.get('threats', {})
        summary = results.get('summary', {})
        
        # Performance Panel
        perf_table = Table(show_header=False, box=None)
        perf_table.add_row("Execution Time:", f"{execution_time:.2f} seconds")
        perf_table.add_row("Memory Used:", f"{memory_used:.1f} MB")
        perf_table.add_row("Events Processed:", f"{total_events:,}")
        perf_table.add_row("Processing Rate:", f"{total_events/execution_time:.0f} events/sec")
        
        self.console.print(Panel(
            perf_table,
            title="Performance Summary",
            style="green"
        ))
        
        # Threat Summary Panel
        threat_level = summary.get('threat_level', 'none').upper()
        threat_color = {
            'NONE': 'green',
            'LOW': 'yellow', 
            'MEDIUM': 'orange',
            'HIGH': 'red',
            'CRITICAL': 'bright_red'
        }.get(threat_level, 'white')
        
        summary_table = Table(show_header=False, box=None)
        summary_table.add_row("Overall Risk Level:", 
                             f"[{threat_color}]{threat_level}[/{threat_color}]")
        summary_table.add_row("Suspicious IPs Found:", 
                             f"{summary.get('threats_detected', 0)}")
        summary_table.add_row("Blocked Connections:", 
                             f"{summary.get('denied_events', 0)}")
        summary_table.add_row("Unique Sources:", 
                             f"{summary.get('unique_source_ips', 0)}")
        
        self.console.print(Panel(
            summary_table,
            title="Analysis Results",
            style=threat_color
        ))
        
        if threats:
            self._display_threat_details(threats)
        else:
            self.console.print(Panel(
                "[green]No suspicious activity detected in this log file.[/green]",
                title="Security Status: CLEAR",
                style="green"
            ))
    
    def _display_threat_details(self, threats: dict):
        """Display detailed threat information."""
        
        # Create threat table
        threat_table = Table(
            title="Detected Threats",
            show_header=True,
            header_style="bold red"
        )
        
        threat_table.add_column("Source IP", style="cyan", no_wrap=True)
        threat_table.add_column("Type", style="magenta")
        threat_table.add_column("Score", style="red", justify="center")
        threat_table.add_column("Events", justify="center")
        threat_table.add_column("Priority", justify="center")
        
        for ip, data in sorted(threats.items(), 
                              key=lambda x: x[1].get('risk_score', 0), 
                              reverse=True):
            
            threat_types = ", ".join(data.get('threat_types', ['unknown']))
            risk_score = data.get('risk_score', 0)
            failed_attempts = data.get('failed_attempts', 0)
            severity = data.get('severity', 'unknown').upper()
            
            # Color severity
            severity_color = {
                'LOW': 'green',
                'MEDIUM': 'yellow', 
                'HIGH': 'red',
                'CRITICAL': 'bright_red'
            }.get(severity, 'white')
            
            threat_table.add_row(
                ip,
                threat_types,
                f"{risk_score}",
                f"{failed_attempts}",
                f"[{severity_color}]{severity}[/{severity_color}]"
            )
        
        self.console.print(threat_table)
        
        # Show top threat details
        if threats:
            top_threat_ip = max(threats.keys(), 
                               key=lambda x: threats[x].get('risk_score', 0))
            self._display_top_threat_details(top_threat_ip, threats[top_threat_ip])
    
    def _display_top_threat_details(self, ip: str, threat_data: dict):
        """Show details for highest risk IP address."""
        
        details_tree = Tree(f"Top Threat: [red]{ip}[/red]")
        
        # Risk info
        risk_branch = details_tree.add("Risk Details")
        risk_branch.add(f"Score: {threat_data.get('risk_score', 0)}/100")
        risk_branch.add(f"Level: {threat_data.get('severity', 'unknown').title()}")
        risk_branch.add(f"Classification: {threat_data.get('ip_classification', 'unknown').title()}")
        
        # Activity details  
        attack_branch = details_tree.add("Activity")
        activity_types = threat_data.get('threat_types', [])
        friendly_types = []
        for activity in activity_types:
            if activity == 'brute_force':
                friendly_types.append('Brute Force Attack')
            elif activity == 'port_scan':
                friendly_types.append('Port Scanning')
            elif activity == 'automated_attack':
                friendly_types.append('Automated Activity') 
            elif activity == 'geographic_anomaly':
                friendly_types.append('Suspicious Location')
            else:
                friendly_types.append(activity.replace('_', ' ').title())
        
        attack_branch.add(f"Activity Type: {', '.join(friendly_types)}")
        attack_branch.add(f"Connection Attempts: {threat_data.get('failed_attempts', 0)}")
        if 'unique_ports' in threat_data:
            attack_branch.add(f"Target Ports: {threat_data.get('unique_ports', 0)}")
        
        # Temporal information
        if 'first_seen' in threat_data:
            temporal_branch = details_tree.add("Timeline Information")
            first_seen = threat_data.get('first_seen', 'N/A')
            last_seen = threat_data.get('last_seen', 'N/A')
            
            # Format timestamps to be more readable
            if first_seen != 'N/A':
                try:
                    from datetime import datetime
                    dt = datetime.fromisoformat(first_seen.replace('Z', '+00:00'))
                    first_seen = dt.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    pass
            
            if last_seen != 'N/A':
                try:
                    dt = datetime.fromisoformat(last_seen.replace('Z', '+00:00'))
                    last_seen = dt.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    pass
                    
            temporal_branch.add(f"First Detected: {first_seen}")
            temporal_branch.add(f"Last Activity: {last_seen}")
            
            if 'attack_duration_seconds' in threat_data:
                duration = threat_data['attack_duration_seconds']
                if duration < 60:
                    duration_str = f"{duration:.0f} seconds"
                elif duration < 3600:
                    duration_str = f"{duration/60:.1f} minutes"
                else:
                    duration_str = f"{duration/3600:.1f} hours"
                temporal_branch.add(f"Total Duration: {duration_str}")
        
        self.console.print(Panel(
            details_tree,
            title="Detailed Analysis - Highest Priority Threat",
            style="red"
        ))
    
    def _display_outputs(self, output_dir: str, chart_files: list):
        """Display information about generated output files."""
        
        files_tree = Tree("Generated Reports")
        
        # Reports folder
        reports_branch = files_tree.add("reports/")
        reports_branch.add("security_analysis.json - Complete technical details")
        reports_branch.add("threats_summary.csv - Spreadsheet format")
        
        # Charts folder  
        charts_branch = files_tree.add("charts/")
        for chart_file in chart_files:
            chart_name = Path(chart_file).name
            if 'dashboard' in chart_name:
                charts_branch.add("executive_summary.png - Management overview")
            elif 'risk' in chart_name:
                charts_branch.add("risk_distribution.png - Detailed analysis") 
            elif 'timeline' in chart_name:
                charts_branch.add("attack_timeline.png - Time-based view")
            elif 'interactive' in chart_name:
                charts_branch.add("interactive_map.html - Web dashboard")
        
        self.console.print(Panel(
            files_tree,
            title=f"Output Location: {output_dir}",
            style="blue"
        ))
    
    def _organize_output_files(self, output_dir: str, chart_files: list, results: dict):
        """Organize output files into proper structure."""
        from pathlib import Path
        import shutil
        import json
        
        output_path = Path(output_dir)
        
        # Create organized folder structure
        reports_dir = output_path / "reports"
        charts_dir = output_path / "charts"  
        reports_dir.mkdir(exist_ok=True)
        charts_dir.mkdir(exist_ok=True)
        
        # Move and rename files appropriately
        try:
            # Move JSON report
            if (output_path / "security_report.json").exists():
                shutil.move(
                    str(output_path / "security_report.json"),
                    str(reports_dir / "security_analysis.json")
                )
            
            # Move CSV file
            if (output_path / "threats_summary.csv").exists():
                shutil.move(
                    str(output_path / "threats_summary.csv"), 
                    str(reports_dir / "threats_summary.csv")
                )
            
            # Move and rename chart files
            for chart_file in chart_files:
                chart_path = Path(chart_file)
                if chart_path.exists():
                    if 'dashboard' in chart_path.name:
                        new_name = "executive_summary.png"
                    elif 'risk' in chart_path.name:
                        new_name = "risk_distribution.png"
                    elif 'timeline' in chart_path.name:
                        new_name = "attack_timeline.png"
                    elif 'interactive' in chart_path.name:
                        new_name = "interactive_dashboard.html"
                    else:
                        new_name = chart_path.name
                    
                    shutil.move(str(chart_path), str(charts_dir / new_name))
            
            # Create summary README
            readme_content = f"""# Network Security Analysis Report
Generated: {results.get('analysis_metadata', {}).get('analysis_timestamp', 'Unknown')}

## Summary
- Total Events Analyzed: {results.get('summary', {}).get('total_events_analyzed', 0):,}
- Suspicious IPs Found: {results.get('summary', {}).get('threats_detected', 0)}
- Overall Risk Level: {results.get('summary', {}).get('threat_level', 'Unknown').upper()}

## Files Generated
- reports/security_analysis.json - Complete technical analysis
- reports/threats_summary.csv - Data in spreadsheet format  
- charts/executive_summary.png - Visual overview for management
- charts/risk_distribution.png - Detailed risk analysis
- charts/interactive_dashboard.html - Web-based analysis tool

## How to Use
1. Review executive_summary.png for quick overview
2. Check security_analysis.json for technical details
3. Open interactive_dashboard.html in web browser for detailed analysis
4. Import threats_summary.csv into Excel for further analysis
"""
            
            with open(output_path / "README.txt", "w") as f:
                f.write(readme_content)
                
        except Exception as e:
            # If file organization fails, continue silently
            pass
    
    def _save_results(self, results: dict, output_dir: str):
        """Save analysis results to files."""
        import json
        import pandas as pd
        from pathlib import Path
        
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        # Save detailed JSON report
        with open(output_path / "security_report.json", "w") as f:
            json.dump(results, f, indent=2, default=str)
        
        # Save CSV summary
        if results.get('threats'):
            threats_df = pd.DataFrame.from_dict(results['threats'], orient='index')
            threats_df.to_csv(output_path / "threats_summary.csv")


@click.command()
@click.argument('log_file', type=click.Path(exists=True))
@click.option('--output', '-o', default=".", help="Output directory for reports and charts")
@click.option('--config', '-c', help="Path to configuration file")
@click.option('--threshold', '-t', type=int, help="Detection threshold (overrides config)")
@click.option('--verbose', '-v', is_flag=True, help="Enable verbose logging")
@click.option('--format', type=click.Choice(['json', 'csv', 'both']), 
              default='both', help="Output format")
def analyze(log_file, output, config, threshold, verbose, format):
    """
    NETWORK LOG ANALYZER - Security Analysis Tool
    
    Analyze network firewall logs to identify security threats,
    unauthorized access attempts, and suspicious network activities.
    
    Example:
        python analyzer.py firewall.log --output ./reports --verbose
    """
    
    cli = NetworkLogAnalyzerCLI()
    
    # Override threshold if provided
    if threshold:
        cli.config.config['detection']['brute_force_threshold'] = threshold
    
    cli.analyze_log_file(log_file, output, config, verbose)


if __name__ == '__main__':
    analyze()