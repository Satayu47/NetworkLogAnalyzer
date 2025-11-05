# Network Log Analyzer - Quick Start Guide

## Basic Usage

### 1. Simple Analysis
```bash
python analyzer.py logs/firewall.log
```

### 2. Organized Output (Recommended)
```bash
python analyzer.py logs/firewall.log --output analysis_results
```
This creates a clean folder structure:
- analysis_results/reports/ (JSON and CSV files)
- analysis_results/charts/ (Visual reports) 
- analysis_results/README.txt (Summary)

### 3. Adjust Sensitivity
```bash
# More sensitive (detects smaller attacks)
python analyzer.py logs/firewall.log --threshold 2

# Less sensitive (only major attacks)  
python analyzer.py logs/firewall.log --threshold 10
```

### 4. Detailed Information
```bash
python analyzer.py logs/firewall.log --verbose
```

## What You Get

### Reports Folder
- **security_analysis.json** - Complete technical details for developers/analysts
- **threats_summary.csv** - Simple spreadsheet format for Excel

### Charts Folder  
- **executive_summary.png** - Quick overview chart for management
- **risk_distribution.png** - Detailed risk analysis charts
- **attack_timeline.png** - Timeline of suspicious activities
- **interactive_dashboard.html** - Web-based interactive analysis

## Understanding Results

### Risk Levels
- **LOW** - Minor suspicious activity, monitor
- **MEDIUM** - Notable threats, investigate  
- **HIGH** - Serious threats, take action
- **CRITICAL** - Immediate security response needed

### Activity Types
- **Brute Force Attack** - Repeated login attempts
- **Port Scanning** - Systematic port probing
- **Automated Activity** - Bot/script behavior
- **Suspicious Location** - Unusual geographic source

## Tips for Real Use

1. **Daily Monitoring**: Run on daily firewall logs
2. **Archive Results**: Save reports in dated folders  
3. **Share Charts**: Use executive_summary.png for management reports
4. **Investigation**: Use interactive_dashboard.html for detailed analysis
5. **Trending**: Compare results over time to spot patterns

## For Your Portfolio/Interview

When demonstrating this tool:
1. Show the clean, organized output structure
2. Explain the different report formats for different audiences  
3. Highlight the professional visualization capabilities
4. Mention the configurable detection thresholds
5. Demonstrate both CLI and file outputs