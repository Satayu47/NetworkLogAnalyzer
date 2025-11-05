# 📚 User Guide - Network Log Analyzer

## Table of Contents
1. [Getting Started](#getting-started)
2. [Basic Usage](#basic-usage)
3. [Advanced Configuration](#advanced-configuration)
4. [Understanding Results](#understanding-results)
5. [Best Practices](#best-practices)
6. [Troubleshooting](#troubleshooting)

---

## Getting Started

### System Requirements
- **Python**: 3.8+ (recommended: 3.11+)
- **Memory**: Minimum 2GB RAM (8GB+ for large datasets)
- **Storage**: 1GB free space for reports and logs
- **OS**: Windows 10+, macOS 10.15+, or Linux (Ubuntu 18.04+)

### Installation Steps

1. **Download and Setup**
```bash
git clone https://github.com/satayu/NetworkLogAnalyzer.git
cd NetworkLogAnalyzer
```

2. **Create Virtual Environment** (Recommended)
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS/Linux  
source venv/bin/activate
```

3. **Install Dependencies**
```bash
pip install -r requirements.txt
```

4. **Verify Installation**
```bash
python src/cli.py --help
```

---

## Basic Usage

### Simple Analysis
```bash
# Analyze a log file
python src/cli.py logs/firewall.log
```

### Common Options
```bash
# Specify output directory
python src/cli.py logs/firewall.log --output ./security_reports

# Adjust detection sensitivity
python src/cli.py logs/firewall.log --threshold 3

# Enable verbose output
python src/cli.py logs/firewall.log --verbose

# Use custom configuration
python src/cli.py logs/firewall.log --config config/strict_rules.yaml
```

### Output Formats
```bash
# JSON only
python src/cli.py logs/firewall.log --format json

# CSV only  
python src/cli.py logs/firewall.log --format csv

# Both formats (default)
python src/cli.py logs/firewall.log --format both
```

---

## Advanced Configuration

### Configuration File Structure (`config/config.yaml`)

```yaml
# Detection Thresholds
detection:
  brute_force_threshold: 5      # Failed attempts to trigger alert
  port_scan_threshold: 5        # Different ports to trigger alert
  time_window_minutes: 60       # Time window for analysis
  
  # Whitelisted networks (no alerts)
  whitelist_ips:
    - "192.168.1.0/24"         # Internal network
    - "10.0.0.0/8"             # Private networks
    - "172.16.0.0/12"          # Private networks

# Threat Classification
threat_levels:
  low: 
    failed_attempts: [1, 4]
    ports_targeted: [1, 2]
  medium:
    failed_attempts: [5, 15] 
    ports_targeted: [3, 10]
  high:
    failed_attempts: [16, 50]
    ports_targeted: [11, 25]
  critical:
    failed_attempts: [51, 999999]
    ports_targeted: [26, 999999]

# Performance Settings
performance:
  max_memory_mb: 512           # Maximum memory usage
  batch_size: 10000            # Events per batch
  enable_parallel: true        # Parallel processing
  max_workers: 4               # CPU cores to use
```

### Custom Detection Rules

Create environment-specific configurations:

#### **High-Security Environment** (`config/strict.yaml`)
```yaml
detection:
  brute_force_threshold: 2     # Very sensitive
  port_scan_threshold: 3       
  time_window_minutes: 30      # Shorter window

threat_levels:
  medium:
    failed_attempts: [2, 5]    # Lower thresholds
    ports_targeted: [2, 4]
```

#### **High-Traffic Environment** (`config/enterprise.yaml`)
```yaml
detection:
  brute_force_threshold: 10    # Less sensitive
  port_scan_threshold: 8       
  time_window_minutes: 120     # Longer window

performance:
  max_memory_mb: 2048          # More memory
  batch_size: 50000            # Larger batches
  max_workers: 8               # More parallel processing
```

---

## Understanding Results

### CLI Output Interpretation

#### **Performance Metrics**
```
⚡ Performance Metrics
⏱️  Execution Time: 3.47 seconds
💾 Memory Used: 127.3 MB  
📊 Events Processed: 42,156
🔍 Events/Second: 12,150
```
- **Execution Time**: Total analysis duration
- **Memory Used**: Peak memory consumption
- **Events/Second**: Processing throughput

#### **Security Summary**  
```
📊 Security Summary
🎯 Threat Level: MEDIUM
🚨 Threats Detected: 3
📈 Denied Events: 1,247
🌐 Unique Source IPs: 156
```
- **Threat Level**: Overall security assessment (NONE/LOW/MEDIUM/HIGH/CRITICAL)
- **Threats Detected**: Number of suspicious IPs identified
- **Denied Events**: Total blocked connection attempts
- **Unique Source IPs**: Distinct source addresses

#### **Threat Details Table**
```
🚨 Detected Threats
┏━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ IP Address    ┃ Threat Types       ┃ Risk Score ┃ Failed Attempts ┃ Severity   ┃
┡━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ 203.0.113.10  │ brute_force        │     85     │       47        │    HIGH    │
│ 198.51.100.7  │ port_scan          │     72     │       23        │   MEDIUM   │
│ 89.248.172.16 │ automated_attack   │     68     │       15        │   MEDIUM   │
└───────────────┴────────────────────┴────────────┴─────────────────┴────────────┘
```

### Generated Reports

#### **JSON Report** (`security_report.json`)
```json
{
  "summary": {
    "total_events_analyzed": 42156,
    "unique_source_ips": 156, 
    "denied_events": 1247,
    "threats_detected": 3,
    "threat_level": "medium"
  },
  "threats": {
    "203.0.113.10": {
      "threat_types": ["brute_force"],
      "risk_score": 85,
      "failed_attempts": 47,
      "unique_ports": 3,
      "severity": "high",
      "first_seen": "2025-11-05T10:01:15",
      "last_seen": "2025-11-05T10:45:22"
    }
  }
}
```

#### **CSV Summary** (`threats_summary.csv`)
```csv
IP,Risk_Score,Failed_Attempts,Threat_Types,Severity,First_Seen
203.0.113.10,85,47,brute_force,high,2025-11-05T10:01:15
198.51.100.7,72,23,port_scan,medium,2025-11-05T10:03:30
```

### Visual Reports

#### **Executive Dashboard** (`threat_dashboard.png`)
- Threat type distribution (pie chart)
- Risk score histogram  
- Top threats by risk score
- Severity breakdown (donut chart)

#### **Risk Analysis** (`risk_analysis.png`)
- Risk vs. attack intensity scatter plot
- Risk distribution by severity (box plot)

#### **Interactive Map** (`interactive_threat_map.html`) 
- Bubble chart with hover details
- Filterable by severity and threat type
- Zoomable and exportable

---

## Best Practices

### Log File Preparation

#### **Supported Formats**
```bash
# Standard format (recommended)
2025-11-05 10:01:15 DENY TCP 203.0.113.10 192.168.1.10 22

# Cisco ASA format  
%ASA-4-106023: Deny TCP from 203.0.113.10/2345 to 192.168.1.10/22

# pfSense format
Nov 5 10:01:15 pf: DENY TCP 203.0.113.10 -> 192.168.1.10:22
```

#### **File Size Recommendations**
- **Small**: <10MB (instant analysis)
- **Medium**: 10MB-100MB (few seconds)  
- **Large**: 100MB-1GB (under 1 minute)
- **Very Large**: >1GB (use batch processing)

### Performance Optimization

#### **For Large Files**
```bash
# Increase memory allocation
export ANALYZER_MAX_MEMORY=2048

# Use more CPU cores
python src/cli.py large_file.log --config config/performance.yaml

# Process in chunks
split -l 100000 huge_file.log chunk_
for chunk in chunk_*; do
    python src/cli.py $chunk --output reports/
done
```

#### **Memory Management**
```yaml
# In config/config.yaml
performance:
  max_memory_mb: 1024          # Adjust based on system
  batch_size: 20000            # Larger batches = more memory
  enable_parallel: true        # Use multiple cores
  max_workers: 4               # CPU cores - 1
```

### Security Configuration

#### **Production Environment**
```yaml
detection:
  brute_force_threshold: 5     # Balanced sensitivity
  port_scan_threshold: 5       
  time_window_minutes: 60      

  whitelist_ips:
    - "192.168.0.0/16"         # All internal networks
    - "10.0.0.0/8"             
    - "172.16.0.0/12"
    # Add your legitimate scanner IPs
    - "vulnerability.scanner.ip"
```

#### **Development/Testing**
```yaml  
detection:
  brute_force_threshold: 2     # More sensitive for testing
  port_scan_threshold: 3
  
logging:
  level: "DEBUG"               # Detailed logs
  file: "debug_analyzer.log"
```

---

## Troubleshooting

### Common Issues

#### **"No events found in log file"**
```bash
# Check log format
head -5 your_log_file.log

# Try with verbose output
python src/cli.py your_log_file.log --verbose

# Verify file permissions
ls -la your_log_file.log
```

#### **Memory errors with large files**
```bash
# Reduce batch size
python src/cli.py large_file.log --config config/low_memory.yaml

# Or split the file
split -l 50000 large_file.log smaller_chunk_
```

#### **No threats detected in known bad logs**
```bash
# Lower detection threshold
python src/cli.py suspicious.log --threshold 1

# Check whitelist configuration
grep -A 10 whitelist_ips config/config.yaml

# Enable debug logging
python src/cli.py suspicious.log --verbose
```

### Debug Mode

Enable comprehensive debugging:
```bash
# Full debug output
python src/cli.py problem_file.log --verbose --config config/debug.yaml

# Check log file for details
tail -f analyzer.log
```

### Performance Issues

#### **Slow Processing**
```bash
# Check system resources
htop # or Task Manager on Windows

# Use performance config
python src/cli.py slow_file.log --config config/performance.yaml

# Monitor memory usage  
python src/cli.py large_file.log --verbose | grep "Memory"
```

#### **High Memory Usage**
```yaml
# Reduce memory usage in config
performance:
  max_memory_mb: 256           # Lower limit
  batch_size: 5000             # Smaller batches
  enable_parallel: false       # Disable parallel processing
```

### Getting Help

1. **Check Documentation**: Review this guide and API documentation
2. **Run Tests**: `python -m pytest tests/ -v` to verify installation
3. **Enable Logging**: Use `--verbose` flag for detailed output
4. **Check Issues**: Review common problems in GitHub issues
5. **Contact Support**: Email satayu.ims@gmail.com with log files and error messages

---

## Advanced Usage Examples

### Automated Monitoring Script
```bash
#!/bin/bash
# Daily security analysis

LOG_DIR="/var/log/firewall"
REPORT_DIR="/var/log/security/reports"
DATE=$(date +%Y-%m-%d)

python src/cli.py \
    $LOG_DIR/firewall-$DATE.log \
    --output $REPORT_DIR/$DATE \
    --config config/production.yaml \
    --format both

# Send email alert if high threats detected
if grep -q "HIGH\|CRITICAL" $REPORT_DIR/$DATE/security_report.json; then
    mail -s "Security Alert - $DATE" security@company.com < $REPORT_DIR/$DATE/security_report.json
fi
```

### Integration with SIEM
```python
# Custom integration script
import json
from src.advanced_analyzer import ThreatAnalyzer
from src.parser import FirewallLogParser

def analyze_and_forward_to_siem(log_file):
    # Parse and analyze
    parser = FirewallLogParser()
    analyzer = ThreatAnalyzer()
    
    events = parser.parse_file(log_file)
    results = analyzer.analyze_threats(events)
    
    # Forward high-risk threats to SIEM
    for ip, threat in results['threats'].items():
        if threat['risk_score'] > 70:
            send_to_splunk({
                'source_ip': ip,
                'risk_score': threat['risk_score'],
                'threat_types': threat['threat_types'],
                'timestamp': threat.get('first_seen')
            })

if __name__ == "__main__":
    analyze_and_forward_to_siem('/var/log/firewall.log')
```

This completes the comprehensive user guide for the Network Log Analyzer!