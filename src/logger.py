"""Professional logging system for Network Log Analyzer."""

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from rich.logging import RichHandler
from rich.console import Console


def setup_logging(verbose: bool = False, log_file: str = "analyzer.log") -> logging.Logger:
    """Setup comprehensive logging system.
    
    Args:
        verbose: Enable verbose/debug logging
        log_file: Path to log file
        
    Returns:
        Configured logger instance
    """
    
    # Create logger
    logger = logging.getLogger("NetworkLogAnalyzer")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    
    # Clear any existing handlers
    logger.handlers.clear()
    
    # Console handler with Rich formatting
    console = Console()
    console_handler = RichHandler(
        console=console,
        show_time=True,
        show_path=verbose,
        markup=True,
        rich_tracebacks=True
    )
    
    console_level = logging.DEBUG if verbose else logging.INFO
    console_handler.setLevel(console_level)
    
    # Console format
    console_format = logging.Formatter(
        fmt="%(message)s",
        datefmt="[%X]"
    )
    console_handler.setFormatter(console_format)
    
    # File handler with rotation
    log_path = Path(log_file)
    log_path.parent.mkdir(exist_ok=True)
    
    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=10*1024*1024,  # 10MB
        backupCount=5
    )
    file_handler.setLevel(logging.DEBUG)
    
    # File format
    file_format = logging.Formatter(
        fmt='%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    file_handler.setFormatter(file_format)
    
    # Add handlers
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    
    # Prevent propagation to root logger
    logger.propagate = False
    
    return logger


def get_logger(name: str = None) -> logging.Logger:
    """Get logger instance for a specific module.
    
    Args:
        name: Logger name (typically __name__)
        
    Returns:
        Logger instance
    """
    if name is None:
        name = "NetworkLogAnalyzer"
    
    return logging.getLogger(f"NetworkLogAnalyzer.{name}")


class PerformanceLogger:
    """Performance monitoring and logging."""
    
    def __init__(self, logger: logging.Logger = None):
        self.logger = logger or get_logger("Performance")
    
    def log_performance_metrics(self, operation: str, duration: float, 
                              memory_used: float, events_processed: int):
        """Log performance metrics."""
        
        events_per_second = events_processed / duration if duration > 0 else 0
        
        self.logger.info(
            f"Performance - {operation}: "
            f"Duration={duration:.2f}s, "
            f"Memory={memory_used:.1f}MB, "
            f"Events={events_processed:,}, "
            f"Speed={events_per_second:.0f} events/sec"
        )
    
    def log_memory_usage(self, operation: str, memory_mb: float):
        """Log memory usage."""
        self.logger.debug(f"Memory usage during {operation}: {memory_mb:.1f} MB")
    
    def log_processing_stats(self, stats: dict):
        """Log detailed processing statistics."""
        self.logger.info(f"Processing stats: {stats}")


# Security event logger
class SecurityEventLogger:
    """Specialized logger for security events."""
    
    def __init__(self, logger: logging.Logger = None):
        self.logger = logger or get_logger("Security")
    
    def log_threat_detected(self, ip: str, threat_type: str, severity: str, details: dict):
        """Log detected security threats."""
        
        self.logger.warning(
            f"THREAT DETECTED - IP: {ip}, Type: {threat_type}, "
            f"Severity: {severity}, Details: {details}"
        )
    
    def log_analysis_summary(self, summary: dict):
        """Log analysis summary."""
        
        threat_level = summary.get('threat_level', 'none')
        threats_count = summary.get('threats_detected', 0)
        
        if threat_level in ['high', 'critical']:
            log_level = logging.ERROR
        elif threat_level == 'medium':
            log_level = logging.WARNING
        else:
            log_level = logging.INFO
        
        self.logger.log(
            log_level,
            f"Analysis Summary - Threat Level: {threat_level}, "
            f"Threats Detected: {threats_count}, "
            f"Events Analyzed: {summary.get('total_events_analyzed', 0)}"
        )
    
    def log_file_processing(self, filename: str, events_count: int, processing_time: float):
        """Log file processing information."""
        
        self.logger.info(
            f"Processed log file: {filename}, "
            f"Events: {events_count:,}, "
            f"Time: {processing_time:.2f}s"
        )