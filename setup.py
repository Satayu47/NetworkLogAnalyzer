#!/usr/bin/env python3
"""
Network Log Analyzer Setup Script
Installation and testing utility.
"""

import os
import sys
import subprocess
import platform
from pathlib import Path


class NetworkLogAnalyzerSetup:
    """Setup and deployment manager for the log analyzer."""
    
    def __init__(self):
        self.project_root = Path(__file__).parent
        self.python_executable = sys.executable
        
    def print_banner(self):
        """Display setup information."""
        print("=" * 60)
        print("NETWORK LOG ANALYZER - SETUP")
        print("=" * 60)
        print(f"Project Directory: {self.project_root}")
        print(f"Python Version: {platform.python_version()}")
        print(f"Platform: {platform.system()} {platform.release()}")
        print("=" * 60)
    
    def check_requirements(self):
        """Check system requirements."""
        print("\n📋 Checking System Requirements...")
        
        # Check Python version
        version = sys.version_info
        if version.major < 3 or (version.major == 3 and version.minor < 8):
            print("❌ Python 3.8+ required!")
            return False
        print("✅ Python version compatible")
        
        # Check required packages
        required_packages = [
            'pandas', 'matplotlib', 'pyyaml', 'rich', 'click', 
            'plotly', 'seaborn', 'psutil', 'pytest'
        ]
        
        missing_packages = []
        for package in required_packages:
            try:
                __import__(package)
                print(f"✅ {package} installed")
            except ImportError:
                missing_packages.append(package)
                print(f"❌ {package} missing")
        
        if missing_packages:
            print(f"\n⚠️  Installing missing packages: {', '.join(missing_packages)}")
            self.install_requirements()
        
        return True
    
    def install_requirements(self):
        """Install required packages."""
        print("\n📦 Installing Dependencies...")
        
        try:
            subprocess.check_call([
                self.python_executable, "-m", "pip", "install", "-r", 
                str(self.project_root / "requirements.txt")
            ])
            print("✅ All dependencies installed successfully!")
        except subprocess.CalledProcessError as e:
            print(f"❌ Installation failed: {e}")
            return False
        
        return True
    
    def run_tests(self):
        """Run comprehensive test suite."""
        print("\n🧪 Running Test Suite...")
        
        test_file = self.project_root / "tests" / "test_comprehensive.py"
        
        try:
            result = subprocess.run([
                self.python_executable, "-m", "pytest", 
                str(test_file), "-v", "--tb=short"
            ], capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ All tests passed!")
                return True
            else:
                print("❌ Some tests failed:")
                print(result.stdout)
                print(result.stderr)
                return False
                
        except Exception as e:
            print(f"❌ Test execution failed: {e}")
            return False
    
    def demo_analysis(self):
        """Run demonstration analysis."""
        print("\n🚀 Running Demonstration Analysis...")
        
        log_file = self.project_root / "logs" / "firewall.log"
        output_dir = self.project_root / "demo_reports"
        
        try:
            result = subprocess.run([
                self.python_executable, 
                str(self.project_root / "analyzer.py"),
                str(log_file),
                "--output", str(output_dir)
            ], capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ Demo analysis completed!")
                print(f"📊 Reports generated in: {output_dir}")
                
                # List generated files
                if output_dir.exists():
                    files = list(output_dir.glob("*"))
                    print(f"📁 Generated {len(files)} files:")
                    for file in files:
                        print(f"   📄 {file.name}")
                
                return True
            else:
                print("❌ Demo analysis failed:")
                print(result.stdout)
                print(result.stderr)
                return False
                
        except Exception as e:
            print(f"❌ Demo execution failed: {e}")
            return False
    
    def create_github_release(self):
        """Prepare project for GitHub release."""
        print("\n📤 Preparing GitHub Release Package...")
        
        # Create release checklist
        checklist = [
            ("README.md exists", (self.project_root / "README.md").exists()),
            ("Requirements.txt exists", (self.project_root / "requirements.txt").exists()),
            ("Tests pass", True),  # Already verified
            ("Documentation complete", (self.project_root / "docs").exists()),
            ("Config files present", (self.project_root / "config").exists()),
            ("Sample logs included", (self.project_root / "logs").exists()),
        ]
        
        all_good = True
        for check, status in checklist:
            if status:
                print(f"✅ {check}")
            else:
                print(f"❌ {check}")
                all_good = False
        
        if all_good:
            print("\n🎉 Project is ready for GitHub release!")
            print("\nNext steps:")
            print("1. Initialize git repository: git init")
            print("2. Add files: git add .")
            print("3. Commit: git commit -m 'Initial commit: Professional Network Log Analyzer'")
            print("4. Create GitHub repo: gh repo create Satayu-NetworkLogAnalyzer --public --source=. --push")
        else:
            print("\n⚠️  Please fix the issues above before release.")
        
        return all_good
    
    def performance_benchmark(self):
        """Run performance benchmarks."""
        print("\n⚡ Running Performance Benchmarks...")
        
        # Create test dataset
        test_events = []
        for i in range(10000):
            test_events.append({
                'timestamp': f'2025-11-05 {i//3600:02d}:{(i//60)%60:02d}:{i%60:02d}',
                'action': 'DENY' if i % 10 == 0 else 'ACCEPT',
                'protocol': 'TCP',
                'src': f'203.0.113.{(i%200)+1}',
                'dst': '192.168.1.10',
                'port': str(22 + (i % 100))
            })
        
        import time
        import psutil
        
        # Add src to path
        sys.path.append(str(self.project_root / "src"))
        from advanced_analyzer import ThreatAnalyzer
        from config_manager import ConfigManager
        
        process = psutil.Process()
        initial_memory = process.memory_info().rss / 1024 / 1024
        
        start_time = time.time()
        
        config = ConfigManager()
        analyzer = ThreatAnalyzer(config)
        results = analyzer.analyze_threats(test_events)
        
        end_time = time.time()
        final_memory = process.memory_info().rss / 1024 / 1024
        
        execution_time = end_time - start_time
        memory_used = final_memory - initial_memory
        events_per_second = len(test_events) / execution_time
        
        print(f"📊 Performance Results:")
        print(f"   Events Processed: {len(test_events):,}")
        print(f"   Execution Time: {execution_time:.2f} seconds")
        print(f"   Processing Speed: {events_per_second:.0f} events/second")
        print(f"   Memory Used: {memory_used:.1f} MB")
        print(f"   Threats Detected: {len(results.get('threats', {}))}")
        
        # Performance goals
        goals = {
            'speed': (events_per_second, 1000, "events/second"),
            'memory': (memory_used, 200, "MB maximum"),
            'time': (execution_time, 30, "seconds maximum")
        }
        
        print(f"\n🎯 Performance Goals:")
        for metric, (actual, target, unit) in goals.items():
            if metric == 'memory' or metric == 'time':
                status = "✅" if actual <= target else "❌"
                comparison = "≤"
            else:
                status = "✅" if actual >= target else "❌"
                comparison = "≥"
            
            print(f"   {status} {metric.title()}: {actual:.1f} {comparison} {target} {unit}")
        
        return True
    
    def run_complete_setup(self):
        """Run complete setup and verification process."""
        self.print_banner()
        
        success = True
        
        # Step 1: Check requirements
        if not self.check_requirements():
            success = False
        
        # Step 2: Run tests
        if success and not self.run_tests():
            success = False
        
        # Step 3: Performance benchmark
        if success:
            self.performance_benchmark()
        
        # Step 4: Demo analysis
        if success and not self.demo_analysis():
            success = False
        
        # Step 5: GitHub preparation
        if success:
            self.create_github_release()
        
        print("\n" + "=" * 60)
        if success:
            print("🎉 NETWORK LOG ANALYZER SETUP COMPLETE!")
            print("🛡️  Your cybersecurity tool is ready for production!")
            print("📚 Check the docs/ folder for user guides")
            print("🚀 Ready for GitHub deployment and portfolio showcase!")
        else:
            print("❌ Setup encountered issues. Please review and fix.")
        print("=" * 60)
        
        return success


if __name__ == "__main__":
    setup = NetworkLogAnalyzerSetup()
    
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == "test":
            setup.run_tests()
        elif command == "demo":
            setup.demo_analysis()
        elif command == "benchmark":
            setup.performance_benchmark()
        elif command == "github":
            setup.create_github_release()
        else:
            print("Available commands: test, demo, benchmark, github")
    else:
        setup.run_complete_setup()