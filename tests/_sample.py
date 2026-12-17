from kalkan.models import Finding, ScanResult, ScanStats


def sample_result():
    fs = [
        Finding("SEC-AWS-001", "AWS anahtari", "critical", "secrets", "src/app.py", 12, 5,
                snippet='key = "AKIA***"', match="AKIA***", description="Anahtar sizdi | boru",
                remediation="Anahtari dondurun.", references=["https://example.com/a"], cwe=["CWE-798"], tags=["aws"]),
        Finding("IAC-DOCK-001", "Root kullanici", "medium", "iac", "Dockerfile", 1,
                snippet="USER root", match="USER root", remediation="USER 1000 kullanin."),
        Finding("CFG-001", "Debug acik", "low", "config", "cfg/app.ini", 3, match="debug=1"),
    ]
    return ScanResult(fs, ScanStats(files_scanned=7, rules_loaded=3), "/proj")
