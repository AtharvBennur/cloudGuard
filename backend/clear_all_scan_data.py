from app import create_app, db
from app.models import Finding, ScanCoverage, Scan

app = create_app()
with app.app_context():
    findings_count = db.session.query(Finding).count()
    coverage_count = db.session.query(ScanCoverage).count()
    scan_count = db.session.query(Scan).count()
    
    db.session.query(Finding).delete()
    db.session.query(ScanCoverage).delete()
    db.session.query(Scan).delete()
    db.session.commit()
    
    print(f'Deleted {findings_count} findings, {coverage_count} coverage records, {scan_count} scans')
