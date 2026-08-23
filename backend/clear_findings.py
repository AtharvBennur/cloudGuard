from app import create_app, db
from app.models import Finding

app = create_app()
with app.app_context():
    count = db.session.query(Finding).count()
    db.session.query(Finding).delete()
    db.session.commit()
    print(f'Deleted {count} findings')
