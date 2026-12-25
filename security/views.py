from flask import Blueprint, render_template
from flask_login import login_required
from config import role_required, User, Log

security_bp = Blueprint('security', __name__, template_folder='templates')

@security_bp.route('/security')
@login_required
@role_required('sec_admin')
def security():
    # Fetch all logs from the database
    logs = Log.query.join(User).all()

    return render_template('security/security.html', logs=logs)
