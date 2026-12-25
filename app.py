from config import app, db, role_required, detect_attacks
from flask import render_template, request, redirect, flash, url_for



@app.route('/')
def index():
    return render_template('home/index.html')


@app.errorhandler(429)
def ratelimit_error(e):
    return render_template('errors/rate_limit.html'), 429

@app.route('/admin-dashboard')
@role_required('admin')
def admin_dashboard():
    return "Welcome to the admin dashboard!"



@app.errorhandler(403)
def forbidden_error(error):
    return render_template('errors/403.html', error=error), 403

# Error handler for 400 - Bad Request
@app.errorhandler(400)
def bad_request_error(error):
    return render_template('errors/400.html'), 400

# Error handler for 404 - Not Found
@app.errorhandler(404)
def not_found_error(error):
    return render_template('errors/404.html'), 404

# Error handler for 500 - Internal Server Error
@app.errorhandler(500)
def internal_server_error(error):
    return render_template('errors/500.html'), 500


@app.before_request
def apply_firewall_rules():
    attack_type = detect_attacks()
    if attack_type:
        flash(f"Attack detected: {attack_type}", "danger")
        return redirect(url_for('attack_detected', attack_type=attack_type))

@app.route('/attack_detected')
def attack_detected():
    attack_type = request.args.get('attack_type', 'Unknown Attack')
    return render_template('errors/attack_detected.html', attack_type=attack_type)


if __name__ == '__main__':

    with app.app_context():
        db.create_all()
        print("Database initialised successfully.")

    context = ('ssl/certificate.crt', 'ssl/private.key')

    app.run(
        ssl_context=context,
        host='127.0.0.1',
        port=5000,
        debug=False
    )