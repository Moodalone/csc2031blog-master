from flask import Blueprint, render_template, flash, redirect, url_for, session, request
from accounts.forms import RegistrationForm, LoginForm
from config import User, db, limiter, security_logger
import pyotp
from flask_login import login_user, logout_user, current_user, login_required
from datetime import datetime




accounts_bp = Blueprint('accounts', __name__, template_folder='templates')


@accounts_bp.route('/registration', methods=['GET', 'POST'])
def registration():

    if current_user.is_authenticated:
        flash("You are already logged in.", "warning")
        return redirect(url_for('posts.posts'))

    form = RegistrationForm()
    if form.validate_on_submit():
        # Check if the user already exists
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already exists', category="danger")
            return render_template('accounts/registration.html', form=form)

        # Create a new user
        new_user = User(
            email=form.email.data,
            firstname=form.firstname.data,
            lastname=form.lastname.data,
            phone=form.phone.data,
            mfa_key=pyotp.random_base32()
        )

        # Hash and set the user's password
        new_user.set_password(form.password.data)

        # Add and commit the new user to the database
        db.session.add(new_user)
        db.session.commit()

        # Create a log entry for the user
        new_user.create_log()

        # Log the registration event
        security_logger.info(
            f"User Registration - Email: {new_user.email}, Role: {new_user.role}, IP: {request.remote_addr}"
        )

        # Redirect to MFA setup page with MFA key
        flash('Account Created. Please set up MFA before logging in.', category='success')
        return redirect(url_for('accounts.mfa_setup', mfa_key=new_user.mfa_key))

    return render_template('accounts/registration.html', form=form)


@accounts_bp.route('/mfa_setup', methods=['GET'])
def mfa_setup():
    mfa_key = request.args.get('mfa_key')
    user = User.query.filter_by(mfa_key=mfa_key).first()

    if not user:
        flash('Invalid MFA setup request.', 'danger')
        return redirect(url_for('accounts.registration'))

    user.mfa_enabled = True

    try:
        # Commit to the database
        db.session.add(user)  # Explicitly add the user object before committing
        db.session.commit()  # Attempt to commit the change to the database
    except Exception:
        db.session.rollback()

    mfa_uri = user.get_totp_uri()
    return render_template('accounts/mfa_setup.html', mfa_key=mfa_key, mfa_uri=mfa_uri)


@accounts_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("20 per minute")
def login():
    MAX_ATTEMPTS = 3

    if current_user.is_authenticated:
        flash("You are already logged in.", "info")
        return redirect(url_for('posts.posts'))

    form = LoginForm()

    if 'login_attempts' not in session:
        session['login_attempts'] = 0

    if session['login_attempts'] >= MAX_ATTEMPTS:
        # Log maximum attempts reached
        security_logger.warning(
            f"Maximum Invalid Login Attempts Reached - Email: {form.email.data}, "
            f"Attempts: {session['login_attempts']}, IP: {request.remote_addr}"
        )
        flash('Your account is locked due to too many failed login attempts.', 'danger')
        return render_template('accounts/locked.html')

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if not user or not user.verify_password(form.password.data):
            session['login_attempts'] += 1
            remaining_attempts = MAX_ATTEMPTS - session['login_attempts']

            # Log invalid login attempt
            security_logger.warning(
                f"Invalid Login Attempt - Email: {form.email.data}, Attempts: {session['login_attempts']}, IP: {request.remote_addr}"
            )

            # Flash messages for user feedback
            if remaining_attempts > 0:
                flash(f'Invalid email or password. {remaining_attempts} attempts remaining.', 'danger')
            else:
                flash('Your account is locked due to too many failed login attempts.', 'danger')

            return redirect(url_for('accounts.login'))

        if user.mfa_enabled:
            totp = pyotp.TOTP(user.mfa_key)
            if not totp.verify(form.mfa_pin.data):
                flash('Invalid MFA PIN. Please try again.', 'danger')
                return redirect(url_for('accounts.login'))

        # Log successful login
        security_logger.info(
            f"User Login - Email: {user.email}, Role: {user.role}, IP: {request.remote_addr}"
        )

        # Update log for successful login
        if user.log:
            user.log.previous_login_datetime = user.log.latest_login_datetime
            user.log.previous_ip = user.log.latest_ip
            user.log.latest_login_datetime = datetime.now()
            user.log.latest_ip = request.remote_addr
        else:
            # Create a log if it doesn't exist (fallback)
            user.create_log()

        db.session.commit()

        login_user(user)
        flash('Successfully logged in!', 'success')

        # Redirect users based on role
        if user.role == 'end_user':
            return redirect(url_for('posts.posts'))
        elif user.role == 'db_admin':
            return redirect(f"https://{request.host}/admin")
        elif user.role == 'sec_admin':
            return redirect(url_for('security.security'))

    return render_template('accounts/login.html', form=form)





@accounts_bp.route('/logout')
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('accounts.login'))


@accounts_bp.route('/unlock', methods=['GET'])
def unlock():
    session['login_attempts'] = 0
    flash('Your account has been unlocked. Please try logging in again.', 'success')
    return redirect(url_for('accounts.login'))


@accounts_bp.route('/account')
@login_required  # Restrict access to authenticated users
def account():
    # Fetch the user's posts
    user_posts = current_user.posts  # Fetch posts created by the user
    return render_template('accounts/account.html', user=current_user, posts=user_posts)
