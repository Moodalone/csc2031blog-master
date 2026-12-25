from flask import Flask, url_for, redirect, flash, g, request
from flask_admin.theme import Bootstrap4Theme
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from sqlalchemy import MetaData, func
from datetime import datetime
from flask_admin import Admin
from flask_admin.contrib.sqla import ModelView
from flask_admin.menu import MenuLink
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pyotp
from flask_login import LoginManager, current_user
from functools import wraps
import logging
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from dotenv import load_dotenv
import os
from sqlalchemy import event
from sqlalchemy.engine import Engine
from werkzeug.exceptions import Forbidden
from urllib.parse import unquote
from flask_talisman import Talisman

# Load environment variables from .env file
load_dotenv()

app = Flask(__name__, template_folder='templates')


@app.after_request
def add_security_headers(response):
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://www.google.com https://www.gstatic.com https://www.recaptcha.net; "
        "img-src 'self' data: https://www.google.com https://www.gstatic.com https://api.qrserver.com; "
        "frame-src 'self' https://www.google.com https://www.recaptcha.net; "
        "connect-src 'self' https://www.recaptcha.net; "
    )
    response.headers['Strict-Transport-Security'] = 'max-age=31556926; includeSubDomains'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response






# SECRET KEY FOR FLASK FORMS
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')

# DATABASE CONFIGURATION
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('SQLALCHEMY_DATABASE_URI')
app.config['SQLALCHEMY_ECHO'] = os.getenv('SQLALCHEMY_ECHO') == 'True'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = os.getenv('SQLALCHEMY_TRACK_MODIFICATIONS') == 'True'

# Flask-Admin configuration for fluid layout
app.config['FLASK_ADMIN_FLUID_LAYOUT'] = True


# reCAPTCHA configuration
app.config['RECAPTCHA_PUBLIC_KEY'] = os.getenv('RECAPTCHA_PUBLIC_KEY')
app.config['RECAPTCHA_PRIVATE_KEY'] = os.getenv('RECAPTCHA_PRIVATE_KEY')
app.config['RECAPTCHA_USE_SSL'] = os.getenv('RECAPTCHA_USE_SSL') == 'True'
app.config['RECAPTCHA_OPTIONS'] = {'theme': os.getenv('RECAPTCHA_THEME', 'light')}

metadata = MetaData(
    naming_convention={
        "ix": 'ix_%(column_0_label)s',
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s"
    }
)

db = SQLAlchemy(app, metadata=metadata)
migrate = Migrate(app, db)








# Define attack indicators
SQL_INJECTION_INDICATORS = ["union", "select", "insert", "delete", "update", "drop", "alter"]
XSS_INDICATORS = ["<script>", "<iframe>"]
PATH_TRAVERSAL_INDICATORS = ["../", ".."]

def detect_attacks():
    query_string = unquote(request.query_string.decode('utf-8').lower())
    data = unquote(request.get_data(as_text=True).lower())

    # Debugging: Log the query string and data
    print(f"DEBUG: Query String: {query_string}")
    print(f"DEBUG: Request Data: {data}")

    # Check for SQL Injection indicators
    for keyword in SQL_INJECTION_INDICATORS:
        if keyword in query_string or keyword in data:
            return "SQL Injection"

    # Check for XSS indicators
    for keyword in XSS_INDICATORS:
        if keyword in query_string or keyword in data:
            return "Cross-Site Scripting (XSS)"

    # Check for Path Traversal indicators
    for keyword in PATH_TRAVERSAL_INDICATORS:
        if keyword in query_string or keyword in data:
            return "Path Traversal"

    return None




# Enable SQLite foreign key constraints
@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


# Initialize Login Manager
login_manager = LoginManager()
login_manager.init_app(app)

# Redirect to login page if unauthorized access
login_manager.login_view = "accounts.login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "info"


# Configure the logger
security_logger = logging.getLogger('security_logger')
security_logger.setLevel(logging.INFO)

# File handler for logging
file_handler = logging.FileHandler('security.log')
file_handler.setLevel(logging.INFO)

# Log formatter
formatter = logging.Formatter('%(asctime)s - %(message)s')
file_handler.setFormatter(formatter)

# Add handler to the logger
security_logger.addHandler(file_handler)


password_hasher = PasswordHasher()

csp = {
    'default-src': [
        '\'self\'',
        'https://cdnjs.cloudflare.com',
        'https://fonts.googleapis.com',
        'https://fonts.gstatic.com',
    ],
    'script-src': [
        '\'self\'',
        '\'unsafe-inline\'',
        'https://cdnjs.cloudflare.com',
    ],
    'style-src': [
        '\'self\'',
        '\'unsafe-inline\'',
        'https://fonts.googleapis.com',
    ],
    'font-src': [
        '\'self\'',
        'https://fonts.gstatic.com',
    ]
}

# Apply Talisman with CSP
Talisman(app, content_security_policy=csp)


# User Loader Function
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))



# DATABASE TABLES
class Post(db.Model):
    __tablename__ = 'posts'

    id = db.Column(db.Integer, primary_key=True)
    userid = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)  # Foreign key must be non-nullable
    created = db.Column(db.DateTime, nullable=False)
    title = db.Column(db.Text, nullable=False)
    body = db.Column(db.Text, nullable=False)

    # Relationship with User
    user = db.relationship("User", back_populates="posts")

    def __init__(self, title, body, userid):
        self.created = datetime.now()
        self.title = title
        self.body = body
        self.userid = userid  # Assign user ID directly


    def update(self, title, body):
        self.created = datetime.now()
        self.title = title
        self.body = body
        db.session.commit()


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)

    # User authentication information
    email = db.Column(db.String(100), nullable=False, unique=True)
    password = db.Column(db.String(250), nullable=False)

    # User information
    firstname = db.Column(db.String(100), nullable=False)
    lastname = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(100), nullable=False)

    # MFA information
    mfa_key = db.Column(db.String(32), nullable=False, default=lambda: pyotp.random_base32())  # Generate random MFA key
    mfa_enabled = db.Column(db.Boolean, nullable=False, default=False)

    # User posts
    posts = db.relationship("Post", back_populates="user")

    role = db.Column(db.String(20), nullable=False, default='end_user')

    # Relationship with the Log model
    # Relationship with the Log model
    log = db.relationship(
        "Log",
        back_populates="user",
        cascade="all, delete-orphan",
        uselist=False
    )

    def __init__(self, email, firstname, lastname, phone, mfa_key='', mfa_enabled=False, role='end_user'):
        self.email = email
        self.firstname = firstname
        self.lastname = lastname
        self.phone = phone
        self.mfa_key = mfa_key or pyotp.random_base32()
        self.mfa_enabled = mfa_enabled
        self.role = role

    def create_log(self):
        # Create and add a new log for the user
        new_log = Log(user_id=self.id)
        db.session.add(new_log)
        db.session.commit()

    # Flask-Login integration
    @property
    def is_authenticated(self):
        return True

    @property
    def is_active(self):
        return True

    @property
    def is_anonymous(self):
        return False

    def get_id(self):
        return str(self.id)  # Flask-Login requires the ID to be a string


    def set_password(self, plaintext_password):
        self.password = password_hasher.hash(plaintext_password)


    # Password verification
    def verify_password(self, plaintext_password):
        try:
            return password_hasher.verify(self.password, plaintext_password)
        except VerifyMismatchError:
            return False

    # MFA methods
    def get_totp_uri(self):
        return pyotp.totp.TOTP(self.mfa_key).provisioning_uri(self.email, issuer_name="CSC2031 Blog")

    def verify_mfa(self, otp):
        totp = pyotp.TOTP(self.mfa_key)
        return totp.verify(otp)


class Log(db.Model):
    __tablename__ = 'logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    registration_datetime = db.Column(db.DateTime, nullable=False, default=func.now())
    latest_login_datetime = db.Column(db.DateTime, nullable=True)
    previous_login_datetime = db.Column(db.DateTime, nullable=True)
    latest_ip = db.Column(db.String(45), nullable=True)
    previous_ip = db.Column(db.String(45), nullable=True)

    # Relationship to the User model
    user = db.relationship(
        "User",
        back_populates="log",
        cascade="all, delete-orphan",  # Ensure cascading deletes
        single_parent=True            # Enforce single ownership of the log
    )

    def __init__(self, user_id):
        self.user_id = user_id
        self.registration_datetime = func.now()



def role_required(required_role):
    def wrapper(func):
        @wraps(func)
        def decorated_view(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role != required_role:
                # Log unauthorized access attempt
                security_logger.warning(
                    f"Unauthorized Role Access Attempt - Email: {getattr(current_user, 'email', 'Unauthenticated')}, "
                    f"Role: {getattr(current_user, 'role', 'None')}, URL: {request.url}, IP: {request.remote_addr}"
                )
                # Raise a Forbidden error (403)
                raise Forbidden(description="You do not have the required role to access this page.")
            return func(*args, **kwargs)
        return decorated_view
    return wrapper


# DATABASE ADMINISTRATOR
class MainIndexLink(MenuLink):
    def get_url(self):
        return f"https://{request.host}/"


class SecureModelView(ModelView):
    def is_accessible(self):
        """
        Restrict access to authenticated users with the 'db_admin' role.
        """
        if current_user.is_authenticated and current_user.role == 'db_admin':
            return True

        # Check if the log message for this request has already been logged
        if not getattr(g, "unauthorized_access_logged", False):
            if current_user.is_authenticated:
                security_logger.warning(
                    f"Unauthorized Role Access Attempt - Email: {current_user.email}, "
                    f"Role: {current_user.role}, URL: {request.url}, IP: {request.remote_addr}"
                )
            else:
                security_logger.warning(
                    f"Unauthorized Role Access Attempt - Unauthenticated User, "
                    f"URL: {request.url}, IP: {request.remote_addr}"
                )
            g.unauthorized_access_logged = True  # Mark as logged

        # Only add the flash message once per request
        if not getattr(g, "flash_message_shown", False):
            if not current_user.is_authenticated:
                flash("You must log in to access the Admin Panel.", "danger")
            else:
                flash("You do not have the required permissions to access the Admin Panel.", "danger")
            g.flash_message_shown = True  # Set the flag to avoid duplication

        return False

    def inaccessible_callback(self, name, **kwargs):
        """
        Redirect users to appropriate page based on their authentication status.
        """
        if not current_user.is_authenticated:
            # Redirect unauthenticated users to the login page
            return redirect(url_for('accounts.login'))
        else:
            # Redirect authenticated users without proper role to the posts page
            return redirect(url_for('posts.posts'))





class PostView(SecureModelView):
    column_display_pk = True
    column_hide_backrefs = False
    column_list = ('id', 'userid', 'created', 'title', 'body', 'user')


class UserView(SecureModelView):
    column_display_pk = True  # optional, but I like to see the IDs in the list
    column_hide_backrefs = False
    column_list = ('id', 'email', 'password', 'firstname', 'lastname', 'phone','role', 'posts')


admin = Admin(app, name='DB Admin', theme=Bootstrap4Theme(fluid=True))
admin._menu = admin._menu[1:]  # Removes unnecessary default links
admin.add_link(MainIndexLink(name='Home Page'))  # Home page link
admin.add_view(PostView(Post, db.session))  # Post view for admin
admin.add_view(UserView(User, db.session))  # User view for admin



limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=os.getenv('LIMITER_STORAGE_URI', 'memory://'),
    app=app,
    default_limits=["500 per day"]
)

# IMPORT BLUEPRINTS
from accounts.views import accounts_bp
from posts.views import posts_bp
from security.views import security_bp

# REGISTER BLUEPRINTS
app.register_blueprint(accounts_bp)
app.register_blueprint(posts_bp)
app.register_blueprint(security_bp)

# reCAPTCHA configuration

