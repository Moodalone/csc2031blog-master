from flask_wtf import FlaskForm, RecaptchaField
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, EqualTo
from .validators import validate_password, validate_email, validate_phone, validate_name

class RegistrationForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), validate_email])
    firstname = StringField('First Name', validators=[DataRequired(), validate_name])
    lastname = StringField('Last Name', validators=[DataRequired(), validate_name])
    phone = StringField('Phone', validators=[DataRequired(), validate_phone])
    password = PasswordField('Password', validators=[
        DataRequired(),
        validate_password
    ])
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(),
        EqualTo('password', message='Both password fields must be equal!')
    ])
    submit = SubmitField('Register')


class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    recaptcha = RecaptchaField()  # Add reCAPTCHA field
    mfa_pin = StringField('MFA PIN', validators=[DataRequired()])
    submit = SubmitField('Login')

