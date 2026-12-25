from wtforms.validators import ValidationError
import re

def validate_password(form, field):
    password = field.data

    # Check length
    if not (8 <= len(password) <= 15):
        raise ValidationError('Password must be between 8 and 15 characters.')

    # Check for at least one uppercase letter
    if not any(char.isupper() for char in password):
        raise ValidationError('Password must contain at least one uppercase letter.')

    # Check for at least one lowercase letter
    if not any(char.islower() for char in password):
        raise ValidationError('Password must contain at least one lowercase letter.')

    # Check for at least one digit
    if not any(char.isdigit() for char in password):
        raise ValidationError('Password must contain at least one digit.')

    # Check for at least one special character
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        raise ValidationError('Password must contain at least one special character.')

def validate_email(form, field):
    email = field.data
    email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(email_regex, email):
        raise ValidationError('Invalid email address format.')

def validate_name(form, field):
    name = field.data
    if not re.match(r'^[a-zA-Z-]+$', name):
        raise ValidationError('Name can only contain letters and hyphens.')

def validate_phone(form, field):
    phone = re.sub(r'[\s-]', '', field.data)

    # Convert local Saudi number to international format
    if phone.startswith('05'):
        phone = '+966' + phone[1:]

    elif phone.startswith('00966'):
        phone = '+966' + phone[5:]

    elif phone.startswith('966'):
        phone = '+' + phone

    # Validate Saudi mobile number
    phone_regex = r'\+9665[0-9]{8}'

    if not re.fullmatch(phone_regex, phone):
        raise ValidationError(
            'Invalid Saudi mobile number. Use +9665XXXXXXXX or 05XXXXXXXX.'
        )

    field.data = phone