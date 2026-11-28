import re

from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
UPPER_PATTERN = re.compile(r"[A-Z]")
LOWER_PATTERN = re.compile(r"[a-z]")
DIGIT_PATTERN = re.compile(r"[0-9]")
SPECIAL_PATTERN = re.compile(r"[!@#$%^&*()\-_=+\[\]{}|;:,.<>?/\\~`]")


def validate_password_complexity(_form, field) -> None:
    pw = field.data or ""
    missing = []
    if not UPPER_PATTERN.search(pw):
        missing.append("an uppercase letter")
    if not LOWER_PATTERN.search(pw):
        missing.append("a lowercase letter")
    if not DIGIT_PATTERN.search(pw):
        missing.append("a number")
    if not SPECIAL_PATTERN.search(pw):
        missing.append("a special character")
    if missing:
        raise ValidationError(
            "Password must include at least " + ", ".join(missing) + "."
        )


class RegistrationForm(FlaskForm):

    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=40, message="Username must be 3 to 40 characters."),
            Regexp(
                USERNAME_PATTERN,
                message="Username may only contain letters, numbers, dots, underscores, and hyphens.",
            ),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255, message="Email address is too long."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(
                min=12,
                max=128,
                message="Password must be between 12 and 128 characters.",
            ),
            validate_password_complexity,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):

    identifier = StringField(
        "Username or Email",
        validators=[
            DataRequired(message="Username or email is required."),
            Length(min=3, max=255, message="Invalid identifier length."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=1, max=128, message="Invalid password length."),
        ],
    )
    submit = SubmitField("Sign In")


class CSRFActionForm(FlaskForm):
    pass
