from functools import wraps
from flask import flash, redirect, url_for
from flask_login import current_user, logout_user


def active_user_required(view_func):

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for("auth.login"))
        if not current_user.is_active:
            logout_user()
            flash(
                "Your account is currently suspended. Please contact an administrator.",
                "danger",
            )
            return redirect(url_for("auth.login"))
        return view_func(*args, **kwargs)

    return wrapped
