from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import db
from app.models import User
from app.services import ops, ratelimit

bp = Blueprint("auth", __name__)


def _safe_next(target):
    # only allow same-site relative redirects (prevents open-redirect abuse)
    return target if target and target.startswith("/") and not target.startswith("//") else url_for("main.dashboard")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        from flask import current_app
        limit, window = current_app.config["AUTH_RATE_LIMIT"]
        if not ratelimit.hit(f"reg:{ratelimit.client_ip()}", limit, window):
            flash("Too many attempts. Try again in a minute.", "danger")
            return render_template("register.html"), 429
        try:
            user = ops.register_user(request.form.get("email"), request.form.get("username"), request.form.get("password"))
        except ops.OpError as e:
            flash(e.message, "danger")
            return render_template("register.html"), e.status
        login_user(user)
        flash("Welcome to WebShield AI!", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        from flask import current_app
        limit, window = current_app.config["AUTH_RATE_LIMIT"]
        if not ratelimit.hit(f"login:{ratelimit.client_ip()}", limit, window):
            flash("Too many login attempts. Try again in a minute.", "danger")
            return render_template("login.html"), 429
        user = User.query.filter_by(email=(request.form.get("email") or "").strip().lower()).first()
        if user and user.check_password(request.form.get("password") or ""):
            login_user(user)
            return redirect(_safe_next(request.args.get("next")))
        flash("Invalid e-mail or password.", "danger")  # same message for both cases: no account enumeration
        return render_template("login.html"), 401
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("main.landing"))
