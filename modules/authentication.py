"""Authentication, investigator registration, and account settings blueprint."""

import re
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from database.db import db
from database.models import User, utc_now
from modules.security_utils import is_safe_redirect_url, sanitize_text

auth_bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_registration_input(username: str, email: str, full_name: str, password: str, confirm_password: str):
    """Validate investigator registration fields; return list of error strings."""
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3-40 characters using letters, numbers, '.', '-', or '_'.")
    if not EMAIL_RE.match(email):
        errors.append("Please provide a valid email address.")
    if len(full_name) < 2:
        errors.append("Full name must be at least 2 characters.")
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if not any(ch.isdigit() for ch in password) or not any(ch.isalpha() for ch in password):
        errors.append("Password must include both letters and digits.")
    if password != confirm_password:
        errors.append("Password and confirmation do not match.")
    return errors


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an investigator and establish a protected session."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identifier = sanitize_text(request.form.get("username", ""), 150)
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))

        if not identifier or not password:
            flash("Username/email and password are required.", "danger")
            return render_template("login.html"), 400

        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        if user is None or not user.check_password(password):
            flash("Invalid credentials. Please verify your username and password.", "danger")
            return render_template("login.html"), 401

        if not user.is_active:
            flash("This investigator account has been deactivated.", "danger")
            return render_template("login.html"), 403

        user.last_login_at = utc_now()
        db.session.commit()
        login_user(user, remember=remember)
        flash(f"Welcome back, {user.full_name}.", "success")

        next_page = request.args.get("next", "")
        if next_page and is_safe_redirect_url(next_page, request.host_url):
            return redirect(next_page)
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new cybercrime investigator account."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = sanitize_text(request.form.get("username", ""), 80)
        email = sanitize_text(request.form.get("email", ""), 150).lower()
        full_name = sanitize_text(request.form.get("full_name", ""), 150)
        badge_id = sanitize_text(request.form.get("badge_id", ""), 60)
        department = sanitize_text(request.form.get("department", "Cyber Forensics Unit"), 120) or "Cyber Forensics Unit"
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = validate_registration_input(username, email, full_name, password, confirm_password)
        if User.query.filter_by(username=username).first():
            errors.append("That username is already registered.")
        if User.query.filter_by(email=email).first():
            errors.append("That email address is already registered.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "register.html",
                form_data={
                    "username": username,
                    "email": email,
                    "full_name": full_name,
                    "badge_id": badge_id,
                    "department": department,
                },
            ), 400

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            badge_id=badge_id or None,
            department=department,
            role="Investigator",
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        flash("Investigator account registered successfully. You may now log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form_data={})


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Terminate the current investigator session."""
    logout_user()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    """View and update investigator profile or change password."""
    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "profile":
            full_name = sanitize_text(request.form.get("full_name", ""), 150)
            badge_id = sanitize_text(request.form.get("badge_id", ""), 60)
            department = sanitize_text(request.form.get("department", ""), 120)
            if len(full_name) < 2:
                flash("Full name must be at least 2 characters.", "danger")
                return redirect(url_for("auth.settings"))
            current_user.full_name = full_name
            current_user.badge_id = badge_id or None
            current_user.department = department or "Cyber Forensics Unit"
            db.session.commit()
            flash("Investigator profile updated.", "success")
        elif action == "password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not current_user.check_password(current_pw):
                flash("Current password is incorrect.", "danger")
                return redirect(url_for("auth.settings"))
            if len(new_pw) < 8 or not any(c.isdigit() for c in new_pw) or not any(c.isalpha() for c in new_pw):
                flash("New password must be at least 8 characters with letters and digits.", "danger")
                return redirect(url_for("auth.settings"))
            if new_pw != confirm_pw:
                flash("New password and confirmation do not match.", "danger")
                return redirect(url_for("auth.settings"))
            current_user.set_password(new_pw)
            db.session.commit()
            flash("Password updated successfully.", "success")
        return redirect(url_for("auth.settings"))

    return render_template("settings.html")
