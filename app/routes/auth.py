"""Authentication routes: split-screen portal, OTP verification, org login, and recovery."""

from __future__ import annotations

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.models.users import is_admin_role, serialize_user
from app.models.verifications import mask_email
from app.security.authentication import (
    clear_session_cookie,
    login_required,
    set_session_cookie,
)
from app.security.csrf import PREAUTH_COOKIE_NAME, csrf_protect
from app.services.auth_service import (
    AuthService,
    AuthenticationError,
    DuplicateOrgError,
    EmailNotVerifiedError,
    RateLimitError,
    ValidationError,
)
from app.services.email_service import EmailDeliveryError
from app.services.otp_service import OtpError

auth_bp = Blueprint("auth_bp", __name__)

PENDING_EMAIL_COOKIE_NAME = "tv_pending_email"


def _email_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="tv-pending-email")


def _set_pending_email_cookie(resp: Response, email: str) -> None:
    token = _email_serializer().dumps(email)
    resp.set_cookie(
        PENDING_EMAIL_COOKIE_NAME,
        token,
        max_age=1800,
        httponly=True,
        secure=bool(current_app.config.get("SESSION_COOKIE_SECURE")),
        samesite=current_app.config.get("SESSION_COOKIE_SAMESITE", "Lax"),
        path="/",
    )


def _read_pending_email_cookie() -> str:
    raw = request.cookies.get(PENDING_EMAIL_COOKIE_NAME)
    if not raw:
        return ""
    try:
        val = _email_serializer().loads(raw, max_age=1800)
        return str(val).strip() if val else ""
    except (BadSignature, SignatureExpired):
        return ""


def _client_ip() -> str:
    if current_app.config.get("APP_ENV") == "production":
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _post_login_redirect(user: dict) -> str:
    if bool(user.get("must_change_password", False)):
        return url_for("auth_bp.force_password_change_page")
    if is_admin_role(user):
        return url_for("admin_bp.admin_dashboard_page")
    return url_for("dashboard_bp.dashboard_page")


@auth_bp.get("/register")
def register_page():
    if getattr(g, "current_user", None) is not None:
        return redirect(_post_login_redirect(g.current_user))
    return render_template("landing.html", initial_mode="personal_register")


@auth_bp.post("/register")
@csrf_protect
def register_submit():
    is_json = request.is_json
    payload = request.get_json(silent=True) if is_json else request.form

    name = (payload or {}).get("name", "")
    email = (payload or {}).get("email", "")
    password = (payload or {}).get("password", "")
    confirm_password = (payload or {}).get("confirm_password", "")

    try:
        user = AuthService.register_user(
            name=name,
            email=email,
            password=password,
            confirm_password=confirm_password,
        )
    except ValidationError as exc:
        if is_json:
            return jsonify({"error": str(exc)}), 400
        return (
            render_template(
                "landing.html",
                initial_mode="personal_register",
                error=str(exc),
                name=name,
                email=email,
            ),
            400,
        )
    except OtpError as exc:
        if is_json:
            return jsonify({"error": str(exc)}), exc.status_code
        return (
            render_template(
                "landing.html",
                initial_mode="personal_register",
                error=str(exc),
                name=name,
                email=email,
            ),
            exc.status_code,
        )
    except EmailDeliveryError as exc:
        if is_json:
            return jsonify({"error": str(exc)}), 503
        return (
            render_template(
                "landing.html",
                initial_mode="personal_register",
                error=str(exc),
                name=name,
                email=email,
            ),
            503,
        )

    if is_json:
        resp = jsonify(
            {
                "message": "Verification code sent. Please verify your email address.",
                "user": user,
                "requires_verification": True,
                "masked_email": user.get("masked_email"),
                "redirect_to": url_for("auth_bp.verify_email_page"),
            }
        )
        resp.status_code = 201
        _set_pending_email_cookie(resp, user["email"])
        return resp
    resp = redirect(url_for("auth_bp.verify_email_page"))
    _set_pending_email_cookie(resp, user["email"])
    return resp


@auth_bp.get("/verify-email")
def verify_email_page():
    if getattr(g, "current_user", None) is not None:
        return redirect(_post_login_redirect(g.current_user))
    email = (request.args.get("email") or _read_pending_email_cookie() or "").strip()
    return render_template(
        "verify_email.html",
        email=email,
        masked_email=mask_email(email) if email else "your email address",
        cooldown_seconds=int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS", 60)),
    )


@auth_bp.post("/api/auth/verify-otp")
@csrf_protect
def verify_otp_submit():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or _read_pending_email_cookie() or "").strip()
    otp = (payload.get("otp") or "").strip()

    try:
        user, _, _ = AuthService.verify_registration_otp(
            email=email,
            otp_code=otp,
            ip_address=_client_ip(),
            issue_session=False,
        )
    except OtpError as exc:
        return jsonify({"error": str(exc)}), exc.status_code

    resp = jsonify(
        {
            "message": "Email verified successfully. Please sign in to continue.",
            "user": serialize_user(user),
            "requires_login": True,
            "redirect_to": url_for("auth_bp.login_page", mode="signin", registered="1"),
        }
    )
    resp.status_code = 200
    resp.delete_cookie(PENDING_EMAIL_COOKIE_NAME, path="/")
    return resp


@auth_bp.post("/api/auth/admin-register")
@csrf_protect
def admin_register_submit():
    payload = request.get_json(silent=True) or request.form or {}
    try:
        admin_user = AuthService.register_admin_with_organisation(
            organisation_name=payload.get("organisation_name", ""),
            organisation_code=payload.get("organisation_code", ""),
            name=payload.get("name", ""),
            username=payload.get("username", ""),
            email=payload.get("email", ""),
            password=payload.get("password", ""),
            confirm_password=payload.get("confirm_password", ""),
        )
    except DuplicateOrgError as exc:
        return jsonify({"error": str(exc)}), 409
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except OtpError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    except EmailDeliveryError as exc:
        return jsonify({"error": str(exc)}), 503

    resp = jsonify(
        {
            "message": "Verification code sent to administrator email.",
            "user": admin_user,
            "requires_verification": True,
            "redirect_to": url_for("auth_bp.verify_email_page"),
        }
    )
    resp.status_code = 201
    _set_pending_email_cookie(resp, admin_user["email"])
    return resp


@auth_bp.post("/api/auth/resend-otp")
@csrf_protect
def resend_otp_submit():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or _read_pending_email_cookie() or "").strip()
    try:
        masked = AuthService.resend_registration_otp(email=email)
    except OtpError as exc:
        resp = jsonify({"error": str(exc)})
        resp.status_code = exc.status_code
        if exc.retry_after:
            resp.headers["Retry-After"] = str(exc.retry_after)
        return resp
    except EmailDeliveryError as exc:
        return jsonify({"error": str(exc)}), 503

    return jsonify(
        {
            "message": f"Verification code sent to {masked}.",
            "cooldown_seconds": int(current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS", 60)),
        }
    )


@auth_bp.get("/login")
def login_page():
    if getattr(g, "current_user", None) is not None:
        return redirect(_post_login_redirect(g.current_user))
    registered = request.args.get("registered") == "1"
    logged_out = request.args.get("logged_out") == "1"
    reset_ok = request.args.get("reset") == "1"
    mode = request.args.get("mode") or "select"
    return render_template(
        "landing.html",
        initial_mode=mode,
        registered=registered,
        logged_out=logged_out,
        reset_ok=reset_ok,
    )


@auth_bp.post("/login")
@csrf_protect
def login_submit():
    is_json = request.is_json
    payload = request.get_json(silent=True) if is_json else request.form

    raw_portal = (payload or {}).get("portal")
    portal = raw_portal.strip().lower() if isinstance(raw_portal, str) and raw_portal.strip() else ""
    if portal not in {"personal", "organisation", "admin", "unified"}:
        portal = "unified" if (payload or {}).get("identifier") else "personal"

    email = (payload or {}).get("email", "")
    username = (payload or {}).get("username", "")
    identifier = (payload or {}).get("identifier", "")
    password = (payload or {}).get("password", "")
    remember_raw = (payload or {}).get("remember_me", False)
    remember_me = str(remember_raw).lower() in {"1", "true", "on", "yes"} if isinstance(remember_raw, str) else bool(remember_raw)

    prev_session = getattr(g, "current_session", None)
    prev_session_id = str(prev_session["_id"]) if prev_session else None

    try:
        user, raw_token, _ = AuthService.login_user(
            email=email or identifier,
            username=username or identifier,
            password=password,
            ip_address=_client_ip(),
            portal=portal,
            remember_me=remember_me,
            previous_session_id=prev_session_id,
        )
    except RateLimitError as exc:
        if is_json:
            resp = jsonify({"error": str(exc)})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(exc.retry_after)
            return resp
        return (
            render_template(
                "landing.html",
                initial_mode=portal,
                error=str(exc),
                email=email,
                username=username,
                identifier=identifier,
            ),
            429,
        )
    except EmailNotVerifiedError as exc:
        if is_json:
            resp = jsonify(
                {
                    "error": str(exc),
                    "requires_verification": True,
                    "email": exc.email,
                    "masked_email": exc.masked_email,
                    "redirect_to": url_for("auth_bp.verify_email_page"),
                }
            )
            resp.status_code = 403
            _set_pending_email_cookie(resp, exc.email)
            return resp
        resp = redirect(url_for("auth_bp.verify_email_page"))
        _set_pending_email_cookie(resp, exc.email)
        return resp
    except AuthenticationError as exc:
        if is_json:
            return jsonify({"error": str(exc)}), 401
        return (
            render_template(
                "landing.html",
                initial_mode=portal,
                error=str(exc),
                email=email,
                username=username,
                identifier=identifier,
            ),
            401,
        )

    redirect_target = _post_login_redirect(user)
    if is_json:
        resp = jsonify(
            {
                "message": "Login successful.",
                "user": serialize_user(user),
                "must_change_password": bool(user.get("must_change_password", False)),
                "redirect_to": redirect_target,
            }
        )
        resp.status_code = 200
    else:
        resp = redirect(redirect_target)

    set_session_cookie(resp, raw_token, remember_me=remember_me)
    resp.delete_cookie(PREAUTH_COOKIE_NAME, path="/")
    return resp


@auth_bp.get("/force-password-change")
@login_required
def force_password_change_page():
    if not bool(g.current_user.get("must_change_password", False)):
        return redirect(_post_login_redirect(g.current_user))
    return render_template("force_password_change.html", user=serialize_user(g.current_user))


@auth_bp.post("/api/auth/change-required-password")
@login_required
@csrf_protect
def change_required_password_submit():
    payload = request.get_json(silent=True) or request.form or {}
    current_password = payload.get("current_password", "")
    new_password = payload.get("new_password", "")
    confirm_password = payload.get("confirm_password", "")

    try:
        updated_user, raw_token, _ = AuthService.change_required_password(
            user=g.current_user,
            current_password=current_password,
            new_password=new_password,
            confirm_password=confirm_password,
            current_session_id=str(g.current_session["_id"]),
        )
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    resp = jsonify(
        {
            "message": "Password updated successfully.",
            "user": serialize_user(updated_user),
            "redirect_to": _post_login_redirect(updated_user),
        }
    )
    set_session_cookie(resp, raw_token, remember_me=False)
    return resp


@auth_bp.get("/forgot-password")
def forgot_password_page():
    mode = request.args.get("mode", "personal")
    return render_template("forgot_password.html", initial_mode=mode)


@auth_bp.post("/api/auth/forgot-password")
@csrf_protect
def forgot_password_request():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or "").strip()
    try:
        masked = AuthService.request_personal_password_reset(email=email)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except OtpError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    except EmailDeliveryError as exc:
        return jsonify({"error": str(exc)}), 503

    return jsonify(
        {
            "message": "If an account exists for that email, a 6-digit recovery code has been sent.",
            "masked_email": masked,
        }
    )


@auth_bp.post("/api/auth/reset-password")
@csrf_protect
def forgot_password_confirm():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or "").strip()
    otp = (payload.get("otp") or "").strip()
    new_password = payload.get("new_password", "")
    confirm_password = payload.get("confirm_password", "")

    try:
        AuthService.confirm_personal_password_reset(
            email=email,
            otp_code=otp,
            new_password=new_password,
            confirm_password=confirm_password,
        )
    except (ValidationError, OtpError) as exc:
        status = getattr(exc, "status_code", 400)
        return jsonify({"error": str(exc)}), status

    return jsonify(
        {
            "message": "Password reset successfully. Please sign in with your new password.",
            "redirect_to": url_for("auth_bp.login_page", reset="1"),
        }
    )


@auth_bp.post("/api/auth/org-forgot-password")
@csrf_protect
def org_forgot_password_request():
    payload = request.get_json(silent=True) or request.form or {}
    username = (payload.get("username") or "").strip()
    reason = (payload.get("reason") or "").strip()
    try:
        AuthService.request_org_password_assistance(username=username, reason=reason)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(
        {
            "message": "If this organisation username exists, your organisation administrator has been notified to reset your password."
        }
    )


@auth_bp.get("/admin/recover")
def admin_recover_page():
    return render_template("forgot_password.html", initial_mode="admin")


@auth_bp.post("/api/auth/admin-forgot-password")
@csrf_protect
def admin_forgot_password_request():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or "").strip()
    try:
        masked = AuthService.request_admin_password_reset(email=email)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except OtpError as exc:
        return jsonify({"error": str(exc)}), exc.status_code
    except EmailDeliveryError as exc:
        return jsonify({"error": str(exc)}), 503

    return jsonify(
        {
            "message": "If an administrator account matches that email, a 6-digit recovery code has been sent.",
            "masked_email": masked,
        }
    )


@auth_bp.post("/api/auth/admin-recover")
@csrf_protect
def admin_recover_submit():
    payload = request.get_json(silent=True) or request.form or {}
    email = (payload.get("email") or payload.get("identifier") or "").strip()
    otp = (payload.get("otp") or "").strip()
    new_password = payload.get("new_password", "")
    confirm_password = payload.get("confirm_password", "")

    try:
        AuthService.recover_admin_account(
            email=email,
            otp_code=otp,
            new_password=new_password,
            confirm_password=confirm_password,
        )
    except (ValidationError, OtpError) as exc:
        status = getattr(exc, "status_code", 400)
        return jsonify({"error": str(exc)}), status

    return jsonify(
        {
            "message": "Administrator credentials recovered. Please sign in via Admin Access.",
            "redirect_to": url_for("auth_bp.login_page", mode="admin", reset="1"),
        }
    )


@auth_bp.post("/logout")
@login_required
@csrf_protect
def logout_submit():
    AuthService.logout_user(user=g.current_user, session_doc=g.current_session)
    is_json = request.is_json or "application/json" in request.headers.get("Accept", "")
    if is_json:
        resp = jsonify({"message": "Logged out successfully.", "redirect_to": url_for("auth_bp.login_page", logged_out="1")})
        resp.status_code = 200
    else:
        resp = redirect(url_for("auth_bp.login_page", logged_out="1"))
    clear_session_cookie(resp)
    return resp


@auth_bp.get("/activate-account")
def activate_account_page():
    token = (request.args.get("token") or "").strip()
    return render_template("activate_account.html", token=token)


@auth_bp.post("/api/auth/activate-account")
@csrf_protect
def activate_account_submit():
    payload = request.get_json(silent=True) or request.form or {}
    token = (payload.get("token") or "").strip()
    new_password = payload.get("new_password", "")
    confirm_password = payload.get("confirm_password", "")
    try:
        AuthService.activate_invited_account(
            token=token,
            new_password=new_password,
            confirm_password=confirm_password,
        )
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(
        {
            "message": "Your TrustVault account is now active. Please sign in with your new password.",
            "redirect_to": url_for("auth_bp.login_page", reset="1"),
        }
    )


@auth_bp.get("/api/auth/me")
@login_required
def auth_me():
    return jsonify({"user": serialize_user(g.current_user)})
