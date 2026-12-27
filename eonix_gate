"""Lets people into EONIX only through the landing page.

In your main Flask file, after `app = Flask(__name__)`:
    from eonix_gate import init_gate
    init_gate(app)

Render environment variables:
    LANDING_URL  e.g. https://your-landing.onrender.com
    GATE_SECRET  any long random text
"""
import os
from flask import request, redirect
from itsdangerous import TimestampSigner, BadSignature

COOKIE = "eonix_gate"
HOURS = 12  # after this, the visitor must come through the landing page again


def init_gate(app):
    landing = os.environ["LANDING_URL"].rstrip("/")
    signer = TimestampSigner(os.environ["GATE_SECRET"])

    @app.route("/ping")
    def gate_ping():
        return "ok"

    @app.route("/enter", methods=["GET", "POST"])
    def gate_enter():
        # Only the Launch button on your landing page sends this Origin
        if request.method != "POST" or request.headers.get("Origin") != landing:
            return redirect(landing + "/#terms")
        res = redirect("/", code=303)
        res.set_cookie(COOKIE, signer.sign("ok").decode(), max_age=HOURS * 3600,
                       secure=True, httponly=True, samesite="Lax")
        return res

    @app.before_request
    def gate_check():
        if request.path in ("/ping", "/enter"):
            return None
        try:
            signer.unsign(request.cookies.get(COOKIE, ""), max_age=HOURS * 3600)
        except BadSignature:  # also covers expired cookies
            return redirect(landing + "/#terms")
