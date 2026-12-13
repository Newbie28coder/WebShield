from flask import Blueprint, current_app, render_template, request

from .service import run_scan

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()
    result = run_scan(
        url,
        current_app.config["LAB_MODE"],
        current_app.config["REQUEST_TIMEOUT"],
    )
    return render_template("results.html", result=result)


@bp.route("/health")
def health():
    return {"status": "ok"}