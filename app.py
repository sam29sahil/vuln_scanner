import os, io, csv, json, datetime, shutil
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, send_file, Response
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

from scanner import port_scan, check_http_headers, geoip_lookup

try:
    import pdfkit
except ImportError:
    pdfkit = None

app = Flask(__name__)

# Production deployments must provide a real secret. Never fall back to a
# predictable production secret.
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    if os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}:
        app.secret_key = "local-development-only-change-me"
    else:
        raise RuntimeError("SECRET_KEY environment variable is required.")

app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///scans.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)


class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(255), nullable=False)
    scanned_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    ports = db.Column(db.JSON)
    headers = db.Column(db.JSON)
    geoip = db.Column(db.JSON)
    services = db.Column(db.JSON)


class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def check_password(self, raw):
        return check_password_hash(self.password_hash, raw)


with app.app_context():
    db.create_all()
    if Admin.query.count() == 0:
        default_user = os.environ.get("ADMIN_USER")
        default_pass = os.environ.get("ADMIN_PASS")
        if not default_user or not default_pass:
            raise RuntimeError("ADMIN_USER and ADMIN_PASS environment variables are required for the first startup.")
        admin = Admin(
            username=default_user,
            password_hash=generate_password_hash(default_pass),
        )
        db.session.add(admin)
        db.session.commit()


def login_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if not session.get("admin_id"):
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return decorated


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        admin = Admin.query.filter_by(username=u).first()
        if admin and admin.check_password(p):
            session["admin_id"] = admin.id
            flash("Logged in.", "info")
            return redirect(request.args.get("next") or url_for("index"))
        flash("Bad credentials.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("admin_id", None)
    flash("Logged out.", "info")
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports_range = request.form.get("ports", "1-65535").strip()
        timing = request.form.get("timing", "-T4")
        if not target:
            flash("Enter a target.", "error")
            return redirect(url_for("index"))

        ports_res = port_scan(target, ports_range, timing)
        headers_res = check_http_headers(target)
        geo = geoip_lookup(target)
        scan = Scan(
            target=target,
            ports=ports_res,
            headers=headers_res,
            geoip=geo,
            services=ports_res,
        )
        db.session.add(scan)
        db.session.commit()
        return redirect(url_for("scan_detail", scan_id=scan.id))

    recent = Scan.query.order_by(Scan.scanned_at.desc()).limit(6).all()
    chart_data = [
        {"target": s.target, "count": len(s.ports) if isinstance(s.ports, list) else 0}
        for s in recent
    ]
    return render_template("index.html", recent=recent, chart_data=json.dumps(chart_data))


@app.route("/scan/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return render_template("scan_detail.html", scan=scan)


@app.route("/scans")
@login_required
def scans():
    all_scans = Scan.query.order_by(Scan.scanned_at.desc()).all()
    return render_template("scans.html", scans=all_scans)


@app.route("/export/<int:scan_id>/csv")
@login_required
def export_csv(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Target", scan.target])
    w.writerow(["Scanned at", scan.scanned_at.isoformat()])
    w.writerow(["Ports:"])
    if isinstance(scan.ports, list):
        w.writerow(["port", "state", "service"])
        for p in scan.ports:
            w.writerow([p.get("port"), p.get("state"), p.get("service")])
    buf.seek(0)
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=scan_{scan.id}.csv"},
    )


@app.route("/export/<int:scan_id>/pdf")
@login_required
def export_pdf(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    wk = shutil.which("wkhtmltopdf")
    if not wk or not pdfkit:
        flash("wkhtmltopdf is not installed on this server.", "error")
        return redirect(url_for("scan_detail", scan_id=scan.id))
    config = pdfkit.configuration(wkhtmltopdf=wk)
    html = render_template("pdf_template.html", scan=scan)
    pdf_bytes = pdfkit.from_string(html, False, configuration=config)
    return send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=True,
        download_name=f"scan_{scan.id}.pdf",
        mimetype="application/pdf",
    )


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
