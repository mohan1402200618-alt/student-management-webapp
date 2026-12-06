import csv
import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import tempfile
import time
from contextlib import contextmanager
from datetime import date, datetime
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from flask import (Flask, abort, flash, make_response, redirect, render_template,
                   request, send_file, send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIRECTORY", ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.environ.get("DATABASE_PATH", DATA_DIR / "student_management.db"))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIRECTORY", DATA_DIR / "uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_PHOTO_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ONLY", "0") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)


def connect_db(path=None):
    con = sqlite3.connect(str(path or DB_PATH), timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=20000")
    return con


@contextmanager
def db_session():
    con = connect_db()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def table_exists(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def init_db():
    with db_session() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS students (
            name TEXT NOT NULL, roll TEXT PRIMARY KEY, department TEXT DEFAULT '',
            mobile TEXT DEFAULT '', email TEXT DEFAULT '', dob TEXT DEFAULT '',
            gender TEXT DEFAULT '', year TEXT DEFAULT '', address TEXT DEFAULT '',
            photo_path TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS app_users (
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'staff' CHECK(role IN ('admin','staff')),
            is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT, roll TEXT NOT NULL,
            attendance_date TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('Present','Absent')),
            UNIQUE(roll, attendance_date)
        );
        CREATE TABLE IF NOT EXISTS student_fees (
            roll TEXT PRIMARY KEY, total_fee REAL NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS fee_payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT, roll TEXT NOT NULL,
            amount REAL NOT NULL, payment_date TEXT NOT NULL, note TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS exam_marks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, roll TEXT NOT NULL, exam_name TEXT NOT NULL,
            subject TEXT NOT NULL, max_marks REAL NOT NULL, marks_obtained REAL NOT NULL,
            UNIQUE(roll, exam_name, subject)
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL, details TEXT DEFAULT '', created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attendance_date_status ON attendance(attendance_date,status);
        CREATE INDEX IF NOT EXISTS idx_attendance_roll ON attendance(roll);
        CREATE INDEX IF NOT EXISTS idx_fee_payments_roll ON fee_payments(roll);
        CREATE INDEX IF NOT EXISTS idx_exam_marks_roll ON exam_marks(roll);
        """)
        # Bring older web and desktop databases forward without replacing student records.
        columns = {row[1] for row in con.execute("PRAGMA table_info(students)")}
        if "photo_path" not in columns:
            con.execute("ALTER TABLE students ADD COLUMN photo_path TEXT DEFAULT ''")
        if table_exists(con, "users"):
            old_columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
            if {"username", "password"}.issubset(old_columns):
                for old in con.execute("SELECT * FROM users").fetchall():
                    exists = con.execute("SELECT 1 FROM app_users WHERE username=?", (old["username"],)).fetchone()
                    if not exists:
                        role = old["role"] if "role" in old_columns and old["role"] in ("admin", "staff") else "admin"
                        con.execute("INSERT INTO app_users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
                                    (old["username"], old["password"], role, 1, datetime.now().isoformat(timespec="seconds")))
        duplicate_names = con.execute("SELECT 1 FROM app_users GROUP BY username COLLATE NOCASE HAVING COUNT(*)>1 LIMIT 1").fetchone()
        if not duplicate_names:
            con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_app_users_username_nocase ON app_users(username COLLATE NOCASE)")


def audit(action, details=""):
    try:
        with db_session() as con:
            con.execute("INSERT INTO audit_logs(username,action,details,created_at) VALUES(?,?,?,?)",
                        (session.get("user", "system"), action[:80], details[:500], datetime.now().isoformat(timespec="seconds")))
    except sqlite3.Error:
        app.logger.exception("Could not write audit event")


def verify_password(password, stored):
    if not stored:
        return False
    # Desktop application format: pbkdf2_sha256$iterations$salt_hex$digest_hex.
    try:
        algorithm, iterations, salt_hex, expected = stored.split("$", 3)
        if algorithm == "pbkdf2_sha256":
            candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)).hex()
            return hmac.compare_digest(candidate, expected)
    except (ValueError, TypeError):
        pass
    try:
        return check_password_hash(stored, password)
    except (ValueError, TypeError):
        return False


def hash_password(password):
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.context_processor
def template_context():
    return {"csrf_token": csrf_token, "current_user": session.get("user"), "current_role": session.get("role")}


@app.before_request
def protect_posts():
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "The form expired. Reload the page and try again.")


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def no_users():
    with db_session() as con:
        return con.execute("SELECT COUNT(*) FROM app_users").fetchone()[0] == 0


def validate_student(form):
    data = {key: (form.get(key) or "").strip() for key in
            ("name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address")}
    if not data["name"] or not data["roll"] or not data["department"]:
        raise ValueError("Name, roll number, and department are required.")
    if len(data["name"]) > 100 or len(data["roll"]) > 40 or len(data["department"]) > 100:
        raise ValueError("Name, roll number, or department is too long.")
    if data["dob"]:
        datetime.strptime(data["dob"], "%Y-%m-%d")
    if data["mobile"] and (not data["mobile"].isdigit() or len(data["mobile"]) != 10):
        raise ValueError("Mobile number must contain 10 digits.")
    if data["email"] and ("@" not in data["email"] or len(data["email"]) > 254):
        raise ValueError("Enter a valid email address.")
    return data


def save_photo(file):
    if not file or not file.filename:
        return ""
    filename = secure_filename(file.filename)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_PHOTO_EXTENSIONS:
        raise ValueError("Use a PNG, JPG, or WebP photo.")
    name = secrets.token_hex(16) + "." + ext
    file.save(UPLOAD_DIR / name)
    return name


@app.route("/")
def home():
    return redirect(url_for("setup" if no_users() else "dashboard" if session.get("user") else "login"))


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if not no_users():
        return redirect(url_for("login"))
    setup_token = os.environ.get("SETUP_TOKEN")
    if request.method == "POST":
        if setup_token and not hmac.compare_digest(request.form.get("setup_token", ""), setup_token):
            flash("The setup code is incorrect.", "error")
            return render_template("setup.html", setup_token_required=True), 403
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if len(username) < 3 or len(username) > 32 or not all(c.isalnum() or c in "_.-" for c in username):
            flash("Username must be 3–32 letters, numbers, dots, underscores, or hyphens.", "error")
        elif len(password) < 10:
            flash("Choose a password with at least 10 characters.", "error")
        else:
            with db_session() as con:
                con.execute("INSERT INTO app_users(username,password_hash,role,is_active,created_at) VALUES(?,?, 'admin',1,?)",
                            (username, hash_password(password), datetime.now().isoformat(timespec="seconds")))
            session.clear()
            session["user"], session["role"] = username, "admin"
            audit("first_admin_created")
            return redirect(url_for("dashboard"))
    return render_template("setup.html", setup_token_required=bool(setup_token))


login_attempts = {}


@app.route("/login", methods=["GET", "POST"])
def login():
    if no_users():
        return redirect(url_for("setup"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        key = (request.remote_addr or "unknown") + ":" + username.casefold()
        lock = login_attempts.get(key, {"count": 0, "until": 0})
        if time.time() < lock["until"]:
            flash("Too many failed attempts. Please wait a minute and try again.", "error")
        else:
            password = request.form.get("password") or ""
            with db_session() as con:
                user = con.execute("SELECT * FROM app_users WHERE username=? COLLATE NOCASE AND is_active=1", (username,)).fetchone()
            if user and verify_password(password, user["password_hash"]):
                login_attempts.pop(key, None)
                session.clear()
                session.permanent = True
                session["user"], session["role"] = user["username"], user["role"]
                audit("login_success")
                target = request.args.get("next", "")
                parsed = urlsplit(target)
                if target.startswith("/") and not target.startswith("//") and not parsed.scheme and not parsed.netloc and "\\" not in target:
                    return redirect(target)
                return redirect(url_for("dashboard"))
            lock["count"] += 1
            if lock["count"] >= 5:
                lock = {"count": 0, "until": time.time() + 60}
            login_attempts[key] = lock
            flash("Incorrect username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    audit("logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    today = date.today().isoformat()
    with db_session() as con:
        total = con.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        male = con.execute("SELECT COUNT(*) FROM students WHERE LOWER(gender)='male'").fetchone()[0]
        female = con.execute("SELECT COUNT(*) FROM students WHERE LOWER(gender)='female'").fetchone()[0]
        departments = con.execute("SELECT COUNT(DISTINCT department) FROM students WHERE TRIM(COALESCE(department,''))<>''").fetchone()[0]
        present = con.execute("SELECT COUNT(*) FROM attendance WHERE attendance_date=? AND status='Present'", (today,)).fetchone()[0]
        totals = con.execute("SELECT COALESCE(SUM(total_fee),0) FROM student_fees").fetchone()[0]
        paid = con.execute("SELECT COALESCE(SUM(amount),0) FROM fee_payments").fetchone()[0]
        recent = con.execute("SELECT * FROM students ORDER BY name LIMIT 8").fetchall()
        chart = con.execute("SELECT department,COUNT(*) AS count FROM students GROUP BY department ORDER BY count DESC,department LIMIT 8").fetchall()
    return render_template("dashboard.html", total=total, male=male, female=female, departments=departments,
                           present=present, fee_balance=max(float(totals or 0)-float(paid or 0), 0),
                           students=recent, chart=chart, today=today)


@app.route("/students", methods=["GET", "POST"])
@login_required
def students():
    if request.method == "POST":
        try:
            data = validate_student(request.form)
            photo = save_photo(request.files.get("photo"))
            with db_session() as con:
                con.execute("INSERT INTO students(name,roll,department,mobile,email,dob,gender,year,address,photo_path) VALUES(?,?,?,?,?,?,?,?,?,?)",
                            tuple(data[k] for k in ("name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address")) + (photo,))
            audit("student_added", "Roll: " + data["roll"])
            flash("Student added.", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("That roll number already exists." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
        return redirect(url_for("students"))
    q = (request.args.get("q") or "").strip()
    department = (request.args.get("department") or "").strip()
    year = (request.args.get("year") or "").strip()
    sql = "SELECT * FROM students WHERE 1=1"
    args = []
    if q:
        like = "%" + q + "%"
        sql += " AND (name LIKE ? OR roll LIKE ? OR email LIKE ? OR mobile LIKE ?)"
        args.extend([like] * 4)
    if department:
        sql += " AND department=?"
        args.append(department)
    if year:
        sql += " AND year=?"
        args.append(year)
    sql += " ORDER BY name COLLATE NOCASE"
    with db_session() as con:
        rows = con.execute(sql, args).fetchall()
        depts = [r[0] for r in con.execute("SELECT DISTINCT department FROM students WHERE TRIM(COALESCE(department,''))<>'' ORDER BY department")]
    return render_template("students.html", students=rows, q=q, department=department, year=year, departments=depts)


@app.route("/students/new", methods=["GET", "POST"])
@login_required
def new_student():
    if request.method == "POST":
        try:
            data = validate_student(request.form)
            photo = save_photo(request.files.get("photo"))
            with db_session() as con:
                con.execute("INSERT INTO students(name,roll,department,mobile,email,dob,gender,year,address,photo_path) VALUES(?,?,?,?,?,?,?,?,?,?)",
                            tuple(data[k] for k in ("name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address")) + (photo,))
            audit("student_added", "Roll: " + data["roll"])
            flash("Student added.", "success")
            return redirect(url_for("student_profile", roll=data["roll"]))
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("That roll number already exists." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
    return render_template("student_form.html", student=None, editing=False)


@app.route("/students/<roll>/edit", methods=["GET", "POST"])
@login_required
def edit_student(roll):
    with db_session() as con:
        student = con.execute("SELECT * FROM students WHERE roll=?", (roll,)).fetchone()
    if not student:
        abort(404)
    if request.method == "POST":
        try:
            data = validate_student(request.form)
            photo = save_photo(request.files.get("photo")) or student["photo_path"]
            with db_session() as con:
                con.execute("UPDATE students SET name=?,roll=?,department=?,mobile=?,email=?,dob=?,gender=?,year=?,address=?,photo_path=? WHERE roll=?",
                            tuple(data[k] for k in ("name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address")) + (photo, roll))
                if data["roll"] != roll:
                    for table in ("attendance", "student_fees", "fee_payments", "exam_marks"):
                        con.execute(f"UPDATE {table} SET roll=? WHERE roll=?", (data["roll"], roll))
            audit("student_updated", f"Old roll: {roll}; new roll: {data['roll']}")
            flash("Student details updated.", "success")
            return redirect(url_for("student_profile", roll=data["roll"]))
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("That roll number is already in use." if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
    return render_template("student_form.html", student=student, editing=True)


@app.post("/students/<roll>/delete")
@admin_required
def delete_student(roll):
    with db_session() as con:
        con.execute("DELETE FROM attendance WHERE roll=?", (roll,))
        con.execute("DELETE FROM student_fees WHERE roll=?", (roll,))
        con.execute("DELETE FROM fee_payments WHERE roll=?", (roll,))
        con.execute("DELETE FROM exam_marks WHERE roll=?", (roll,))
        con.execute("DELETE FROM students WHERE roll=?", (roll,))
    audit("student_deleted", "Roll: " + roll)
    flash("Student and related records deleted.", "success")
    return redirect(url_for("students"))


@app.route("/students/<roll>")
@login_required
def student_profile(roll):
    with db_session() as con:
        student = con.execute("SELECT * FROM students WHERE roll=?", (roll,)).fetchone()
        if not student:
            abort(404)
        attendance = con.execute("SELECT attendance_date,status FROM attendance WHERE roll=? ORDER BY attendance_date DESC LIMIT 20", (roll,)).fetchall()
        fee = con.execute("SELECT total_fee FROM student_fees WHERE roll=?", (roll,)).fetchone()
        payments = con.execute("SELECT * FROM fee_payments WHERE roll=? ORDER BY payment_date DESC,id DESC", (roll,)).fetchall()
        marks = con.execute("SELECT * FROM exam_marks WHERE roll=? ORDER BY exam_name,subject", (roll,)).fetchall()
    total_fee = float(fee["total_fee"]) if fee else 0
    paid = sum(float(x["amount"]) for x in payments)
    return render_template("profile.html", student=student, attendance=attendance, payments=payments,
                           marks=marks, total_fee=total_fee, paid=paid, balance=max(total_fee-paid, 0))


@app.route("/private-photos/<filename>")
@login_required
def private_photo(filename):
    return send_from_directory(UPLOAD_DIR, secure_filename(filename))


@app.route("/attendance", methods=["GET", "POST"])
@login_required
def attendance():
    selected = request.values.get("attendance_date", date.today().isoformat())
    try:
        datetime.strptime(selected, "%Y-%m-%d")
    except ValueError:
        selected = date.today().isoformat()
    if request.method == "POST":
        with db_session() as con:
            for roll, status in request.form.items():
                if roll.startswith("status_") and status in ("Present", "Absent"):
                    student_roll = roll[7:]
                    con.execute("INSERT INTO attendance(roll,attendance_date,status) VALUES(?,?,?) ON CONFLICT(roll,attendance_date) DO UPDATE SET status=excluded.status",
                                (student_roll, selected, status))
        audit("attendance_saved", "Date: " + selected)
        flash("Attendance saved.", "success")
        return redirect(url_for("attendance", attendance_date=selected))
    with db_session() as con:
        rows = con.execute("SELECT s.roll,s.name,s.department,a.status FROM students s LEFT JOIN attendance a ON a.roll=s.roll AND a.attendance_date=? ORDER BY s.name", (selected,)).fetchall()
    return render_template("attendance.html", students=rows, selected=selected)


@app.route("/attendance/report")
@login_required
def attendance_report():
    start = request.args.get("start", date.today().replace(day=1).isoformat())
    end = request.args.get("end", date.today().isoformat())
    with db_session() as con:
        rows = con.execute("SELECT s.name,s.roll,s.department,a.attendance_date,a.status FROM attendance a JOIN students s ON s.roll=a.roll WHERE a.attendance_date BETWEEN ? AND ? ORDER BY a.attendance_date DESC,s.name", (start, end)).fetchall()
    return render_template("attendance_report.html", rows=rows, start=start, end=end)


@app.route("/fees", methods=["GET", "POST"])
@login_required
def fees():
    if request.method == "POST":
        action = request.form.get("action")
        roll = (request.form.get("roll") or "").strip()
        audit_entry = None
        try:
            with db_session() as con:
                if action == "set_fee":
                    amount = float(request.form.get("total_fee", ""))
                    if amount < 0:
                        raise ValueError
                    con.execute("INSERT INTO student_fees(roll,total_fee) VALUES(?,?) ON CONFLICT(roll) DO UPDATE SET total_fee=excluded.total_fee", (roll, amount))
                    audit_entry = ("fee_assigned", f"Roll: {roll}")
                    flash("Fee total saved.", "success")
                elif action == "payment":
                    amount = float(request.form.get("amount", ""))
                    payment_date = request.form.get("payment_date") or date.today().isoformat()
                    datetime.strptime(payment_date, "%Y-%m-%d")
                    if amount <= 0:
                        raise ValueError
                    con.execute("INSERT INTO fee_payments(roll,amount,payment_date,note) VALUES(?,?,?,?)", (roll, amount, payment_date, (request.form.get("note") or "")[:200]))
                    audit_entry = ("fee_payment_recorded", f"Roll: {roll}; amount: {amount:.2f}")
                    flash("Payment recorded.", "success")
        except (ValueError, sqlite3.IntegrityError):
            flash("Check the student and enter a valid amount and date.", "error")
        if audit_entry:
            audit(*audit_entry)
        return redirect(url_for("fees"))
    with db_session() as con:
        rows = con.execute("SELECT s.roll,s.name,s.department,COALESCE(f.total_fee,0) AS total_fee,COALESCE(SUM(p.amount),0) AS paid FROM students s LEFT JOIN student_fees f ON f.roll=s.roll LEFT JOIN fee_payments p ON p.roll=s.roll GROUP BY s.roll ORDER BY s.name").fetchall()
        payments = con.execute("SELECT p.*,s.name FROM fee_payments p JOIN students s ON s.roll=p.roll ORDER BY payment_date DESC,p.id DESC LIMIT 50").fetchall()
    return render_template("fees.html", rows=rows, payments=payments, today=date.today().isoformat())


@app.route("/exams", methods=["GET", "POST"])
@login_required
def exams():
    if request.method == "POST":
        try:
            roll = request.form.get("roll", "").strip()
            exam = request.form.get("exam_name", "").strip()[:100]
            subject = request.form.get("subject", "").strip()[:100]
            maximum = float(request.form.get("max_marks", ""))
            obtained = float(request.form.get("marks_obtained", ""))
            if not roll or not exam or not subject or maximum <= 0 or obtained < 0 or obtained > maximum:
                raise ValueError
            with db_session() as con:
                con.execute("INSERT INTO exam_marks(roll,exam_name,subject,max_marks,marks_obtained) VALUES(?,?,?,?,?) ON CONFLICT(roll,exam_name,subject) DO UPDATE SET max_marks=excluded.max_marks,marks_obtained=excluded.marks_obtained", (roll, exam, subject, maximum, obtained))
            audit("exam_mark_saved", f"Roll: {roll}; exam: {exam}")
            flash("Mark saved.", "success")
        except (ValueError, sqlite3.IntegrityError):
            flash("Enter a valid student, exam, subject, and mark (0 to maximum).", "error")
        return redirect(url_for("exams"))
    with db_session() as con:
        marks = con.execute("SELECT m.*,s.name FROM exam_marks m JOIN students s ON s.roll=m.roll ORDER BY exam_name,s.name,subject").fetchall()
        students_list = con.execute("SELECT roll,name FROM students ORDER BY name").fetchall()
    return render_template("exams.html", marks=marks, students=students_list)


@app.post("/exams/<int:mark_id>/delete")
@admin_required
def delete_mark(mark_id):
    with db_session() as con:
        con.execute("DELETE FROM exam_marks WHERE id=?", (mark_id,))
    audit("exam_mark_deleted", f"Record: {mark_id}")
    flash("Mark removed.", "success")
    return redirect(url_for("exams"))


@app.route("/import", methods=["GET", "POST"])
@admin_required
def import_csv():
    if request.method == "POST":
        upload = request.files.get("file")
        if not upload or not upload.filename.lower().endswith(".csv"):
            flash("Choose a CSV file.", "error")
            return redirect(url_for("import_csv"))
        try:
            text = upload.stream.read(MAX_UPLOAD_BYTES + 1).decode("utf-8-sig")
            if len(text.encode("utf-8")) > MAX_UPLOAD_BYTES:
                raise ValueError("File is too large.")
            reader = csv.DictReader(io.StringIO(text))
            required = {"name", "roll", "department"}
            if not reader.fieldnames or not required.issubset({x.strip().lower() for x in reader.fieldnames}):
                raise ValueError("CSV must have name, roll, and department columns.")
            with db_session() as con:
                for row in reader:
                    normalized = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
                    con.execute("INSERT INTO students(name,roll,department,mobile,email,dob,gender,year,address) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(roll) DO UPDATE SET name=excluded.name,department=excluded.department,mobile=excluded.mobile,email=excluded.email,dob=excluded.dob,gender=excluded.gender,year=excluded.year,address=excluded.address",
                                tuple(normalized.get(k, "") for k in ("name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address")))
            audit("students_imported_csv")
            flash("CSV import completed.", "success")
        except (UnicodeDecodeError, csv.Error, ValueError, sqlite3.Error) as exc:
            flash("Import failed: " + str(exc), "error")
        return redirect(url_for("import_csv"))
    return render_template("import.html")


@app.route("/export.csv")
@login_required
def export_csv():
    with db_session() as con:
        rows = con.execute("SELECT name,roll,department,mobile,email,dob,gender,year,address FROM students ORDER BY name").fetchall()
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["name", "roll", "department", "mobile", "email", "dob", "gender", "year", "address"])
    writer.writerows([tuple(spreadsheet_value(value) for value in row) for row in rows])
    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=students.csv"
    audit("students_exported_csv")
    return response


@app.route("/export.xlsx")
@login_required
def export_xlsx():
    from openpyxl import Workbook
    with db_session() as con:
        rows = con.execute("SELECT name,roll,department,mobile,email,dob,gender,year,address FROM students ORDER BY name").fetchall()
    book = Workbook()
    sheet = book.active
    sheet.title = "Students"
    sheet.append(["Name", "Roll", "Department", "Mobile", "Email", "Date of Birth", "Gender", "Year", "Address"])
    for row in rows:
        sheet.append([spreadsheet_value(value) for value in row])
    for column in sheet.columns:
        sheet.column_dimensions[column[0].column_letter].width = min(max(max(len(str(cell.value or "")) for cell in column) + 2, 12), 36)
    stream = io.BytesIO()
    book.save(stream)
    stream.seek(0)
    audit("students_exported_xlsx")
    return send_file(stream, as_attachment=True, download_name="students.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def spreadsheet_value(value):
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


@app.route("/export.pdf")
@login_required
def export_pdf():
    from reportlab.lib.pagesizes import landscape, letter
    from reportlab.pdfgen import canvas
    with db_session() as con:
        rows = con.execute("SELECT name,roll,department,mobile,email,year FROM students ORDER BY name").fetchall()
    stream = io.BytesIO()
    pdf = canvas.Canvas(stream, pagesize=landscape(letter))
    width, height = landscape(letter)
    y = height - 40
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(36, y, "Student Management — Student List")
    y -= 28
    pdf.setFont("Helvetica-Bold", 9)
    headers = ["Name", "Roll", "Department", "Mobile", "Email", "Year"]
    positions = [36, 220, 300, 430, 510, 710]
    for x, title in zip(positions, headers):
        pdf.drawString(x, y, title)
    y -= 8
    pdf.line(36, y, width - 36, y)
    y -= 16
    pdf.setFont("Helvetica", 8)
    for row in rows:
        vals = [str(row[k] or "")[:32] for k in ("name", "roll", "department", "mobile", "email", "year")]
        for x, val in zip(positions, vals):
            pdf.drawString(x, y, val)
        y -= 15
        if y < 36:
            pdf.showPage()
            y = height - 40
            pdf.setFont("Helvetica", 8)
    pdf.save()
    stream.seek(0)
    audit("students_exported_pdf")
    return send_file(stream, as_attachment=True, download_name="students.pdf", mimetype="application/pdf")


@app.route("/students/<roll>/id-card.pdf")
@login_required
def id_card(roll):
    from reportlab.lib.pagesizes import landscape
    from reportlab.pdfgen import canvas
    with db_session() as con:
        student = con.execute("SELECT * FROM students WHERE roll=?", (roll,)).fetchone()
    if not student:
        abort(404)
    stream = io.BytesIO()
    card_size = landscape((243, 153))
    pdf = canvas.Canvas(stream, pagesize=card_size)
    width, height = card_size
    pdf.setFillColorRGB(0.09, 0.21, 0.36)
    pdf.rect(0, height - 34, width, 34, fill=1, stroke=0)
    pdf.setFillColorRGB(1, 1, 1)
    pdf.setFont("Helvetica-Bold", 11)
    pdf.drawString(14, height - 22, "STUDENT ID CARD")
    pdf.setFillColorRGB(0.12, 0.16, 0.2)
    pdf.setFont("Helvetica-Bold", 10)
    pdf.drawString(14, height - 58, str(student["name"])[:30])
    pdf.setFont("Helvetica", 8)
    pdf.drawString(14, height - 74, "Roll: " + str(student["roll"]))
    pdf.drawString(14, height - 87, str(student["department"] or "")[:32])
    pdf.drawString(14, height - 100, str(student["year"] or "")[:20])
    pdf.save()
    stream.seek(0)
    return send_file(stream, as_attachment=True, download_name=f"id-card-{secure_filename(roll)}.pdf", mimetype="application/pdf")


@app.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if len(new) < 10:
            flash("New password must be at least 10 characters.", "error")
        else:
            changed = False
            with db_session() as con:
                user = con.execute("SELECT password_hash FROM app_users WHERE username=?", (session["user"],)).fetchone()
                if not user or not verify_password(current, user["password_hash"]):
                    flash("Current password is incorrect.", "error")
                else:
                    con.execute("UPDATE app_users SET password_hash=? WHERE username=?", (hash_password(new), session["user"]))
                    changed = True
            if changed:
                audit("password_changed")
                flash("Password changed.", "success")
                return redirect(url_for("dashboard"))
    return render_template("password.html")


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        role = request.form.get("role")
        if len(username) < 3 or len(username) > 32 or not all(c.isalnum() or c in "_.-" for c in username) or len(password) < 10 or role not in ("admin", "staff"):
            flash("Use a valid username, a password of at least 10 characters, and a role.", "error")
        else:
            try:
                with db_session() as con:
                    con.execute("INSERT INTO app_users(username,password_hash,role,is_active,created_at) VALUES(?,?,?,?,?)",
                                (username, hash_password(password), role, 1, datetime.now().isoformat(timespec="seconds")))
                audit("user_created", username)
                flash("User account created.", "success")
            except sqlite3.IntegrityError:
                flash("That username already exists.", "error")
        return redirect(url_for("users"))
    with db_session() as con:
        user_list = con.execute("SELECT username,role,is_active,created_at FROM app_users ORDER BY username").fetchall()
    return render_template("users.html", users=user_list)


@app.post("/admin/users/<username>/toggle")
@admin_required
def toggle_user(username):
    if username.casefold() == session["user"].casefold():
        flash("You cannot disable your own account.", "error")
    else:
        changed = False
        with db_session() as con:
            user = con.execute("SELECT is_active FROM app_users WHERE username=?", (username,)).fetchone()
            if user:
                con.execute("UPDATE app_users SET is_active=? WHERE username=?", (0 if user["is_active"] else 1, username))
                changed = True
        if changed:
            audit("user_status_changed", username)
            flash("Account status updated.", "success")
    return redirect(url_for("users"))


@app.route("/admin/audit")
@admin_required
def audit_log():
    with db_session() as con:
        logs = con.execute("SELECT username,action,details,created_at FROM audit_logs ORDER BY id DESC LIMIT 300").fetchall()
    return render_template("audit.html", logs=logs)


@app.route("/admin/backup")
@admin_required
def backup():
    fd, temp_path = tempfile.mkstemp(suffix=".sqlite3")
    os.close(fd)
    try:
        source = connect_db()
        target = sqlite3.connect(temp_path)
        source.backup(target)
        target.close()
        source.close()
        audit("database_backup_downloaded")
        response = send_file(temp_path, as_attachment=True, download_name="student-management-backup.sqlite3", mimetype="application/vnd.sqlite3")
        response.call_on_close(lambda: os.path.exists(temp_path) and os.unlink(temp_path))
        return response
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


@app.route("/admin/restore", methods=["GET", "POST"])
@admin_required
def restore():
    if request.method == "POST":
        file = request.files.get("backup")
        if request.form.get("confirm_restore") != "yes":
            flash("Confirm that you understand the restore replaces current records.", "error")
            return redirect(url_for("restore"))
        if not file or not file.filename.lower().endswith((".db", ".sqlite", ".sqlite3")):
            flash("Choose a SQLite backup file.", "error")
            return redirect(url_for("restore"))
        fd, temp_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        try:
            file.save(temp_path)
            check = sqlite3.connect(temp_path)
            try:
                integrity = check.execute("PRAGMA integrity_check").fetchone()[0]
                tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            finally:
                check.close()
            if integrity != "ok" or "students" not in tables:
                raise ValueError("The file is not a valid student database backup.")
            # Ensure the restored schema has all required tables before replacing current data.
            restore_copy = str(DB_PATH) + ".restore"
            os.replace(temp_path, restore_copy)
            DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            os.replace(restore_copy, DB_PATH)
            init_db()
            audit("database_restored")
            flash("Database restored.", "success")
        except (OSError, sqlite3.Error, ValueError) as exc:
            flash("Restore failed: " + str(exc), "error")
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
        return redirect(url_for("restore"))
    return render_template("restore.html")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.errorhandler(413)
def too_large(_error):
    return "Upload is too large. Maximum size is 5 MB.", 413


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)

