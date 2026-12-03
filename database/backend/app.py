
from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import os
import re
import secrets
import hashlib
import hmac
import smtplib
from dotenv import load_dotenv
from email.message import EmailMessage
from datetime import datetime, timedelta
from functools import wraps
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))
DB_PATH = os.path.abspath(
    os.path.join(BASE_DIR, "..", "database", "student.db")
)

# Email settings: configure these as environment variables.
SMTP_EMAIL = os.getenv("SMTP_EMAIL", "").strip()
SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "").replace(" ", "").strip()
SECRET_KEY = os.getenv("NEXORA_SECRET_KEY", "").strip()
ADMIN_USERNAME = os.getenv("NEXORA_ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.getenv("NEXORA_ADMIN_PASSWORD", "")
TOKEN_MAX_AGE = 8 * 60 * 60

def create_token_serializer():
    if not SECRET_KEY:
        raise RuntimeError("NEXORA_SECRET_KEY is not configured.")
    return URLSafeTimedSerializer(SECRET_KEY, salt="nexora-admin-auth")


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not SECRET_KEY:
            return jsonify({
                "success": False,
                "message": "Server security is not configured."
            }), 503

        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({
                "success": False,
                "message": "Admin login required."
            }), 401

        token = auth_header.split(" ", 1)[1].strip()

        try:
            payload = create_token_serializer().loads(
                token, max_age=TOKEN_MAX_AGE
            )

            if payload.get("role") != "admin":
                raise BadSignature("Invalid role")

        except SignatureExpired:
            return jsonify({
                "success": False,
                "message": "Admin session expired. Please log in again."
            }), 401

        except (BadSignature, RuntimeError):
            return jsonify({
                "success": False,
                "message": "Invalid admin session. Please log in again."
            }), 401

        return function(*args, **kwargs)

    return wrapper
OTP_STORE = {}
OTP_EXPIRY_MINUTES = 5


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        260000
    ).hex()
    return f"pbkdf2${salt}${hashed}"


def verify_password(password, stored_password):
    if not stored_password:
        return False

    if stored_password.startswith("pbkdf2$"):
        try:
            _, salt, saved_hash = stored_password.split("$", 2)
            check_hash = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                260000
            ).hex()
            return hmac.compare_digest(check_hash, saved_hash)
        except ValueError:
            return False

    # Compatibility with existing plain-text passwords.
    return hmac.compare_digest(password, stored_password)


def validate_email(email):
    return bool(re.fullmatch(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        email or ""
    ))


def send_otp_email(email, otp):
    if not SMTP_EMAIL or not SMTP_APP_PASSWORD:
        raise RuntimeError(
            "Email is not configured. Set SMTP_EMAIL and SMTP_APP_PASSWORD."
        )

    message = EmailMessage()
    message["Subject"] = "Nexora Campus - Password Reset OTP"
    message["From"] = SMTP_EMAIL
    message["To"] = email
    message.set_content(
        f"""Hello,

Your Nexora Campus password reset OTP is: {otp}

This OTP is valid for 5 minutes.
Do not share this OTP with anyone.

If you did not request this, please ignore this email.

Regards,
Nexora Campus Team
"""
    )

    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
        server.login(SMTP_EMAIL, SMTP_APP_PASSWORD)
        server.send_message(message)

def send_email(recipient, subject, body):
    if not SMTP_EMAIL or not SMTP_APP_PASSWORD:
        raise RuntimeError(
            "Email is not configured. Set SMTP_EMAIL and SMTP_APP_PASSWORD."
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = SMTP_EMAIL
    message["To"] = recipient
    message.set_content(body)

    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
        server.login(SMTP_EMAIL, SMTP_APP_PASSWORD)
        server.send_message(message)


def get_student_by_email(email):
    conn = get_db()
    student = conn.execute(
        "SELECT * FROM students WHERE lower(email) = lower(?)",
        (email,)
    ).fetchone()
    conn.close()
    return student


@app.route("/")
def home():
    return "Nexora Campus Backend is Running!"


@app.route("/health")
def health():
    try:
        conn = get_db()
        conn.execute("SELECT 1")
        conn.close()
        return jsonify({"success": True, "database": "connected"})
    except Exception:
        return jsonify({"success": False, "database": "error"}), 500


@app.route("/students", methods=["GET"])
@admin_required
def get_students():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, name, roll_no, email, course,
               marks, attendance, username
        FROM students
        ORDER BY id
    """).fetchall()
    conn.close()

    result = [dict(row) for row in rows]
    return jsonify({"students": result, "total": len(result)})


@app.route("/stats", methods=["GET"])
@admin_required
def stats():
    conn = get_db()
    row = conn.execute("""
        SELECT COUNT(*) AS total,
               AVG(marks) AS avg_marks,
               AVG(attendance) AS avg_attendance
        FROM students
    """).fetchone()
    conn.close()

    return jsonify({
        "total": row["total"],
        "average_marks": round(row["avg_marks"] or 0, 1),
        "average_attendance": round(row["avg_attendance"] or 0, 1)
    })

@app.route("/admin-login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not ADMIN_USERNAME or not ADMIN_PASSWORD or not SECRET_KEY:
        return jsonify({
            "success": False,
            "message": "Admin security settings are missing on the server."
        }), 503

    username_ok = hmac.compare_digest(username, ADMIN_USERNAME)
    password_ok = hmac.compare_digest(password, ADMIN_PASSWORD)

    if not username_ok or not password_ok:
        return jsonify({
            "success": False,
            "message": "Invalid admin username or password."
        }), 401

    token = create_token_serializer().dumps({
        "role": "admin",
        "username": ADMIN_USERNAME
    })

    return jsonify({
        "success": True,
        "message": "Admin login successful.",
        "token": token
    })

def create_student_token_serializer():
    if not SECRET_KEY:
        raise RuntimeError("NEXORA_SECRET_KEY is not configured.")

    return URLSafeTimedSerializer(
        SECRET_KEY,
        salt="nexora-student-auth"
    )


def student_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if not SECRET_KEY:
            return jsonify({
                "success": False,
                "message": "Server security is not configured."
            }), 503

        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({
                "success": False,
                "message": "Student login required."
            }), 401

        token = auth_header.split(" ", 1)[1].strip()

        try:
            payload = create_student_token_serializer().loads(
                token, max_age=8 * 60 * 60
            )

            if payload.get("role") != "student":
                raise BadSignature("Invalid student role")

        except (BadSignature, SignatureExpired, RuntimeError):
            return jsonify({
                "success": False,
                "message": "Invalid or expired student session."
            }), 401

        request.student_id = payload.get("student_id")
        return function(*args, **kwargs)

    return wrapper


def admin_or_student_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if not SECRET_KEY:
            return jsonify({
                "success": False,
                "message": "Server security is not configured."
            }), 503

        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({
                "success": False,
                "message": "Login required."
            }), 401

        token = auth_header.split(" ", 1)[1].strip()

        try:
            payload = create_token_serializer().loads(
                token, max_age=TOKEN_MAX_AGE
            )

            if payload.get("role") == "admin":
                request.user_role = "admin"
                return function(*args, **kwargs)

        except (BadSignature, SignatureExpired, RuntimeError):
            pass

        try:
            payload = create_student_token_serializer().loads(
                token, max_age=8 * 60 * 60
            )

            if payload.get("role") != "student":
                raise BadSignature("Invalid student role")

            request.student_id = payload.get("student_id")
            request.user_role = "student"

            if request.student_id is None:
                raise BadSignature("Student ID missing")

            return function(*args, **kwargs)

        except (BadSignature, SignatureExpired, RuntimeError):
            return jsonify({
                "success": False,
                "message": "Invalid or expired login session."
            }), 401

    return wrapper

@app.route("/login", methods=["POST"])
def login():
    
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({
            "success": False,
            "message": "Email and password are required."
        }), 400

    conn = get_db()

    student = conn.execute(
        "SELECT * FROM students WHERE lower(email) = lower(?)",
        (email,)
    ).fetchone()

    if not student or not verify_password(password, student["password"]):
        conn.close()
        return jsonify({
            "success": False,
            "message": "Invalid email or password."
        }), 401

    if not student["password"].startswith("pbkdf2$"):
        conn.execute(
            "UPDATE students SET password = ? WHERE id = ?",
            (hash_password(password), student["id"])
        )
        conn.commit()

    safe_student = {
        key: student[key]
        for key in [
            "id", "name", "roll_no", "email", "course",
            "marks", "attendance", "username"
        ]
    }

    conn.close()

    token = create_student_token_serializer().dumps({
        "role": "student",
        "student_id": safe_student["id"]
    })

    return jsonify({
        "success": True,
        "student": safe_student,
        "token": token
    })
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    course = (data.get("course") or "").strip()
    password = data.get("password") or ""

    if not name or not email or not course or not password:
        return jsonify({
            "success": False,
            "message": "All fields are required."
        }), 400

    if not validate_email(email):
        return jsonify({
            "success": False,
            "message": "Please enter a valid email address."
        }), 400

    if len(password) < 4:
        return jsonify({
            "success": False,
            "message": "Password must contain at least 8 characters."
        }), 400

    conn = get_db()

    try:
        last_id = conn.execute(
            "SELECT MAX(id) FROM students"
        ).fetchone()[0]
        new_id = (last_id or 0) + 1
        roll_no = f"24BSCS{1000 + new_id}"
        username = name.lower()

        subjects = [
            "Data Structures",
            "Python",
            "Java",
            "Database",
            "Computer Networks",
            "Cyber Security",
            "Data Visualization"
        ]
        marks_values = [78, 82, 75, 88, 80, 85, 81]
        attendance_values = [86, 90, 84, 92, 88, 87, 91]

        overall_marks = round(sum(marks_values) / len(marks_values), 1)
        overall_attendance = round(
            sum(attendance_values) / len(attendance_values), 1
        )

        cursor = conn.execute("""
            INSERT INTO students
            (name, roll_no, email, course, marks,
             attendance, username, password)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            name, roll_no, email, course,
            overall_marks, overall_attendance,
            username, hash_password(password)
        ))

        student_id = cursor.lastrowid

        for index, subject in enumerate(subjects):
            conn.execute("""
                INSERT INTO marks (student_id, subject, marks)
                VALUES (?, ?, ?)
            """, (student_id, subject, marks_values[index]))

            conn.execute("""
                INSERT INTO attendance (student_id, subject, attendance)
                VALUES (?, ?, ?)
            """, (student_id, subject, attendance_values[index]))

        conn.commit()
        conn.close()

        return jsonify({
            "success": True,
            "message": "Student registered successfully.",
            "student_id": student_id,
            "roll_no": roll_no
        }), 201

    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({
            "success": False,
            "message": "This email is already registered."
        }), 409


@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()

    if not validate_email(email):
        return jsonify({
            "success": False,
            "message": "Please enter a valid email address."
        }), 400

    student = get_student_by_email(email)

    if not student:
        return jsonify({
            "success": False,
            "message": "No account found with this email address."
        }), 404

    otp = f"{secrets.randbelow(1000000):06d}"

    try:
        send_otp_email(email, otp)
    except Exception as error:
        app.logger.error("OTP email error: %s", error)
        return jsonify({
            "success": False,
            "message": "OTP email could not be sent. Check email configuration."
        }), 500

    OTP_STORE[email.lower()] = {
        "otp_hash": hashlib.sha256(otp.encode()).hexdigest(),
        "expires": datetime.now() + timedelta(minutes=OTP_EXPIRY_MINUTES),
        "attempts": 0
    }

    return jsonify({
        "success": True,
        "message": "OTP sent to your registered email address."
    })


@app.route("/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}

    email = (data.get("email") or "").strip().lower()
    otp = str(data.get("otp") or "").strip()
    new_password = data.get("new_password") or ""

    if not email or not otp or not new_password:
        return jsonify({
            "success": False,
            "message": "Email, OTP and new password are required."
        }), 400

    if len(new_password) < 8:
        return jsonify({
            "success": False,
            "message": "Password must contain at least 8 characters."
        }), 400

    record = OTP_STORE.get(email)

    if not record:
        return jsonify({
            "success": False,
            "message": "Please request a new OTP."
        }), 400

    if datetime.now() > record["expires"]:
        OTP_STORE.pop(email, None)
        return jsonify({
            "success": False,
            "message": "OTP expired. Please request a new one."
        }), 400

    if record["attempts"] >= 5:
        OTP_STORE.pop(email, None)
        return jsonify({
            "success": False,
            "message": "Too many incorrect attempts. Request a new OTP."
        }), 429

    submitted_hash = hashlib.sha256(otp.encode()).hexdigest()

    if not hmac.compare_digest(submitted_hash, record["otp_hash"]):
        record["attempts"] += 1
        return jsonify({
            "success": False,
            "message": "Incorrect OTP."
        }), 400

    conn = get_db()
    cursor = conn.execute(
        "UPDATE students SET password = ? WHERE lower(email) = lower(?)",
        (hash_password(new_password), email)
    )
    conn.commit()
    conn.close()

    OTP_STORE.pop(email, None)

    if cursor.rowcount == 0:
        return jsonify({
            "success": False,
            "message": "Account not found."
        }), 404

    return jsonify({
        "success": True,
        "message": "Password changed successfully. Please log in."
    })


@app.route("/student/<int:student_id>", methods=["GET"])
@admin_required
def get_student(student_id):
    conn = get_db()
    row = conn.execute("""
        SELECT id, name, roll_no, email, course,
               marks, attendance, username
        FROM students WHERE id = ?
    """, (student_id,)).fetchone()
    conn.close()

    if not row:
        return jsonify({"message": "Student not found."}), 404

    return jsonify(dict(row))


@app.route("/student/<int:student_id>", methods=["PUT"])
@admin_required
def update_student(student_id):
    data = request.get_json(silent=True) or {}

    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    course = (data.get("course") or "").strip()

    try:
        marks = float(data.get("marks"))
        attendance = float(data.get("attendance"))
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "message": "Marks and attendance must be numbers."
        }), 400

    if not name or not email or not course:
        return jsonify({
            "success": False,
            "message": "Name, email and course are required."
        }), 400

    if not validate_email(email):
        return jsonify({
            "success": False,
            "message": "Invalid email address."
        }), 400

    if not 0 <= marks <= 100 or not 0 <= attendance <= 100:
        return jsonify({
            "success": False,
            "message": "Marks and attendance must be between 0 and 100."
        }), 400

    conn = get_db()

    try:
        cursor = conn.execute("""
            UPDATE students
            SET name = ?, email = ?, course = ?,
                marks = ?, attendance = ?
            WHERE id = ?
        """, (name, email, course, marks, attendance, student_id))

        if cursor.rowcount == 0:
            conn.close()
            return jsonify({
                "success": False,
                "message": "Student not found."
            }), 404

        conn.commit()
        conn.close()

        return jsonify({
            "success": True,
            "message": "Student updated successfully."
        })

    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Email already exists."
        }), 409


@app.route("/student", methods=["POST"])
@admin_required
def add_student():
    data = request.get_json(silent=True) or {}

    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip()
    course = (data.get("course") or "").strip()
    password = data.get("password") or ""

    try:
        marks = float(data.get("marks", 0))
        attendance = float(data.get("attendance", 0))
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "message": "Marks and attendance must be numbers."
        }), 400

    if not name or not email or not course or not password:
        return jsonify({
            "success": False,
            "message": "All fields are required."
        }), 400

    if len(password) < 8:
        return jsonify({
            "success": False,
            "message": "Password must contain at least 8 characters."
        }), 400

    if not 0 <= marks <= 100 or not 0 <= attendance <= 100:
        return jsonify({
            "success": False,
            "message": "Marks and attendance must be between 0 and 100."
        }), 400

    conn = get_db()

    try:
        last_id = conn.execute(
            "SELECT MAX(id) FROM students"
        ).fetchone()[0]
        new_id = (last_id or 0) + 1
        roll_no = f"24BSCS{1000 + new_id}"

        cursor = conn.execute("""
            INSERT INTO students
            (name, roll_no, email, course, marks,
             attendance, username, password)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            name, roll_no, email, course,
            marks, attendance, name.lower(),
            hash_password(password)
        ))

        student_id = cursor.lastrowid

        subjects = [
            "Data Structures", "Python", "Java", "Database",
            "Computer Networks", "Cyber Security", "Data Visualization"
        ]

        for subject in subjects:
            conn.execute("""
                INSERT INTO marks (student_id, subject, marks)
                VALUES (?, ?, ?)
            """, (student_id, subject, marks))

            conn.execute("""
                INSERT INTO attendance (student_id, subject, attendance)
                VALUES (?, ?, ?)
            """, (student_id, subject, attendance))

        conn.commit()
        conn.close()

        return jsonify({
            "success": True,
            "message": "Student added successfully.",
            "student_id": student_id,
            "roll_no": roll_no
        }), 201

    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Email already exists."
        }), 409


@app.route("/student/<int:student_id>", methods=["DELETE"])
@admin_required
def delete_student(student_id):
    conn = get_db()

    student = conn.execute(
        "SELECT id FROM students WHERE id = ?",
        (student_id,)
    ).fetchone()

    if not student:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Student not found."
        }), 404

    conn.execute("DELETE FROM marks WHERE student_id = ?", (student_id,))
    conn.execute(
        "DELETE FROM attendance WHERE student_id = ?",
        (student_id,)
    )
    conn.execute("DELETE FROM students WHERE id = ?", (student_id,))
    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Student deleted successfully."
    })




@app.route("/marks/<int:student_id>", methods=["GET"])
@admin_or_student_required
def get_marks(student_id):

    if request.user_role == "student" and student_id != request.student_id:
        return jsonify({
            "success": False,
            "message": "Unauthorized access"
        }), 403

    conn = get_db()

    rows = conn.execute("""
        SELECT subject, marks FROM marks
        WHERE student_id = ?
    """, (student_id,)).fetchall()

    conn.close()

    return jsonify([dict(row) for row in rows])


@app.route("/attendance/<int:student_id>", methods=["GET"])
@admin_or_student_required
def get_attendance(student_id):

    if request.user_role == "student" and student_id != request.student_id:
        return jsonify({
            "success": False,
            "message": "Unauthorized access"
        }), 403

    conn = get_db()

    rows = conn.execute("""
        SELECT subject, attendance FROM attendance
        WHERE student_id = ?
    """, (student_id,)).fetchall()

    conn.close()

    return jsonify([dict(row) for row in rows])

@app.route("/search", methods=["GET"])
@admin_required
def search_students():
    query = request.args.get("q", "").strip()
    conn = get_db()

    rows = conn.execute("""
        SELECT id, name, roll_no, email, course,
               marks, attendance, username
        FROM students
        WHERE name LIKE ? OR roll_no LIKE ? OR email LIKE ?
        ORDER BY id
    """, (f"%{query}%", f"%{query}%", f"%{query}%")).fetchall()

    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/report/<int:student_id>", methods=["GET"])
@student_required
def report(student_id):
    if student_id != request.student_id:
     return jsonify({"message": "Access denied."}), 403
    conn = get_db()

    student = conn.execute("""
        SELECT id, name, roll_no, email, course,
               marks, attendance, username
        FROM students WHERE id = ?
    """, (student_id,)).fetchone()

    if not student:
        conn.close()
        return jsonify({"message": "Student not found."}), 404

    marks = conn.execute("""
        SELECT subject, marks FROM marks WHERE student_id = ?
    """, (student_id,)).fetchall()

    attendance = conn.execute("""
        SELECT subject, attendance FROM attendance WHERE student_id = ?
    """, (student_id,)).fetchall()

    conn.close()

    return jsonify({
        "student": dict(student),
        "marks": [dict(row) for row in marks],
        "attendance": [dict(row) for row in attendance]
    })


# ================= PLACEMENT MODULE API =================

def create_placement_tables():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS placements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company TEXT NOT NULL,
            role TEXT NOT NULL,
            location TEXT NOT NULL,
            min_cgpa REAL DEFAULT 0,
            skills TEXT,
            description TEXT,
            package TEXT,
            apply_link TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS placement_applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            placement_id INTEGER NOT NULL,
            status TEXT DEFAULT 'Applied',
            applied_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_id, placement_id),
            FOREIGN KEY(student_id) REFERENCES students(id),
            FOREIGN KEY(placement_id) REFERENCES placements(id)
        )
    """)

    # Add sample opportunities only when the table is empty.
    total = conn.execute(
        "SELECT COUNT(*) FROM placements"
    ).fetchone()[0]

    if total == 0:
        sample_jobs = [
            (
                "ABC Technologies", "Software Developer", "Noida",
                7.0, "Python, SQL", "Develop and maintain software applications.",
                "3–5 LPA", ""
            ),
            (
                "XYZ Solutions", "Web Developer", "Delhi",
                6.5, "HTML, CSS, JavaScript",
                "Work on responsive websites and web applications.",
                "2.5–4 LPA", ""
            ),
            (
                "TechNova Pvt. Ltd.", "Python Developer", "Gurugram",
                7.0, "Python, Flask, SQL",
                "Build backend applications using Python and Flask.",
                "3–5 LPA", ""
            )
        ]

        conn.executemany("""
            INSERT INTO placements
            (company, role, location, min_cgpa, skills,
             description, package, apply_link)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, sample_jobs)

    conn.commit()
    conn.close()


@app.route("/placements", methods=["GET"])
def get_placements():
    create_placement_tables()
    conn = get_db()

    jobs = conn.execute("""
        SELECT * FROM placements
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return jsonify({
        "success": True,
        "placements": [dict(job) for job in jobs]
    })


@app.route("/placements", methods=["POST"])
@admin_required
def add_placement():
    create_placement_tables()
    data = request.get_json() or {}

    company = str(data.get("company", "")).strip()
    role = str(data.get("role", "")).strip()
    location = str(data.get("location", "")).strip()
    skills = str(data.get("skills", "")).strip()
    description = str(data.get("description", "")).strip()
    package = str(data.get("package", "")).strip()
    apply_link = str(data.get("apply_link", "")).strip()

    try:
        min_cgpa = float(data.get("min_cgpa", 0))
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "message": "Minimum CGPA must be a number."
        }), 400

    if not company or not role or not location:
        return jsonify({
            "success": False,
            "message": "Company, role and location are required."
        }), 400

    if not 0 <= min_cgpa <= 10:
        return jsonify({
            "success": False,
            "message": "CGPA must be between 0 and 10."
        }), 400

    conn = get_db()
    cursor = conn.execute("""
        INSERT INTO placements
        (company, role, location, min_cgpa, skills,
         description, package, apply_link)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        company, role, location, min_cgpa, skills,
        description, package, apply_link
    ))

    placement_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Placement opportunity added successfully.",
        "placement_id": placement_id
    }), 201


@app.route("/placements/<int:placement_id>", methods=["DELETE"])
@admin_required
def delete_placement(placement_id):
    create_placement_tables()
    conn = get_db()

    job = conn.execute(
        "SELECT id FROM placements WHERE id = ?",
        (placement_id,)
    ).fetchone()

    if not job:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Placement opportunity not found."
        }), 404

    conn.execute(
        "DELETE FROM placement_applications WHERE placement_id = ?",
        (placement_id,)
    )
    conn.execute(
        "DELETE FROM placements WHERE id = ?",
        (placement_id,)
    )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Placement opportunity deleted successfully."
    })


@app.route("/applications", methods=["POST"])
@student_required
def apply_for_placement():

    create_placement_tables()
    data = request.get_json(silent=True) or {}

    student_id = request.student_id

    try:
        placement_id = int(data.get("placement_id"))
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "message": "Invalid placement ID."
        }), 400

    conn = get_db()

    student = conn.execute(
        "SELECT id FROM students WHERE id = ?",
        (student_id,)
    ).fetchone()

    job = conn.execute(
        "SELECT id FROM placements WHERE id = ?",
        (placement_id,)
    ).fetchone()

    if not student or not job:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Student or placement opportunity not found."
        }), 404

    existing = conn.execute("""
        SELECT id FROM placement_applications
        WHERE student_id = ? AND placement_id = ?
    """, (student_id, placement_id)).fetchone()

    if existing:
        conn.close()
        return jsonify({
            "success": False,
            "message": "You have already applied for this opportunity."
        }), 409

    conn.execute("""
        INSERT INTO placement_applications
        (student_id, placement_id)
        VALUES (?, ?)
    """, (student_id, placement_id))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Your application has been submitted successfully."
    }), 201

@app.route("/applications/student/<int:student_id>", methods=["GET"])
@student_required
def get_student_applications(student_id):

    if student_id != request.student_id:
             return jsonify({
            "success": False,
            "message": "You are not allowed to access these applications."
        }), 403

    create_placement_tables()
    conn = get_db()

    applications = conn.execute("""
        SELECT
            a.id AS application_id,
            a.status,
            a.applied_at,
            p.id AS placement_id,
            p.company,
            p.role,
            p.location,
            p.package
        FROM placement_applications a
        JOIN placements p ON p.id = a.placement_id
        WHERE a.student_id = ?
        ORDER BY a.id DESC
    """, (student_id,)).fetchall()

    conn.close()

    return jsonify({
        "success": True,
        "applications": [dict(row) for row in applications]
    })
@app.route("/applications", methods=["GET"])
@admin_required
def get_all_applications():
    create_placement_tables()
    conn = get_db()

    applications = conn.execute("""
        SELECT
            a.id AS application_id,
            a.status,
            a.applied_at,
            s.name AS student_name,
            s.roll_no,
            s.email,
            s.course,
            p.company,
            p.role
        FROM placement_applications a
        JOIN students s ON s.id = a.student_id
        JOIN placements p ON p.id = a.placement_id
        ORDER BY a.id DESC
    """).fetchall()

    conn.close()

    return jsonify({
        "success": True,
        "applications": [dict(row) for row in applications]
    })



@app.route("/applications/<int:application_id>", methods=["PATCH"])
@admin_required
def update_application_status(application_id):
    create_placement_tables()
    data = request.get_json() or {}

    status = str(data.get("status", "")).strip()

    allowed_statuses = [
        "Applied",
        "Under Review",
        "Shortlisted",
        "Selected",
        "Rejected"
    ]

    if status not in allowed_statuses:
        return jsonify({
            "success": False,
            "message": "Invalid application status."
        }), 400

    conn = get_db()

    # Get student and placement details
    application = conn.execute("""
        SELECT
            pa.status AS old_status,
            s.name AS student_name,
            s.email AS student_email,
            p.company,
            p.role
        FROM placement_applications pa
        JOIN students s ON pa.student_id = s.id
        JOIN placements p ON pa.placement_id = p.id
        WHERE pa.id = ?
    """, (application_id,)).fetchone()

    if not application:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Application not found."
        }), 404

    old_status = application["old_status"]

    # Update application status
    conn.execute("""
        UPDATE placement_applications
        SET status = ?
        WHERE id = ?
    """, (status, application_id))

    conn.commit()
    conn.close()

    # Do not send duplicate email if status is unchanged
    if old_status == status:
        return jsonify({
            "success": True,
            "message": "Application status is already " + status + "."
        })

    # Prepare email notification
    student_email = application["student_email"]
    student_name = application["student_name"]
    company = application["company"]
    role = application["role"]

    subject = "Nexora Campus - Placement Application Update"

    body = f"""
Hello {student_name},

Your placement application status has been updated.

Company: {company}
Job Role: {role}

Previous Status: {old_status}
New Status: {status}

Please log in to your Nexora Campus account
to check your application details.

Best Regards,
Nexora Campus Placement Team
"""

    # Send notification email
    try:
        if student_email:
            send_email(student_email, subject, body)

            return jsonify({
                "success": True,
                "message": "Status updated and email notification sent!",
                "notification_sent": True
            })

        return jsonify({
            "success": True,
            "message": "Status updated, but student email was not found.",
            "notification_sent": False
        })

    except Exception as e:
        print("Placement notification email error:", e)

        return jsonify({
            "success": True,
            "message": "Status updated, but email notification could not be sent.",
            "notification_sent": False
        })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
