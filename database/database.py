import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'student.db')

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS placements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_name TEXT NOT NULL,
            role TEXT NOT NULL,
            package TEXT NOT NULL,
            eligibility_criteria REAL NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER,
            job_id INTEGER,
            status TEXT DEFAULT 'Applied',
            FOREIGN KEY(student_id) REFERENCES students(id),
            FOREIGN KEY(job_id) REFERENCES placements(id)
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS performance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER,
            subject TEXT NOT NULL,
            marks REAL NOT NULL,
            attendance REAL NOT NULL,
            FOREIGN KEY(student_id) REFERENCES students(id)
        )
    ''')

    conn.commit()
    conn.close()

def add_student(name, email, hashed_password):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('INSERT INTO students (name, email, password) VALUES (?, ?, ?)', (name, email, hashed_password))
    student_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return student_id

def get_student_by_email(email):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM students WHERE email = ?', (email,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def update_student_password(email, hashed_password):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('UPDATE students SET password = ? WHERE email = ?', (hashed_password, email))
    conn.commit()
    conn.close()

def get_all_students():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, name, email FROM students')
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_placements():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM placements')
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def apply_for_job(student_id, job_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('INSERT INTO applications (student_id, job_id) VALUES (?, ?)', (student_id, job_id))
    conn.commit()
    conn.close()

def get_student_performance(student_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT subject, marks, attendance FROM performance WHERE student_id = ?', (student_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]