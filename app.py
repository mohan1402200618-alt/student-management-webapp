import os, sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'change-this-before-public-use')
DB = os.environ.get('DATABASE_PATH', 'students.db')

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c

def init_db():
    with db() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin')''')
        c.execute('''CREATE TABLE IF NOT EXISTS students(name TEXT NOT NULL, roll TEXT PRIMARY KEY, department TEXT, mobile TEXT, email TEXT, dob TEXT, gender TEXT, year TEXT, address TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, roll TEXT NOT NULL, attendance_date TEXT NOT NULL, status TEXT NOT NULL, UNIQUE(roll,attendance_date))''')
        c.execute('''CREATE TABLE IF NOT EXISTS student_fees(roll TEXT PRIMARY KEY, total_fee REAL NOT NULL DEFAULT 0)''')
        c.execute('''CREATE TABLE IF NOT EXISTS fee_payments(id INTEGER PRIMARY KEY, roll TEXT NOT NULL, amount REAL NOT NULL, payment_date TEXT NOT NULL, note TEXT DEFAULT '')''')
        c.execute('''CREATE TABLE IF NOT EXISTS exam_marks(id INTEGER PRIMARY KEY, roll TEXT NOT NULL, exam_name TEXT NOT NULL, subject TEXT NOT NULL, max_marks REAL NOT NULL, marks_obtained REAL NOT NULL, UNIQUE(roll,exam_name,subject))''')
        if not c.execute('SELECT 1 FROM users LIMIT 1').fetchone():
            c.execute('INSERT INTO users VALUES(?,?,?)',('admin',generate_password_hash('admin123'),'admin'))

def login_required(fn):
    @wraps(fn)
    def wrapper(*a,**kw):
        if 'user' not in session: return redirect(url_for('login'))
        return fn(*a,**kw)
    return wrapper

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method=='POST':
        with db() as c: u=c.execute('SELECT * FROM users WHERE username=?',(request.form.get('username','').strip(),)).fetchone()
        if u and check_password_hash(u['password'],request.form.get('password','')):
            session['user']=u['username']; return redirect(url_for('index'))
        flash('Incorrect username or password.')
    return render_template('login.html')

@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    with db() as c:
        total=c.execute('SELECT COUNT(*) n FROM students').fetchone()['n']
        depts=c.execute('SELECT COUNT(DISTINCT department) n FROM students WHERE department IS NOT NULL AND department!=""').fetchone()['n']
        students=c.execute('SELECT * FROM students ORDER BY name').fetchall()
    return render_template('index.html',students=students,total=total,depts=depts)

@app.route('/students/add', methods=['POST'])
@login_required
def add_student():
    data=[request.form.get(k,'').strip() for k in ('name','roll','department','mobile','email','dob','gender','year','address')]
    if not data[0] or not data[1]: flash('Name and roll number are required.')
    else:
        try:
            with db() as c: c.execute('INSERT INTO students VALUES(?,?,?,?,?,?,?,?,?)',data)
            flash('Student added.')
        except sqlite3.IntegrityError: flash('That roll number already exists.')
    return redirect(url_for('index'))

@app.route('/students/<roll>/delete', methods=['POST'])
@login_required
def delete_student(roll):
    with db() as c:
        c.execute('DELETE FROM students WHERE roll=?',(roll,))
        c.execute('DELETE FROM attendance WHERE roll=?',(roll,))
        c.execute('DELETE FROM student_fees WHERE roll=?',(roll,))
        c.execute('DELETE FROM fee_payments WHERE roll=?',(roll,))
        c.execute('DELETE FROM exam_marks WHERE roll=?',(roll,))
    flash('Student and related records deleted.'); return redirect(url_for('index'))

@app.route('/health')
def health(): return {'status':'ok'}

init_db()
if __name__=='__main__': app.run(host='0.0.0.0',port=int(os.environ.get('PORT',5000)),debug=False)
