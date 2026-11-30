# Student Management System — Web starter

This is the first web edition scaffold based on the desktop project's student, attendance, fees, and exam database structure. Currently implemented: sign-in, dashboard counts, add/list/search/delete students. Attendance, fee payments, exam marks, ID-card PDF generation, exports, audit logs, role management, and durable production database configuration still need to be ported and tested.

## Run locally
1. Install Python 3.10 or newer.
2. Run `pip install -r requirements.txt`.
3. Set a strong random `SECRET_KEY` environment variable.
4. Run `python app.py` and open `http://127.0.0.1:5000`.

First-run demo login: `admin` / `admin123`. Change/remove this default before any public or real-data use. Do not upload real student data, passwords, photos, or database files to GitHub.

## Deployment warning
The default SQLite database is suitable only for local testing. Many free web hosts have temporary filesystems; student records can disappear on restart/redeploy. Before real use, configure a persistent managed database, backups, a strong secret key, and HTTPS. This starter is not yet production-ready for sensitive student records.
