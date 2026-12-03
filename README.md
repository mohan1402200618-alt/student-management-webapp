# Student Management System — Web edition

This project ports the features from the Tkinter desktop application to a browser-based Flask app. It supports student records, search and filters, attendance, fee balances and payments, exam marks, CSV import, CSV/Excel/PDF exports, printable PDF ID cards, user roles, audit history, database backup and restore, and private student photo uploads.

## Run locally

1. Install Python 3.10 or newer.
2. Create and activate a virtual environment.
3. Install dependencies with `pip install -r requirements.txt`.
4. Set a long random `SECRET_KEY` and, if needed, `DATABASE_PATH` and `UPLOAD_DIRECTORY`.
5. Start the app with `python app.py` and open `http://127.0.0.1:5000`.
6. On first launch, create the administrator account in the setup screen. There is no default password.

For local testing, the database is created under `data/student_management.db`. To use an existing desktop database on the same computer, point `DATABASE_PATH` at a copy of that SQLite file. The app keeps existing student, attendance, fee, exam, and account tables and adds missing web fields as needed. Back up the database before migrating it.

## Deployment

Set a stable, private `SECRET_KEY`, use HTTPS, and configure persistent storage for the SQLite database and uploaded photos. The default local folders are not durable on many hosted platforms. Do not commit database files, student records, photos, passwords, or environment files. The `.gitignore` excludes local data and database files.

The app is a starter migration, not a security-reviewed student information system. Before storing real student records online, use a managed persistent database, backups, access controls, and a deployment environment that meets your institution's privacy requirements.
