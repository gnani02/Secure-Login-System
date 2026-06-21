
from flask import Flask, render_template, request, redirect, session
from flask_bcrypt import Bcrypt
import sqlite3
import pyotp

app = Flask(__name__)

app.secret_key = "secure_login_project"

bcrypt = Bcrypt(app)

@app.route('/')
def home():
    return redirect('/login')


# REGISTER
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username'].strip()
        password = request.form['password']

        if len(username) < 3:
            return "Username must be at least 3 characters"

        if len(password) < 6:
            return "Password must be at least 6 characters"

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        secret = pyotp.random_base32()

        conn = sqlite3.connect("database.db")

        try:
            conn.execute(
                "INSERT INTO users(username,password,secret) VALUES (?,?,?)",
                (username, hashed_password, secret)
            )

            conn.commit()

        except sqlite3.IntegrityError:
            conn.close()
            return "Username already exists"

        conn.close()

        return redirect('/login')

    return render_template('register.html')


# LOGIN
@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("database.db")

        cursor = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(user[2], password):

            secret = user[3]

            totp = pyotp.TOTP(secret)

            otp = totp.now()

            print("\nOTP =", otp)

            session['temp_user'] = username

            return redirect('/verify')

        return "Invalid Username or Password"

    return render_template('login.html')


# OTP VERIFY
@app.route('/verify', methods=['GET', 'POST'])
def verify():

    if 'temp_user' not in session:
        return redirect('/login')

    username = session['temp_user']

    conn = sqlite3.connect("database.db")

    cursor = conn.execute(
        "SELECT secret FROM users WHERE username=?",
        (username,)
    )

    secret = cursor.fetchone()[0]

    conn.close()

    totp = pyotp.TOTP(secret)

    if request.method == 'POST':

        otp = request.form['otp']

        if totp.verify(otp):

            session['user'] = username

            session.pop('temp_user')

            return redirect('/dashboard')

        return "Invalid OTP"

    return render_template('otp.html')


# DASHBOARD
@app.route('/dashboard')
def dashboard():

    if 'user' not in session:
        return redirect('/login')

    return render_template(
        'dashboard.html',
        username=session['user']
    )


# LOGOUT
@app.route('/logout')
def logout():

    session.clear()

    return redirect('/login')


if __name__ == '__main__':
    app.run(debug=True)