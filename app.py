import os
import smtplib
from email.message import EmailMessage

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    jsonify
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

import psycopg2
from psycopg2 import pool


app = Flask(__name__)

# =========================================================
# APP CONFIGURATION
# =========================================================

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "star_of_wins_secret_key"
)

# Used for email verification tokens
serializer = URLSafeTimedSerializer(app.secret_key)


# =========================================================
# DATABASE CONNECTION POOL
# =========================================================

try:

    db_pool = psycopg2.pool.SimpleConnectionPool(
        minconn=1,
        maxconn=10,

        host=os.environ.get(
            "DB_HOST",
            "localhost"
        ),

        database=os.environ.get(
            "DB_NAME",
            "star_of_wins"
        ),

        user=os.environ.get(
            "DB_USER",
            "postgres"
        ),

        password=os.environ.get(
            "DB_PASS",
            "atreyee2005"
        ),

        port=os.environ.get(
            "DB_PORT",
            "5432"
        )
    )

    print("Database connection pool initialized successfully.")

except Exception as e:

    print(
        f"Error initializing connection pool: {e}"
    )

    db_pool = None


def get_db_connection():

    if db_pool:
        return db_pool.getconn()

    raise RuntimeError(
        "Database connection pool is uninitialized."
    )


def release_db_connection(conn):

    if db_pool and conn:
        db_pool.putconn(conn)


# =========================================================
# EMAIL VERIFICATION
# =========================================================

def send_verification_email(email, verification_url):

    smtp_host = os.environ.get(
        "SMTP_HOST"
    )

    smtp_port = int(
        os.environ.get(
            "SMTP_PORT",
            "587"
        )
    )

    smtp_user = os.environ.get(
        "SMTP_USER"
    )

    smtp_password = os.environ.get(
        "SMTP_PASSWORD"
    )

    mail_from = os.environ.get(
        "MAIL_FROM",
        smtp_user
    )


    if not smtp_host or not smtp_user or not smtp_password:

        print("\n========================================")
        print("SMTP IS NOT CONFIGURED")
        print("Verification URL:")
        print(verification_url)
        print("========================================\n")

        return False


    message = EmailMessage()

    message["Subject"] = (
        "Verify your Star of Wins account ⭐"
    )

    message["From"] = mail_from

    message["To"] = email


    message.set_content(
        f"""
Welcome to Star of Wins! ⭐

You created an account with this email address.

Please verify your email address by opening this link:

{verification_url}

This verification link will expire after 1 hour.

If you did not create this account, you can safely ignore this email.

Star of Wins
A little universe of mine
"""
    )


    try:

        with smtplib.SMTP(
            smtp_host,
            smtp_port
        ) as server:

            server.starttls()

            server.login(
                smtp_user,
                smtp_password
            )

            server.send_message(
                message
            )

        return True

    except Exception as e:

        print(
            f"Error sending verification email: {e}"
        )

        return False


# =========================================================
# LOGIN
# =========================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )


        if not email or not password:

            flash(
                "Please provide both email and password."
            )

            return render_template(
                "index.html"
            )


        conn = get_db_connection()
        cursor = conn.cursor()


        try:

            cursor.execute(
                """
                SELECT
                    id,
                    email,
                    password,
                    is_verified
                FROM users
                WHERE LOWER(email) = LOWER(%s)
                """,
                (email,)
            )

            existing_user = cursor.fetchone()


            if not existing_user:

                flash(
                    "No account exists with this email. Please register first."
                )

                return render_template(
                    "index.html"
                )


            user_id = existing_user[0]
            stored_email = existing_user[1]
            stored_password_hash = existing_user[2]
            is_verified = existing_user[3]


            if not check_password_hash(
                stored_password_hash,
                password
            ):

                flash(
                    "Incorrect password!"
                )

                return render_template(
                    "index.html"
                )


            if not is_verified:

                flash(
                    "Please verify your email before logging in."
                )

                return render_template(
                    "index.html"
                )


            session["user_id"] = user_id
            session["email"] = stored_email

            return redirect(
                url_for("home")
            )


        except Exception as e:

            conn.rollback()

            print(
                f"Login error: {e}"
            )

            flash(
                "An unexpected error occurred. Please try again."
            )

            return render_template(
                "index.html"
            )


        finally:

            cursor.close()
            release_db_connection(conn)


    return render_template(
        "index.html"
    )


# =========================================================
# REGISTER
# =========================================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )

        confirm_password = request.form.get(
            "confirm_password",
            ""
        )


        # -------------------------------------------------
        # BASIC VALIDATION
        # -------------------------------------------------

        if not email or not password or not confirm_password:

            flash(
                "Please fill in all fields."
            )

            return render_template(
                "register.html"
            )


        if "@" not in email or "." not in email:

            flash(
                "Please enter a valid email address."
            )

            return render_template(
                "register.html"
            )


        if len(password) < 8:

            flash(
                "Password must contain at least 8 characters."
            )

            return render_template(
                "register.html"
            )


        if password != confirm_password:

            flash(
                "Passwords do not match."
            )

            return render_template(
                "register.html"
            )


        conn = get_db_connection()
        cursor = conn.cursor()


        try:

            # -------------------------------------------------
            # CHECK DUPLICATE EMAIL
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE LOWER(email) = LOWER(%s)
                """,
                (email,)
            )

            existing_user = cursor.fetchone()


            if existing_user:

                flash(
                    "An account with this email already exists."
                )

                return render_template(
                    "register.html"
                )


            # -------------------------------------------------
            # HASH PASSWORD
            # -------------------------------------------------

            hashed_password = generate_password_hash(
                password
            )


            # -------------------------------------------------
            # CREATE USER
            # -------------------------------------------------

            cursor.execute(
                """
                INSERT INTO users
                    (
                        email,
                        password,
                        is_verified
                    )
                VALUES
                    (
                        %s,
                        %s,
                        FALSE
                    )
                RETURNING id
                """,
                (
                    email,
                    hashed_password
                )
            )


            new_user_id = cursor.fetchone()[0]

            conn.commit()


            # -------------------------------------------------
            # CREATE VERIFICATION TOKEN
            # -------------------------------------------------

            token = serializer.dumps(
                {
                    "user_id": new_user_id,
                    "email": email
                },
                salt="email-verification"
            )


            verification_url = url_for(
                "verify_email",
                token=token,
                _external=True
            )


            # -------------------------------------------------
            # SEND VERIFICATION EMAIL
            # -------------------------------------------------

            email_sent = send_verification_email(
                email,
                verification_url
            )


            if email_sent:

                flash(
                    "Registration successful! "
                    "Check your email to verify your account."
                )

            else:

                flash(
                    "Your account was created, but the verification "
                    "email could not be sent. Check the Flask terminal "
                    "for the verification link."
                )


            return redirect(
                url_for("login")
            )


        except psycopg2.errors.UniqueViolation:

            conn.rollback()

            flash(
                "An account with this email already exists."
            )

            return render_template(
                "register.html"
            )


        except Exception as e:

            conn.rollback()

            print(
                f"Registration error: {e}"
            )

            flash(
                "Could not create your account. Please try again."
            )

            return render_template(
                "register.html"
            )


        finally:

            cursor.close()
            release_db_connection(conn)


    return render_template(
        "register.html"
    )


# =========================================================
# VERIFY EMAIL
# =========================================================

@app.route(
    "/verify-email/<token>"
)
def verify_email(token):

    try:

        data = serializer.loads(
            token,
            salt="email-verification",
            max_age=3600
        )


    except SignatureExpired:

        flash(
            "Your verification link has expired. "
            "Please register again."
        )

        return redirect(
            url_for("login")
        )


    except BadSignature:

        flash(
            "Invalid verification link."
        )

        return redirect(
            url_for("login")
        )


    user_id = data.get(
        "user_id"
    )

    email = data.get(
        "email"
    )


    if not user_id or not email:

        flash(
            "Invalid verification information."
        )

        return redirect(
            url_for("login")
        )


    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        cursor.execute(
            """
            UPDATE users
            SET is_verified = TRUE
            WHERE id = %s
              AND LOWER(email) = LOWER(%s)
            """,
            (
                user_id,
                email
            )
        )


        if cursor.rowcount == 0:

            conn.rollback()

            flash(
                "Could not verify this account."
            )

            return redirect(
                url_for("login")
            )


        conn.commit()


        flash(
            "Email verified successfully! "
            "You can now log in. ⭐"
        )


        return redirect(
            url_for("login")
        )


    except Exception as e:

        conn.rollback()

        print(
            f"Email verification error: {e}"
        )

        flash(
            "Could not verify your account."
        )

        return redirect(
            url_for("login")
        )


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# HOME / DASHBOARD
# =========================================================

@app.route("/home")
def home():

    if "user_id" not in session:

        return redirect(
            url_for("login")
        )


    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        cursor.execute(
            """
            SELECT
                id,
                user_id,
                title,
                description,
                created_at,
                importance,
                x_position,
                y_position
            FROM wins
            WHERE user_id = %s
            ORDER BY created_at DESC
            """,
            (user_id,)
        )

        wins = cursor.fetchall()


        cursor.execute(
            """
            SELECT
                from_win,
                to_win
            FROM connections
            WHERE user_id = %s
            """,
            (user_id,)
        )

        connections = cursor.fetchall()


        return render_template(
            "home.html",
            wins=wins,
            connections=connections
        )


    except Exception as e:

        print(
            f"Error loading dashboard: {e}"
        )

        flash(
            "Could not load your universe. Please refresh."
        )

        return render_template(
            "home.html",
            wins=[],
            connections=[]
        )


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# ADD WIN
# =========================================================

@app.route(
    "/add-win",
    methods=["GET", "POST"]
)
def add_win():

    if "user_id" not in session:

        return redirect(
            url_for("login")
        )


    if request.method == "POST":

        title = request.form.get(
            "title",
            ""
        ).strip()

        description = request.form.get(
            "description",
            ""
        ).strip()

        importance = request.form.get(
            "importance",
            1
        )

        user_id = session["user_id"]


        if not title:

            flash(
                "Please give your win a title!"
            )

            return render_template(
                "add_win.html"
            )


        try:

            importance = int(
                importance
            )

        except (ValueError, TypeError):

            importance = 1


        importance = max(
            1,
            min(5, importance)
        )


        conn = get_db_connection()
        cursor = conn.cursor()


        try:

            cursor.execute(
                """
                INSERT INTO wins
                    (
                        user_id,
                        title,
                        description,
                        importance
                    )
                VALUES
                    (
                        %s,
                        %s,
                        %s,
                        %s
                    )
                """,
                (
                    user_id,
                    title,
                    description,
                    importance
                )
            )


            conn.commit()


            flash(
                "Your win has been added! ⭐"
            )


            return redirect(
                url_for("home")
            )


        except Exception as e:

            conn.rollback()

            print(
                f"Error adding win: {e}"
            )

            flash(
                "Could not save your win. Please try again."
            )

            return render_template(
                "add_win.html"
            )


        finally:

            cursor.close()
            release_db_connection(conn)


    return render_template(
        "add_win.html"
    )


# =========================================================
# SAVE STAR POSITION
# =========================================================

@app.route(
    "/save-star-position",
    methods=["POST"]
)
def save_star_position():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "error": "Unauthorized"
        }), 401


    data = request.get_json(
        silent=True
    ) or {}


    win_id = data.get(
        "win_id"
    )

    x_position = data.get(
        "x_position"
    )

    y_position = data.get(
        "y_position"
    )


    if (
        win_id is None
        or x_position is None
        or y_position is None
    ):

        return jsonify({
            "success": False,
            "error": "Invalid input parameters"
        }), 400


    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        cursor.execute(
            """
            UPDATE wins
            SET
                x_position = %s,
                y_position = %s
            WHERE id = %s
              AND user_id = %s
            """,
            (
                float(x_position),
                float(y_position),
                int(win_id),
                user_id
            )
        )


        if cursor.rowcount == 0:

            conn.rollback()

            return jsonify({
                "success": False,
                "error": "Star not found"
            }), 404


        conn.commit()


        return jsonify({
            "success": True
        })


    except Exception as e:

        conn.rollback()

        print(
            f"Error saving star position: {e}"
        )

        return jsonify({
            "success": False,
            "error": "Database error"
        }), 500


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# SAVE STAR CONNECTION
# =========================================================

@app.route(
    "/save-connection",
    methods=["POST"]
)
def save_connection():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "error": "Unauthorized"
        }), 401


    data = request.get_json(
        silent=True
    ) or {}


    from_win = data.get(
        "from_win"
    )

    to_win = data.get(
        "to_win"
    )


    if (
        from_win is None
        or to_win is None
    ):

        return jsonify({
            "success": False,
            "error": "Invalid connection details"
        }), 400


    try:

        from_win = int(
            from_win
        )

        to_win = int(
            to_win
        )

    except (ValueError, TypeError):

        return jsonify({
            "success": False,
            "error": "Invalid star IDs"
        }), 400


    if from_win == to_win:

        return jsonify({
            "success": False,
            "message": "A star cannot connect to itself."
        }), 400


    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        # -------------------------------------------------
        # CHECK BOTH STARS BELONG TO USER
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM wins
            WHERE user_id = %s
              AND id IN (%s, %s)
            """,
            (
                user_id,
                from_win,
                to_win
            )
        )


        star_count = cursor.fetchone()[0]


        if star_count != 2:

            conn.rollback()

            return jsonify({
                "success": False,
                "message": "Invalid stars."
            }), 403


        # -------------------------------------------------
        # PREVENT DUPLICATE CONNECTION
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM connections
            WHERE user_id = %s
              AND (
                    (from_win = %s AND to_win = %s)
                    OR
                    (from_win = %s AND to_win = %s)
                  )
            """,
            (
                user_id,
                from_win,
                to_win,
                to_win,
                from_win
            )
        )


        existing_connection = cursor.fetchone()


        if existing_connection:

            conn.rollback()

            return jsonify({
                "success": False,
                "message": "These stars are already connected."
            })


        # -------------------------------------------------
        # CREATE CONNECTION
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO connections
                (
                    user_id,
                    from_win,
                    to_win
                )
            VALUES
                (
                    %s,
                    %s,
                    %s
                )
            """,
            (
                user_id,
                from_win,
                to_win
            )
        )


        conn.commit()


        return jsonify({
            "success": True
        })


    except Exception as e:

        conn.rollback()

        print(
            f"Error saving connection: {e}"
        )

        return jsonify({
            "success": False,
            "error": "Database error"
        }), 500


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# DELETE CONNECTION
# =========================================================

@app.route(
    "/delete-connection",
    methods=["POST"]
)
def delete_connection():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "error": "Unauthorized"
        }), 401


    data = request.get_json(
        silent=True
    ) or {}


    from_win = data.get(
        "from_win"
    )

    to_win = data.get(
        "to_win"
    )


    if from_win is None or to_win is None:

        return jsonify({
            "success": False,
            "error": "Invalid connection"
        }), 400


    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        cursor.execute(
            """
            DELETE FROM connections
            WHERE user_id = %s
              AND (
                    (from_win = %s AND to_win = %s)
                    OR
                    (from_win = %s AND to_win = %s)
                  )
            """,
            (
                user_id,
                int(from_win),
                int(to_win),
                int(to_win),
                int(from_win)
            )
        )


        if cursor.rowcount == 0:

            conn.rollback()

            return jsonify({
                "success": False,
                "error": "Connection not found"
            }), 404


        conn.commit()


        return jsonify({
            "success": True
        })


    except Exception as e:

        conn.rollback()

        print(
            f"Error deleting connection: {e}"
        )

        return jsonify({
            "success": False,
            "error": "Database error"
        }), 500


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# DELETE WIN / STAR
# =========================================================

@app.route(
    "/delete-win",
    methods=["POST"]
)
def delete_win():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "error": "Unauthorized"
        }), 401


    data = request.get_json(
        silent=True
    ) or {}


    win_id = data.get(
        "win_id"
    )


    if win_id is None:

        return jsonify({
            "success": False,
            "error": "Missing win ID"
        }), 400


    user_id = session["user_id"]

    conn = get_db_connection()
    cursor = conn.cursor()


    try:

        win_id = int(
            win_id
        )


        # -------------------------------------------------
        # VERIFY WIN BELONGS TO CURRENT USER
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM wins
            WHERE id = %s
              AND user_id = %s
            """,
            (
                win_id,
                user_id
            )
        )


        if not cursor.fetchone():

            conn.rollback()

            return jsonify({
                "success": False,
                "error": "Win not found"
            }), 404


        # -------------------------------------------------
        # DELETE CONNECTIONS FIRST
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM connections
            WHERE user_id = %s
              AND (
                    from_win = %s
                    OR
                    to_win = %s
                  )
            """,
            (
                user_id,
                win_id,
                win_id
            )
        )


        # -------------------------------------------------
        # DELETE WIN
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM wins
            WHERE id = %s
              AND user_id = %s
            """,
            (
                win_id,
                user_id
            )
        )


        conn.commit()


        return jsonify({
            "success": True
        })


    except Exception as e:

        conn.rollback()

        print(
            f"Error deleting win: {e}"
        )

        return jsonify({
            "success": False,
            "error": "Database error"
        }), 500


    finally:

        cursor.close()
        release_db_connection(conn)


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("login")
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        debug=True,
        port=5000
    )