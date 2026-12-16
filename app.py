from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    g,
    jsonify,
)

import os
from functools import wraps
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    g,
)
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------
# 1. APP SETUP & DATABASE CONFIG
# ---------------------------------------------------------
app = Flask(__name__)

# Secret key is used by Flask to sign session cookies and flash messages.
# In production, set the SECRET_KEY environment variable instead of using the fallback.
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")

DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "TSTASDTSTASD1205",
    "database": "media_tracker",
}


# ---------------------------------------------------------
# 2. DATABASE HELPER (get_db + auto-cleanup)
# ---------------------------------------------------------
def get_db():
    """Return a MySQL connection for the current request, reusing it via Flask's `g`."""
    if "db" not in g:
        g.db = mysql.connector.connect(**DB_CONFIG)
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    """Automatically close the database connection when the request finishes."""
    db = g.pop("db", None)
    if db is not None and db.is_connected():
        db.close()


# ---------------------------------------------------------
# 3. CONTEXT PROCESSOR
# ---------------------------------------------------------
@app.context_processor
def inject_session():
    """Make `session` (user_id, username, role) available in every Jinja template."""
    return dict(session=session)


# ---------------------------------------------------------
# 4. AUTH DECORATORS (login_required & admin_required)
# ---------------------------------------------------------
def login_required(f):
    """Redirect to /login if the user is not logged in."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """
    Require a logged-in admin user.
    Checks the database role on EVERY request so role changes take effect immediately.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "error")
            return redirect(url_for("login"))

        db = get_db()
        cursor = db.cursor(dictionary=True)
        try:
            cursor.execute("SELECT role FROM users WHERE id = %s", (session["user_id"],))
            user = cursor.fetchone()
        finally:
            cursor.close()

        # If the user was deleted while still holding a session cookie, log them out
        if not user:
            session.clear()
            flash("Your account is no longer active.", "error")
            return redirect(url_for("login"))

        # Keep session role in sync with the database
        session["role"] = user["role"]

        if user["role"] != "admin":
            abort(403)  # HTTP 403 Forbidden for non-admin users

        return f(*args, **kwargs)
    return decorated_function


# ---------------------------------------------------------
# 5. AUTH ROUTES (Register, Login, Logout)
# ---------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    # Read and clean form inputs
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    # Validate against contract rules
    if not (3 <= len(username) <= 30):
        flash("Username must be between 3 and 30 characters.", "error")
        return render_template("register.html")

    if "@" not in email:
        flash("Please enter a valid email address.", "error")
        return render_template("register.html")

    if len(password) < 6:
        flash("Password must be at least 6 characters long.", "error")
        return render_template("register.html")

    if password != confirm_password:
        flash("Passwords do not match.", "error")
        return render_template("register.html")

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        # Check for duplicate username or email (parameterized to prevent SQL injection)
        cursor.execute(
            "SELECT id FROM users WHERE username = %s OR email = %s",
            (username, email),
        )
        if cursor.fetchone():
            flash("Username or email is already taken.", "error")
            return render_template("register.html")

        # Hash the password before storing it
        password_hash = generate_password_hash(password)

        # Insert the new user (default role is 'user')
        cursor.execute(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'user')
            """,
            (username, email, password_hash),
        )
        new_user_id = cursor.lastrowid

        # Record registration in activity_log
        cursor.execute(
            """
            INSERT INTO activity_log (user_id, action, details)
            VALUES (%s, 'register', %s)
            """,
            (new_user_id, username),
        )
        db.commit()

        # Log the new user in right away
        session.clear()
        session["user_id"] = new_user_id
        session["username"] = username
        session["role"] = "user"

        flash("Account created! Welcome to Media Tracker.", "success")
        return redirect("/")
    finally:
        cursor.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    # `identifier` can be either a username or an email
    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "")

    if not identifier or not password:
        flash("Please enter both your username/email and password.", "error")
        return render_template("login.html")

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT id, username, password_hash, role
            FROM users
            WHERE username = %s OR email = %s
            """,
            (identifier, identifier),
        )
        user = cursor.fetchone()

        # Verify user exists and password matches the stored hash
        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid username/email or password.", "error")
            return render_template("login.html")

        # Update last_login timestamp
        cursor.execute(
            "UPDATE users SET last_login = NOW() WHERE id = %s",
            (user["id"],),
        )

        # Record login in activity_log
        cursor.execute(
            """
            INSERT INTO activity_log (user_id, action, details)
            VALUES (%s, 'login', %s)
            """,
            (user["id"], user["username"]),
        )
        db.commit()

        # Save user info in the session cookie
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        flash(f"Welcome back, {user['username']}!", "success")
        return redirect("/")
    finally:
        cursor.close()


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect("/")



# ---------------------------------------------------------
# SECTION 2. PUBLIC PAGES AND MEDIA TRACKING
# ---------------------------------------------------------
@app.route("/")
def home():
    """Show the highest-rated media on the home page."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT m.id, m.title, m.type,
                   COALESCE(ROUND(AVG(um.score), 1), 0) AS avg_score
            FROM media AS m
            LEFT JOIN user_media AS um ON um.media_id = m.id
            GROUP BY m.id, m.title, m.type
            ORDER BY avg_score DESC, m.id DESC
            LIMIT 10
        """)
        top_rated = cursor.fetchall()
    finally:
        cursor.close()
    return render_template("home.html", top_rated=top_rated)


@app.route("/browse")
def browse():
    """Search and filter media; preserve filter selections in the template."""
    selected_q = request.args.get("q", "").strip()
    selected_type = request.args.get("type", "").strip()
    selected_genre = request.args.get("genre", "").strip()
    selected_sort = request.args.get("sort", "rating").strip()

    if selected_type not in ("", "movie", "show", "book", "manga", "anime"):
        selected_type = ""
    if selected_sort not in ("rating", "newest", "most_tracked"):
        selected_sort = "rating"

    # Only these fixed SQL fragments are allowed as ORDER BY values.
    sort_sql = {
        "rating": "avg_score DESC, m.id DESC",
        "newest": "m.id DESC",
        "most_tracked": "tracker_count DESC, m.id DESC",
    }
    conditions = []
    params = []
    if selected_q:
        conditions.append("m.title LIKE %s")
        params.append(f"%{selected_q}%")
    if selected_type:
        conditions.append("m.type = %s")
        params.append(selected_type)
    if selected_genre:
        conditions.append("m.genre = %s")
        params.append(selected_genre)
    where_sql = "WHERE " + " AND ".join(conditions) if conditions else ""

    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT DISTINCT genre FROM media
            WHERE genre IS NOT NULL AND genre <> ''
            ORDER BY genre
        """)
        genres = [row["genre"] for row in cursor.fetchall()]
        cursor.execute(f"""
            SELECT m.id, m.title, m.type, m.genre, m.year,
                   COALESCE(ROUND(AVG(um.score), 1), 0) AS avg_score,
                   COUNT(um.score) AS rating_count,
                   COUNT(um.id) AS tracker_count
            FROM media AS m
            LEFT JOIN user_media AS um ON um.media_id = m.id
            {where_sql}
            GROUP BY m.id, m.title, m.type, m.genre, m.year
            ORDER BY {sort_sql[selected_sort]}
        """, tuple(params))
        media_list = cursor.fetchall()
        # tracker_count is only needed for sorting, not the frontend contract.
        for item in media_list:
            item.pop("tracker_count")
    finally:
        cursor.close()
    return render_template(
        "browse.html", media_list=media_list, genres=genres,
        selected_q=selected_q, selected_type=selected_type,
        selected_genre=selected_genre, selected_sort=selected_sort,
    )


@app.route("/media/<int:id>")
def media_detail(id):
    """Show one title, its tracking statistics, and its comments."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT m.id, m.title, m.type, m.genre, m.year,
                   m.total_units, m.description,
                   COALESCE(ROUND(AVG(um.score), 1), 0) AS avg_score,
                   COUNT(um.id) AS tracker_count
            FROM media AS m
            LEFT JOIN user_media AS um ON um.media_id = m.id
            WHERE m.id = %s
            GROUP BY m.id, m.title, m.type, m.genre, m.year,
                     m.total_units, m.description
        """, (id,))
        media = cursor.fetchone()
        if media is None:
            abort(404)

        status_counts = {
            "planning": 0, "in_progress": 0, "completed": 0, "dropped": 0
        }
        cursor.execute("""
            SELECT status, COUNT(*) AS total
            FROM user_media WHERE media_id = %s GROUP BY status
        """, (id,))
        for row in cursor.fetchall():
            if row["status"] in status_counts:
                status_counts[row["status"]] = row["total"]

        cursor.execute("""
            SELECT u.username, um.score, c.text, c.created_at
            FROM comments AS c
            JOIN users AS u ON u.id = c.user_id
            LEFT JOIN user_media AS um
              ON um.user_id = c.user_id AND um.media_id = c.media_id
            WHERE c.media_id = %s
            ORDER BY c.created_at DESC, c.id DESC
        """, (id,))
        comments = cursor.fetchall()

        my_entry = None
        if "user_id" in session:
            cursor.execute("""
                SELECT status, progress, score FROM user_media
                WHERE user_id = %s AND media_id = %s
            """, (session["user_id"], id))
            my_entry = cursor.fetchone()
    finally:
        cursor.close()
    return render_template(
        "media_detail.html", media=media, status_counts=status_counts,
        comments=comments, my_entry=my_entry,
    )


@app.route("/media/<int:id>/track", methods=["POST"])
@login_required
def track_media(id):
    """Insert or update the current user's entry for a media title."""
    status = request.form.get("status", "").strip()
    raw_progress = request.form.get("progress", "").strip()
    raw_score = request.form.get("score", "").strip()
    detail_url = url_for("media_detail", id=id)

    if status not in ("planning", "in_progress", "completed", "dropped"):
        flash("Choose a valid tracking status.", "error")
        return redirect(detail_url)
    try:
        progress = int(raw_progress)
        score = None if raw_score == "" else int(raw_score)
    except ValueError:
        flash("Progress and score must be whole numbers.", "error")
        return redirect(detail_url)
    if progress < 0 or (score is not None and not 1 <= score <= 10):
        flash("Progress must be nonnegative and score must be 1–10.", "error")
        return redirect(detail_url)

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        # Lock the media row so its unit limit stays consistent during this write.
        cursor.execute("SELECT title, total_units FROM media WHERE id = %s FOR UPDATE", (id,))
        media = cursor.fetchone()
        if media is None:
            db.rollback()
            abort(404)
        if media["total_units"] is not None and progress > media["total_units"]:
            db.rollback()
            flash("Progress cannot exceed the total number of units.", "error")
            return redirect(detail_url)
        if media["total_units"] is not None and progress == media["total_units"]:
            status = "completed"

        cursor.execute("""
            SELECT score FROM user_media
            WHERE user_id = %s AND media_id = %s FOR UPDATE
        """, (session["user_id"], id))
        previous = cursor.fetchone()
        if previous is None:
            cursor.execute("""
                INSERT INTO user_media (user_id, media_id, status, progress, score)
                VALUES (%s, %s, %s, %s, %s)
            """, (session["user_id"], id, status, progress, score))
        else:
            cursor.execute("""
                UPDATE user_media SET status = %s, progress = %s,
                                      score = %s, updated_at = NOW()
                WHERE user_id = %s AND media_id = %s
            """, (status, progress, score, session["user_id"], id))

        # The contract calls score changes 'rate' and other tracking changes 'track'.
        action = "rate" if previous is not None and previous["score"] != score else "track"
        cursor.execute("""
            INSERT INTO activity_log (user_id, action, details)
            VALUES (%s, %s, %s)
        """, (session["user_id"], action, media["title"]))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()
    flash("Your tracking entry has been saved.", "success")
    return redirect(detail_url)


@app.route("/media/<int:id>/untrack", methods=["POST"])
@login_required
def untrack_media(id):
    """Remove the current user's tracking entry, if one exists."""
    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT title FROM media WHERE id = %s", (id,))
        media = cursor.fetchone()
        if media is None:
            abort(404)
        cursor.execute("""
            DELETE FROM user_media WHERE user_id = %s AND media_id = %s
        """, (session["user_id"], id))
        if cursor.rowcount:
            cursor.execute("""
                INSERT INTO activity_log (user_id, action, details)
                VALUES (%s, %s, %s)
            """, (session["user_id"], "delete", media["title"]))
            db.commit()
            flash("Media removed from your list.", "success")
        else:
            db.rollback()
            flash("This media is not in your list.", "error")
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()
    return redirect(url_for("media_detail", id=id))


@app.route("/media/<int:id>/comment", methods=["POST"])
@login_required
def comment_media(id):
    """Post a nonempty comment on a media title."""
    comment_text = request.form.get("text", "").strip()
    if not comment_text:
        flash("Comment cannot be empty.", "error")
        return redirect(url_for("media_detail", id=id))

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT title FROM media WHERE id = %s", (id,))
        media = cursor.fetchone()
        if media is None:
            abort(404)
        cursor.execute("""
            INSERT INTO comments (user_id, media_id, text)
            VALUES (%s, %s, %s)
        """, (session["user_id"], id, comment_text))
        cursor.execute("""
            INSERT INTO activity_log (user_id, action, details)
            VALUES (%s, %s, %s)
        """, (session["user_id"], "comment", media["title"]))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()
    flash("Comment posted.", "success")
    return redirect(url_for("media_detail", id=id))

# ---------------------------------------------------------
# SECTION 3. USER PAGES & JSON API ENDPOINTS
# ---------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    """Render the user dashboard; charts and stats load from /api/stats/user."""
    return render_template("dashboard.html")


@app.route("/my-list")
@login_required
def my_list():
    """Show all media items tracked by the logged-in user."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT um.media_id, m.title, m.type, um.status,
                   um.progress, m.total_units, um.score
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            WHERE um.user_id = %s
            ORDER BY um.updated_at DESC, m.title ASC
        """, (session["user_id"],))
        entries = cursor.fetchall()
    finally:
        cursor.close()
    return render_template("my_list.html", entries=entries)


@app.route("/profile/<username>")
def profile(username):
    """Show a user's public profile, tracking stats, top 5 favorites, and list preview."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT id, username, created_at
            FROM users
            WHERE username = %s
        """, (username,))
        user_row = cursor.fetchone()
        if user_row is None:
            abort(404)

        profile_user = {
            "username": user_row["username"],
            "created_at": user_row["created_at"],
        }
        is_own = "user_id" in session and session["user_id"] == user_row["id"]

        cursor.execute("""
            SELECT COUNT(*) AS tracked,
                   COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0) AS completed,
                   COALESCE(ROUND(AVG(score), 1), 0) AS avg_score
            FROM user_media
            WHERE user_id = %s
        """, (user_row["id"],))
        stats_row = cursor.fetchone()
        stats = {
            "tracked": int(stats_row["tracked"]),
            "completed": int(stats_row["completed"]),
            "avg_score": float(stats_row["avg_score"]) if stats_row["avg_score"] else 0,
        }

        cursor.execute("""
            SELECT m.id, m.title, m.type, um.score
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            WHERE um.user_id = %s AND um.score IS NOT NULL
            ORDER BY um.score DESC, um.updated_at DESC
            LIMIT 5
        """, (user_row["id"],))
        favorites = cursor.fetchall()

        cursor.execute("""
            SELECT m.id, m.title, m.type, um.status, um.score
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            WHERE um.user_id = %s
            ORDER BY um.updated_at DESC, m.id DESC
            LIMIT 10
        """, (user_row["id"],))
        list_preview = cursor.fetchall()
    finally:
        cursor.close()

    return render_template(
        "profile.html",
        profile_user=profile_user,
        stats=stats,
        favorites=favorites,
        list_preview=list_preview,
        is_own=is_own,
    )


@app.route("/profile/password", methods=["POST"])
@login_required
def change_password():
    """Verify the user's current password and update it to a new hashed password."""
    old_password = request.form.get("old_password", "")
    new_password = request.form.get("new_password", "")
    profile_url = url_for("profile", username=session["username"])

    if len(new_password) < 6:
        flash("New password must be at least 6 characters long.", "error")
        return redirect(profile_url)

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT password_hash FROM users WHERE id = %s",
            (session["user_id"],),
        )
        user = cursor.fetchone()
        if not user or not check_password_hash(user["password_hash"], old_password):
            flash("Current password is incorrect.", "error")
            return redirect(profile_url)

        new_hash = generate_password_hash(new_password)
        cursor.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (new_hash, session["user_id"]),
        )
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'login', %s)",
            (session["user_id"], session["username"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash("Password updated successfully.", "success")
    return redirect(profile_url)


@app.route("/api/entry/<int:media_id>/progress", methods=["POST"])
@login_required
def api_update_progress(media_id):
    """Increment or decrement progress by delta and auto-complete at total_units."""
    data = request.get_json(silent=True) or {}
    delta = data.get("delta")
    if not isinstance(delta, int) or isinstance(delta, bool):
        return jsonify({"ok": False, "error": "delta must be an integer."}), 400

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT title, total_units FROM media WHERE id = %s FOR UPDATE",
            (media_id,),
        )
        media = cursor.fetchone()
        if media is None:
            db.rollback()
            return jsonify({"ok": False, "error": "Media not found."}), 404

        cursor.execute(
            """
            SELECT status, progress FROM user_media
            WHERE user_id = %s AND media_id = %s FOR UPDATE
            """,
            (session["user_id"], media_id),
        )
        entry = cursor.fetchone()
        if entry is None:
            db.rollback()
            return jsonify({"ok": False, "error": "Tracking entry not found."}), 404

        new_progress = max(0, entry["progress"] + delta)
        if media["total_units"] is not None:
            new_progress = min(new_progress, media["total_units"])

        new_status = entry["status"]
        if media["total_units"] is not None and new_progress == media["total_units"]:
            new_status = "completed"

        cursor.execute(
            """
            UPDATE user_media
            SET progress = %s, status = %s, updated_at = NOW()
            WHERE user_id = %s AND media_id = %s
            """,
            (new_progress, new_status, session["user_id"], media_id),
        )
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'track', %s)",
            (session["user_id"], media["title"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    return jsonify({"progress": int(new_progress), "status": new_status})


@app.route("/api/entry/<int:media_id>/score", methods=["POST"])
@login_required
def api_update_score(media_id):
    """Update or clear (null) the user's 1-10 score for a tracked media item."""
    data = request.get_json(silent=True) or {}
    if "score" not in data:
        return jsonify({"ok": False, "error": "Missing score field."}), 400

    score = data["score"]
    if score is not None and (
        not isinstance(score, int) or isinstance(score, bool) or not 1 <= score <= 10
    ):
        return jsonify({"ok": False, "error": "Score must be 1-10 or null."}), 400

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT title FROM media WHERE id = %s", (media_id,))
        media = cursor.fetchone()
        if media is None:
            return jsonify({"ok": False, "error": "Media not found."}), 404

        cursor.execute(
            """
            UPDATE user_media
            SET score = %s, updated_at = NOW()
            WHERE user_id = %s AND media_id = %s
            """,
            (score, session["user_id"], media_id),
        )
        if cursor.rowcount == 0:
            db.rollback()
            return jsonify({"ok": False, "error": "Tracking entry not found."}), 404

        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'rate', %s)",
            (session["user_id"], media["title"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    return jsonify({"ok": True})


@app.route("/api/entry/<int:media_id>/remove", methods=["POST"])
@login_required
def api_remove_entry(media_id):
    """Remove a media item from the logged-in user's tracking list."""
    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT title FROM media WHERE id = %s", (media_id,))
        media = cursor.fetchone()
        if media is None:
            return jsonify({"ok": False, "error": "Media not found."}), 404

        cursor.execute(
            "DELETE FROM user_media WHERE user_id = %s AND media_id = %s",
            (session["user_id"], media_id),
        )
        if cursor.rowcount == 0:
            db.rollback()
            return jsonify({"ok": False, "error": "Tracking entry not found."}), 404

        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'delete', %s)",
            (session["user_id"], media["title"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    return jsonify({"ok": True})


@app.route("/api/stats/public")
def api_stats_public():
    """Return site-wide counts and the 10 most recent scored entries."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("SELECT COUNT(*) AS cnt FROM users")
        total_users = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM media")
        total_media = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM user_media WHERE score IS NOT NULL")
        total_ratings = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM comments WHERE DATE(created_at) = CURDATE()")
        comments_today = int(cursor.fetchone()["cnt"])

        cursor.execute("""
            SELECT u.username, m.title, um.score,
                   DATE_FORMAT(um.updated_at, '%Y-%m-%d %H:%i:%s') AS created_at
            FROM user_media AS um
            JOIN users AS u ON u.id = um.user_id
            JOIN media AS m ON m.id = um.media_id
            WHERE um.score IS NOT NULL
            ORDER BY um.updated_at DESC, um.id DESC
            LIMIT 10
        """)
        recent = cursor.fetchall()
        for row in recent:
            row["score"] = int(row["score"])
    finally:
        cursor.close()

    return jsonify({
        "total_users": total_users,
        "total_media": total_media,
        "total_ratings": total_ratings,
        "comments_today": comments_today,
        "recent": recent,
    })


@app.route("/api/stats/user")
@login_required
def api_stats_user():
    """Return personal tracking stats, counts by media type, and recent activity."""
    uid = session["user_id"]
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT COUNT(*) AS tracked,
                   COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0) AS completed,
                   COALESCE(SUM(CASE WHEN status = 'in_progress' THEN 1 ELSE 0 END), 0) AS in_progress,
                   COALESCE(ROUND(AVG(score), 1), 0) AS avg_score,
                   COALESCE(SUM(progress), 0) AS total_progress
            FROM user_media
            WHERE user_id = %s
        """, (uid,))
        summary = cursor.fetchone()

        by_type = {"movie": 0, "show": 0, "book": 0, "manga": 0, "anime": 0}
        cursor.execute("""
            SELECT m.type, COUNT(*) AS cnt
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            WHERE um.user_id = %s
            GROUP BY m.type
        """, (uid,))
        for row in cursor.fetchall():
            if row["type"] in by_type:
                by_type[row["type"]] = int(row["cnt"])

        cursor.execute("""
            SELECT COALESCE(details, '') AS title, action, created_at
            FROM activity_log
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT 10
        """, (uid,))
        recent = cursor.fetchall()
        for row in recent:
            row["created_at"] = row["created_at"].strftime("%Y-%m-%d %H:%M:%S")
    finally:
        cursor.close()

    return jsonify({
        "tracked": int(summary["tracked"]),
        "completed": int(summary["completed"]),
        "in_progress": int(summary["in_progress"]),
        "avg_score": float(summary["avg_score"]) if summary["avg_score"] else 0,
        "total_progress": int(summary["total_progress"]),
        "by_type": by_type,
        "recent": recent,
    })


@app.route("/api/stats/admin")
@admin_required
def api_stats_admin():
    """Return admin overview metrics, most-tracked title, and ratings per type."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("SELECT COUNT(*) AS cnt FROM users")
        total_users = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE DATE(created_at) = CURDATE()")
        new_users_today = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM user_media")
        total_entries = int(cursor.fetchone()["cnt"])

        cursor.execute("""
            SELECT m.title, COUNT(um.id) AS count
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            GROUP BY m.id, m.title
            ORDER BY count DESC, m.id ASC
            LIMIT 1
        """)
        top = cursor.fetchone()
        most_tracked = (
            {"title": top["title"], "count": int(top["count"])}
            if top else {"title": "", "count": 0}
        )

        ratings_by_type = {"movie": 0, "show": 0, "book": 0, "manga": 0, "anime": 0}
        cursor.execute("""
            SELECT m.type, COUNT(um.score) AS cnt
            FROM user_media AS um
            JOIN media AS m ON m.id = um.media_id
            WHERE um.score IS NOT NULL
            GROUP BY m.type
        """)
        for row in cursor.fetchall():
            if row["type"] in ratings_by_type:
                ratings_by_type[row["type"]] = int(row["cnt"])
    finally:
        cursor.close()

    return jsonify({
        "total_users": total_users,
        "new_users_today": new_users_today,
        "total_entries": total_entries,
        "most_tracked": most_tracked,
        "ratings_by_type": ratings_by_type,
    })


@app.route("/api/activity")
@admin_required
def api_activity():
    """Return the 50 newest activity log rows across all users."""
    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT COALESCE(u.username, '[deleted]') AS username,
                   a.action,
                   COALESCE(a.details, '') AS details,
                   DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i:%s') AS created_at
            FROM activity_log AS a
            LEFT JOIN users AS u ON u.id = a.user_id
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT 50
        """)
        logs = cursor.fetchall()
    finally:
        cursor.close()
    return jsonify(logs)


# ---------------------------------------------------------
# SECTION 4. ADMIN ROUTES (Protected by @admin_required)
# ---------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    """Render the admin dashboard; stats and live feed load via /api/stats/admin and /api/activity."""
    return render_template("admin_dashboard.html")


@app.route("/admin/users")
@admin_required
def admin_users():
    """List all users with their tracked count, optionally filtered by username or email."""
    q = request.args.get("q", "").strip()
    cursor = get_db().cursor(dictionary=True)
    try:
        if q:
            like_q = f"%{q}%"
            cursor.execute("""
                SELECT u.id, u.username, u.email, u.role, u.created_at, u.last_login,
                       COUNT(um.id) AS items_tracked
                FROM users AS u
                LEFT JOIN user_media AS um ON um.user_id = u.id
                WHERE u.username LIKE %s OR u.email LIKE %s
                GROUP BY u.id, u.username, u.email, u.role, u.created_at, u.last_login
                ORDER BY u.id ASC
            """, (like_q, like_q))
        else:
            cursor.execute("""
                SELECT u.id, u.username, u.email, u.role, u.created_at, u.last_login,
                       COUNT(um.id) AS items_tracked
                FROM users AS u
                LEFT JOIN user_media AS um ON um.user_id = u.id
                GROUP BY u.id, u.username, u.email, u.role, u.created_at, u.last_login
                ORDER BY u.id ASC
            """)
        users = cursor.fetchall()
    finally:
        cursor.close()
    return render_template("admin_users.html", users=users, q=q)


@app.route("/admin/users/<int:id>/role", methods=["POST"])
@admin_required
def admin_change_role(id):
    """Change a user's role, blocking self-demotion and removing the last admin."""
    new_role = request.form.get("role", "").strip()
    users_url = url_for("admin_users")

    if new_role not in ("user", "admin"):
        flash("Invalid role selected.", "error")
        return redirect(users_url)

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, username, role FROM users WHERE id = %s", (id,))
        target = cursor.fetchone()
        if target is None:
            abort(404)

        if id == session["user_id"] and new_role != "admin":
            flash("You cannot demote yourself.", "error")
            return redirect(users_url)

        if target["role"] == "admin" and new_role != "admin":
            cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'")
            if cursor.fetchone()["cnt"] <= 1:
                flash("Cannot remove the last admin.", "error")
                return redirect(users_url)

        cursor.execute("UPDATE users SET role = %s WHERE id = %s", (new_role, id))
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'admin', %s)",
            (session["user_id"], target["username"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash(f"Updated {target['username']} to {new_role}.", "success")
    return redirect(users_url)


@app.route("/admin/users/<int:id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(id):
    """Delete a user account, blocking self-deletion and deleting the last admin."""
    users_url = url_for("admin_users")

    if id == session["user_id"]:
        flash("You cannot delete yourself.", "error")
        return redirect(users_url)

    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, username, role FROM users WHERE id = %s", (id,))
        target = cursor.fetchone()
        if target is None:
            abort(404)

        if target["role"] == "admin":
            cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'")
            if cursor.fetchone()["cnt"] <= 1:
                flash("Cannot delete the last admin.", "error")
                return redirect(users_url)

        cursor.execute("DELETE FROM users WHERE id = %s", (id,))
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'delete', %s)",
            (session["user_id"], target["username"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash(f"Deleted user {target['username']}.", "success")
    return redirect(users_url)


@app.route("/admin/media")
@admin_required
def admin_media():
    """List all media items for admins, with an optional type filter."""
    selected_type = request.args.get("type", "").strip()
    allowed_types = ("movie", "show", "book", "manga", "anime")
    if selected_type not in allowed_types:
        selected_type = ""

    cursor = get_db().cursor(dictionary=True)
    try:
        if selected_type:
            cursor.execute("""
                SELECT id, title, type, genre, year, total_units, description
                FROM media
                WHERE type = %s
                ORDER BY id DESC
            """, (selected_type,))
        else:
            cursor.execute("""
                SELECT id, title, type, genre, year, total_units, description
                FROM media
                ORDER BY id DESC
            """)
        media_list = cursor.fetchall()
    finally:
        cursor.close()

    return render_template(
        "admin_media.html",
        media_list=media_list,
        selected_type=selected_type,
    )


def _parse_media_form(form):
    """Validate and normalize add/edit media form fields according to the contract."""
    title = form.get("title", "").strip()
    media_type = form.get("type", "").strip()
    genre = form.get("genre", "").strip() or None
    description = form.get("description", "").strip() or None
    raw_year = form.get("year", "").strip()
    raw_units = form.get("total_units", "").strip()

    if not title:
        return None, "Title is required."
    if media_type not in ("movie", "show", "book", "manga", "anime"):
        return None, "Please choose a valid media type."

    try:
        year = None if raw_year == "" else int(raw_year)
    except ValueError:
        return None, "Year must be a whole number."
    if year is not None and year < 0:
        return None, "Year must be positive."

    if media_type == "movie":
        total_units = 1
    elif raw_units == "":
        total_units = None
    else:
        try:
            total_units = int(raw_units)
        except ValueError:
            return None, "Total units must be a whole number or blank."
        if total_units < 1:
            return None, "Total units must be at least 1."

    return (title, media_type, genre, year, total_units, description), None


@app.route("/admin/media/add", methods=["POST"])
@admin_required
def admin_add_media():
    """Add a new media item and record an admin log entry."""
    media_url = url_for("admin_media")
    parsed, error = _parse_media_form(request.form)
    if error:
        flash(error, "error")
        return redirect(media_url)

    title, media_type, genre, year, total_units, description = parsed
    db = get_db()
    cursor = db.cursor()
    try:
        cursor.execute("""
            INSERT INTO media (title, type, genre, year, total_units, description)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (title, media_type, genre, year, total_units, description))
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'admin', %s)",
            (session["user_id"], title),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash(f"Added '{title}'.", "success")
    return redirect(media_url)


@app.route("/admin/media/<int:id>/edit", methods=["POST"])
@admin_required
def admin_edit_media(id):
    """Edit an existing media item and record an admin log entry."""
    media_url = url_for("admin_media")
    parsed, error = _parse_media_form(request.form)
    if error:
        flash(error, "error")
        return redirect(media_url)

    title, media_type, genre, year, total_units, description = parsed
    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id FROM media WHERE id = %s", (id,))
        if cursor.fetchone() is None:
            abort(404)

        cursor.execute("""
            UPDATE media
            SET title = %s, type = %s, genre = %s, year = %s,
                total_units = %s, description = %s
            WHERE id = %s
        """, (title, media_type, genre, year, total_units, description, id))
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'admin', %s)",
            (session["user_id"], title),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash(f"Updated '{title}'.", "success")
    return redirect(media_url)


@app.route("/admin/media/<int:id>/delete", methods=["POST"])
@admin_required
def admin_delete_media(id):
    """Delete a media item (cascading user_media and comments) and log it."""
    media_url = url_for("admin_media")
    db = get_db()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT title FROM media WHERE id = %s", (id,))
        media = cursor.fetchone()
        if media is None:
            abort(404)

        cursor.execute("DELETE FROM media WHERE id = %s", (id,))
        cursor.execute(
            "INSERT INTO activity_log (user_id, action, details) VALUES (%s, 'delete', %s)",
            (session["user_id"], media["title"]),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        cursor.close()

    flash(f"Deleted '{media['title']}'.", "success")
    return redirect(media_url)


@app.route("/admin/logs")
@admin_required
def admin_logs():
    """Show activity logs filtered by username, action, and/or date (YYYY-MM-DD)."""
    selected_user = request.args.get("user", "").strip()
    selected_action = request.args.get("action", "all").strip()
    selected_date = request.args.get("date", "").strip()

    allowed_actions = ("login", "register", "rate", "track", "comment", "delete", "admin")
    conditions = []
    params = []

    if selected_user:
        conditions.append("u.username LIKE %s")
        params.append(f"%{selected_user}%")
    if selected_action in allowed_actions:
        conditions.append("a.action = %s")
        params.append(selected_action)
    else:
        selected_action = "all"
    if selected_date:
        conditions.append("DATE(a.created_at) = %s")
        params.append(selected_date)

    where_sql = "WHERE " + " AND ".join(conditions) if conditions else ""

    cursor = get_db().cursor(dictionary=True)
    try:
        cursor.execute(f"""
            SELECT COALESCE(u.username, '[deleted]') AS username,
                   a.action,
                   COALESCE(a.details, '') AS details,
                   a.created_at
            FROM activity_log AS a
            LEFT JOIN users AS u ON u.id = a.user_id
            {where_sql}
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT 200
        """, tuple(params))
        logs = cursor.fetchall()
    finally:
        cursor.close()

    return render_template(
        "admin_logs.html",
        logs=logs,
        selected_user=selected_user,
        selected_action=selected_action,
        selected_date=selected_date,
    )

if __name__ == "__main__":
    app.run(debug=True)