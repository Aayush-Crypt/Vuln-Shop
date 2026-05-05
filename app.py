"""
VulnShop - Intentionally Vulnerable Flask E-Commerce App
FOR LOCALHOST SECURITY TESTING ONLY (127.0.0.1:5000)
"""

import os
import sqlite3
from flask import (Flask, render_template, request, redirect, url_for,
                   session, g, jsonify, send_file, make_response, abort)
from markupsafe import Markup

BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
DB_PATH    = os.path.join(BASE_DIR, "database.db")
INVOICES   = os.path.join(BASE_DIR, "invoices")

app = Flask(__name__)
app.secret_key = "supersecretkey123"   # weak secret key (intentional)

# ──────────────────────────── DB helpers ─────────────────────────────

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db:
        db.close()

def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rv  = cur.fetchall()
    return (rv[0] if rv else None) if one else rv

def execute(sql, args=()):
    db  = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur

# ──────────────────────────── Auth helpers ───────────────────────────

def logged_in():
    return "user_id" in session

def current_user():
    if logged_in():
        return query("SELECT * FROM users WHERE id = ?", (session["user_id"],), one=True)
    return None

# ─────────────────────────────────────────────────────────────────────
# PUBLIC ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/")
def home():
    featured = query("SELECT * FROM products LIMIT 4")
    return render_template("home.html", products=featured, user=current_user())


# ── PRODUCTS ─────────────────────────────────────────────────────────

@app.route("/products")
def products():
    category = request.args.get("category", "")
    if category:
        items = query("SELECT * FROM products WHERE category = ?", (category,))
    else:
        items = query("SELECT * FROM products")
    categories = query("SELECT DISTINCT category FROM products")
    return render_template("products.html", products=items,
                           categories=categories, user=current_user())


@app.route("/product/<int:product_id>")
def product_detail(product_id):
    product = query("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
    if not product:
        abort(404)
    reviews = query("SELECT * FROM reviews WHERE product_id = ?", (product_id,))
    return render_template("product_detail.html", product=product,
                           reviews=reviews, user=current_user())


# ── SEARCH — VULN #1 (SQLi) & VULN #2 (Reflected XSS) ──────────────
# The search term is:
#   1. Injected raw into SQL string  → SQLi / SQLMap target
#   2. Rendered unescaped in template → Reflected XSS

@app.route("/search")
def search():
    term = request.args.get("q", "")
    results = []
    error    = None
    try:
        # INTENTIONAL SQL INJECTION — raw string concatenation
        sql = "SELECT * FROM products WHERE name LIKE '%" + term + "%' OR description LIKE '%" + term + "%'"
        results = query(sql)
    except Exception as e:
        error = str(e)
    # INTENTIONAL REFLECTED XSS — Markup() bypasses auto-escaping
    term_html = Markup(term)
    return render_template("search.html", results=results,
                           term=term_html, error=error, user=current_user())


# ── REGISTER / LOGIN ─────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email    = request.form.get("email", "")
        existing = query("SELECT id FROM users WHERE username = ?", (username,), one=True)
        if existing:
            error = "Username already taken."
        else:
            execute("INSERT INTO users (username, password, email) VALUES (?,?,?)",
                    (username, password, email))   # plaintext password (intentional)
            user = query("SELECT * FROM users WHERE username = ?", (username,), one=True)
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["is_admin"] = user["is_admin"]
            return redirect(url_for("home"))
    return render_template("register.html", error=error, user=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # VULN #1 — SQL Injection in login
        sql = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            user = query(sql, one=True)
        except Exception as e:
            error = str(e)
            return render_template("login.html", error=error, user=None)
        if user:
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            session["is_admin"] = user["is_admin"]
            return redirect(url_for("home"))
        else:
            error = "Invalid credentials."
    return render_template("login.html", error=error, user=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ── REVIEWS — VULN #3 (Stored XSS) ──────────────────────────────────

@app.route("/product/<int:product_id>/review", methods=["POST"])
def add_review(product_id):
    if not logged_in():
        return redirect(url_for("login"))
    content = request.form.get("content", "")
    rating  = request.form.get("rating", 3)
    u       = current_user()
    # INTENTIONAL STORED XSS — content stored and rendered with |safe in template
    execute("INSERT INTO reviews (product_id, user_id, username, content, rating) VALUES (?,?,?,?,?)",
            (product_id, u["id"], u["username"], content, rating))
    return redirect(url_for("product_detail", product_id=product_id))


# ── CART ─────────────────────────────────────────────────────────────

@app.route("/cart")
def cart():
    if not logged_in():
        return redirect(url_for("login"))
    uid   = session["user_id"]
    items = query("""
        SELECT c.id, c.quantity, p.name, p.price, p.image_url
        FROM cart c JOIN products p ON c.product_id = p.id
        WHERE c.user_id = ?""", (uid,))
    total = sum(r["price"] * r["quantity"] for r in items)
    return render_template("cart.html", items=items, total=total, user=current_user())


@app.route("/cart/add/<int:product_id>", methods=["POST"])
def add_to_cart(product_id):
    if not logged_in():
        return redirect(url_for("login"))
    uid      = session["user_id"]
    existing = query("SELECT * FROM cart WHERE user_id=? AND product_id=?", (uid, product_id), one=True)
    if existing:
        execute("UPDATE cart SET quantity = quantity+1 WHERE user_id=? AND product_id=?", (uid, product_id))
    else:
        execute("INSERT INTO cart (user_id, product_id) VALUES (?,?)", (uid, product_id))
    return redirect(url_for("cart"))


@app.route("/cart/remove/<int:cart_id>", methods=["POST"])
def remove_from_cart(cart_id):
    if not logged_in():
        return redirect(url_for("login"))
    execute("DELETE FROM cart WHERE id = ?", (cart_id,))
    return redirect(url_for("cart"))


@app.route("/cart/checkout", methods=["POST"])
def checkout():
    if not logged_in():
        return redirect(url_for("login"))
    uid   = session["user_id"]
    items = query("""
        SELECT c.quantity, p.price, c.product_id
        FROM cart c JOIN products p ON c.product_id = p.id
        WHERE c.user_id = ?""", (uid,))
    if not items:
        return redirect(url_for("cart"))
    total   = sum(r["price"] * r["quantity"] for r in items)
    u       = current_user()
    address = u["address"] or "N/A"
    execute("INSERT INTO orders (user_id, total, status, address) VALUES (?,?,?,?)",
            (uid, total, "pending", address))
    order_id = query("SELECT last_insert_rowid() as id", one=True)["id"]
    for item in items:
        execute("INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?,?,?,?)",
                (order_id, item["product_id"], item["quantity"], item["price"]))
    execute("DELETE FROM cart WHERE user_id = ?", (uid,))

    # Create a simple invoice file
    invoice_name = f"invoice_{order_id}.txt"
    invoice_path = os.path.join(INVOICES, invoice_name)
    with open(invoice_path, "w") as f:
        f.write(f"VulnShop Invoice\nOrder #{order_id}\nTotal: ${total:.2f}\nShip to: {address}\n")

    return redirect(url_for("orders"))


# ── ORDERS — VULN #4 (IDOR) ──────────────────────────────────────────
# No ownership check — any logged-in user can view any order by ID

@app.route("/orders")
def orders():
    if not logged_in():
        return redirect(url_for("login"))
    uid  = session["user_id"]
    rows = query("SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC", (uid,))
    return render_template("orders.html", orders=rows, user=current_user())


@app.route("/order/<int:order_id>")
def order_detail(order_id):
    if not logged_in():
        return redirect(url_for("login"))
    # INTENTIONAL IDOR — no user_id ownership check
    order = query("SELECT * FROM orders WHERE id = ?", (order_id,), one=True)
    if not order:
        abort(404)
    items = query("""
        SELECT oi.*, p.name FROM order_items oi
        JOIN products p ON oi.product_id = p.id
        WHERE oi.order_id = ?""", (order_id,))
    return render_template("orders.html", orders=[order], items=items,
                           detail=True, user=current_user())


# ── PROFILE — VULN #4 (IDOR) ─────────────────────────────────────────
# /profile?id=<any_user_id> leaks other users' data

@app.route("/profile")
def profile():
    if not logged_in():
        return redirect(url_for("login"))
    # INTENTIONAL IDOR — id param taken from query string, no auth check
    uid  = request.args.get("id", session["user_id"])
    user = query("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    return render_template("profile.html", profile=user, user=current_user())


@app.route("/profile/update", methods=["POST"])
def profile_update():
    if not logged_in():
        return redirect(url_for("login"))
    uid     = session["user_id"]
    email   = request.form.get("email", "")
    address = request.form.get("address", "")
    execute("UPDATE users SET email=?, address=? WHERE id=?", (email, address, uid))
    return redirect(url_for("profile"))


# ── INVOICE DOWNLOAD — VULN #7 (Path Traversal) ──────────────────────

@app.route("/invoice/download")
def invoice_download():
    if not logged_in():
        return redirect(url_for("login"))
    # INTENTIONAL PATH TRAVERSAL — filename not sanitized
    filename = request.args.get("file", "sample_invoice.txt")
    filepath = os.path.join(INVOICES, filename)   # e.g. ../../../etc/passwd
    try:
        return send_file(filepath, as_attachment=True)
    except Exception as e:
        return f"Error: {e}", 404


# ── FILE PREVIEW — VULN #8 (Local File Inclusion) ────────────────────

@app.route("/file/preview")
def file_preview():
    if not logged_in():
        return redirect(url_for("login"))
    # INTENTIONAL LFI — reads arbitrary file from filesystem
    filename = request.args.get("name", "sample_invoice.txt")
    filepath = os.path.join(INVOICES, filename)
    try:
        with open(filepath, "r", errors="replace") as f:
            content = f.read()
        return render_template("base.html",
                               content=content, filename=filename,
                               user=current_user(),
                               lfi_preview=True)
    except Exception as e:
        return f"<pre>Error reading file: {e}</pre>", 404


# ─────────────────────────────────────────────────────────────────────
# ADMIN ROUTES
# ─────────────────────────────────────────────────────────────────────

# VULN #5 — Auth bypass: checks session["is_admin"] but that key is set
#            client-side and never re-verified against DB on each request.
#            Also, admin panel is completely accessible if you simply set
#            session["is_admin"] = 1 via cookie tampering (weak secret).

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        # INTENTIONAL — only checks session flag, not DB; no re-auth
        if not session.get("is_admin"):
            # VULN #6 — returns 403 but the route name leaks via error msg
            return "Access denied. Hint: /admin-panel is the route.", 403
        return f(*args, **kwargs)
    return wrapper


@app.route("/admin")
@admin_required
def admin():
    users    = query("SELECT * FROM users")
    products = query("SELECT * FROM products")
    orders   = query("SELECT * FROM orders")
    return render_template("admin.html", users=users, products=products,
                           orders=orders, user=current_user())


# VULN #6 — Directory fuzzable hidden admin routes
@app.route("/admin-panel")
@admin_required
def admin_panel():
    return redirect(url_for("admin"))

@app.route("/admin/users")
@admin_required
def admin_users():
    users = query("SELECT * FROM users")
    return jsonify([dict(u) for u in users])

@app.route("/admin/backup")
@admin_required
def admin_backup():
    # Hidden backup endpoint — fuzzable
    users = query("SELECT * FROM users")
    return jsonify({"backup": [dict(u) for u in users], "note": "plaintext passwords exposed"})

@app.route("/admin/logs")
@admin_required
def admin_logs():
    return jsonify({"logs": ["user alice logged in", "user bob failed login x3", "admin accessed /admin/backup"]})

@app.route("/admin/secret")
def admin_secret():
    # VULN #5 — No auth check at all on this hidden route
    return jsonify({"secret": "FLAG{hidden_admin_secret}", "admin_pass": "admin123"})


# ─────────────────────────────────────────────────────────────────────
# API ENDPOINTS — VULN #9 (No rate limit, weak token auth)
# ─────────────────────────────────────────────────────────────────────

def check_api_token():
    """Weak token check — just looks up the token string in the DB."""
    token = request.headers.get("X-API-Token") or request.args.get("token")
    if not token:
        return None
    row = query("SELECT user_id FROM tokens WHERE token = ?", (token,), one=True)
    return row["user_id"] if row else None


@app.route("/api/products")
def api_products():
    # No auth required, no rate limit
    products = query("SELECT * FROM products")
    return jsonify([dict(p) for p in products])


@app.route("/api/user/<int:uid>")
def api_user(uid):
    # VULN #4 IDOR + VULN #9 weak auth — token required but no ownership check
    caller = check_api_token()
    if not caller:
        return jsonify({"error": "Provide X-API-Token header"}), 401
    # INTENTIONAL IDOR — any valid token can fetch any user
    user = query("SELECT id, username, email, address, is_admin FROM users WHERE id = ?", (uid,), one=True)
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(user))


@app.route("/api/orders/<int:uid>")
def api_orders(uid):
    # No rate limit, IDOR — any token fetches any user's orders
    caller = check_api_token()
    if not caller:
        return jsonify({"error": "Provide X-API-Token header"}), 401
    orders = query("SELECT * FROM orders WHERE user_id = ?", (uid,))
    return jsonify([dict(o) for o in orders])


# VULN #10 — SQLMap-detectable injectable parameter
@app.route("/api/search")
def api_search():
    """
    Injectable endpoint — ?q= is raw-concatenated into SQL.
    No auth, no rate limit.
    SQLMap: sqlmap -u 'http://127.0.0.1:5000/api/search?q=headphones'
    """
    q = request.args.get("q", "")
    try:
        sql     = "SELECT * FROM products WHERE name LIKE '%" + q + "%'"
        results = query(sql)
        return jsonify([dict(r) for r in results])
    except Exception as e:
        return jsonify({"error": str(e), "sql": sql}), 500


@app.route("/api/register", methods=["POST"])
def api_register():
    """No rate limit — can be abused to enumerate/spam accounts."""
    data     = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    email    = data.get("email", "")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    existing = query("SELECT id FROM users WHERE username = ?", (username,), one=True)
    if existing:
        return jsonify({"error": "username taken"}), 409
    execute("INSERT INTO users (username, password, email) VALUES (?,?,?)",
            (username, password, email))
    return jsonify({"message": "registered", "username": username}), 201


# ─────────────────────────────────────────────────────────────────────
# ERROR PAGES
# ─────────────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template("base.html", error_404=True, user=current_user()), 404


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        from init_db import init_db
        init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
