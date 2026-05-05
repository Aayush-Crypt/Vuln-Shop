import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "database.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # --- TABLES ---
    c.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS cart;
        DROP TABLE IF EXISTS orders;
        DROP TABLE IF EXISTS order_items;
        DROP TABLE IF EXISTS tokens;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT,
            address TEXT,
            is_admin INTEGER DEFAULT 0
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL,
            category TEXT,
            image_url TEXT
        );

        CREATE TABLE reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER,
            user_id INTEGER,
            username TEXT,
            content TEXT,
            rating INTEGER,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE cart (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            product_id INTEGER,
            quantity INTEGER DEFAULT 1
        );

        CREATE TABLE orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            total REAL,
            status TEXT DEFAULT 'pending',
            address TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER,
            product_id INTEGER,
            quantity INTEGER,
            price REAL
        );

        CREATE TABLE tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            token TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # --- USERS ---
    # Passwords stored in plaintext (intentional vulnerability)
    users = [
        (1, "admin",   "admin123",       "admin@vulnshop.com",   "123 Admin Lane, Server Room", 1),
        (2, "alice",   "password123",    "alice@example.com",    "10 Maple St, Springfield",    0),
        (3, "bob",     "bob@pass",       "bob@example.com",      "22 Oak Ave, Shelbyville",     0),
        (4, "charlie", "charlie2024",    "charlie@example.com",  "5 Pine Rd, Capital City",     0),
        (5, "dave",    "letmein",        "dave@example.com",     "99 Elm St, Ogdenville",       0),
    ]
    c.executemany(
        "INSERT INTO users (id, username, password, email, address, is_admin) VALUES (?,?,?,?,?,?)",
        users
    )

    # --- PRODUCTS ---
    products = [
        (1,  "Wireless Headphones",    "Premium noise-cancelling wireless headphones with 30hr battery.", 79.99,  "Electronics", "https://placehold.co/300x200?text=Headphones"),
        (2,  "Mechanical Keyboard",    "RGB backlit TKL mechanical keyboard with Cherry MX switches.",   119.99, "Electronics", "https://placehold.co/300x200?text=Keyboard"),
        (3,  "USB-C Hub 7-in-1",       "Multiport adapter with HDMI, USB 3.0, SD card reader.",          34.99,  "Electronics", "https://placehold.co/300x200?text=USB+Hub"),
        (4,  "Running Shoes",          "Lightweight breathable running shoes, available in all sizes.",   59.99,  "Footwear",    "https://placehold.co/300x200?text=Shoes"),
        (5,  "Yoga Mat",               "Non-slip 6mm thick yoga mat with carrying strap.",               24.99,  "Sports",      "https://placehold.co/300x200?text=Yoga+Mat"),
        (6,  "Coffee Grinder",         "Burr grinder with 18 grind settings for espresso to French press.", 49.99, "Kitchen",  "https://placehold.co/300x200?text=Grinder"),
        (7,  "Stainless Steel Bottle", "32oz insulated water bottle, keeps cold 24hrs / hot 12hrs.",     22.99,  "Kitchen",     "https://placehold.co/300x200?text=Bottle"),
        (8,  "Desk Lamp LED",          "Touch-dimmer LED desk lamp with USB charging port.",              39.99,  "Home",        "https://placehold.co/300x200?text=Lamp"),
        (9,  "Notebook A5 Pack",       "Set of 3 dot-grid notebooks, 120 pages each, lay-flat binding.", 14.99,  "Stationery",  "https://placehold.co/300x200?text=Notebooks"),
        (10, "Backpack 30L",           "Waterproof travel backpack with laptop compartment up to 15\".",  69.99,  "Bags",        "https://placehold.co/300x200?text=Backpack"),
    ]
    c.executemany(
        "INSERT INTO products (id, name, description, price, category, image_url) VALUES (?,?,?,?,?,?)",
        products
    )

    # --- REVIEWS (some with stored XSS payloads pre-seeded as demo) ---
    reviews = [
        (1, 1, 2, "alice",   "Great headphones! Crystal clear sound.", 5),
        (2, 1, 3, "bob",     "Good but a bit tight on the ears.", 3),
        (3, 2, 4, "charlie", "Best keyboard I have ever owned. Totally worth it!", 5),
        (4, 3, 5, "dave",    "Compact and works perfectly with my MacBook.", 4),
        (5, 4, 2, "alice",   "Very comfortable for long runs.", 5),
    ]
    c.executemany(
        "INSERT INTO reviews (id, product_id, user_id, username, content, rating) VALUES (?,?,?,?,?,?)",
        reviews
    )

    # --- ORDERS ---
    orders = [
        (1, 2, 79.99,  "delivered", "10 Maple St, Springfield"),
        (2, 2, 154.98, "shipped",   "10 Maple St, Springfield"),
        (3, 3, 34.99,  "pending",   "22 Oak Ave, Shelbyville"),
        (4, 4, 119.99, "delivered", "5 Pine Rd, Capital City"),
        (5, 5, 22.99,  "cancelled", "99 Elm St, Ogdenville"),
    ]
    c.executemany(
        "INSERT INTO orders (id, user_id, total, status, address) VALUES (?,?,?,?,?)",
        orders
    )

    order_items = [
        (1, 1, 1, 1, 79.99),
        (2, 2, 2, 1, 119.99),
        (3, 2, 4, 1, 34.99),
        (4, 3, 3, 1, 34.99),
        (5, 4, 2, 1, 119.99),
        (6, 5, 7, 1, 22.99),
    ]
    c.executemany(
        "INSERT INTO order_items (id, order_id, product_id, quantity, price) VALUES (?,?,?,?,?)",
        order_items
    )

    # --- API TOKENS (weak, guessable) ---
    tokens = [
        (1, 1, "admin-token-001"),
        (2, 2, "alice-token-002"),
        (3, 3, "bob-token-003"),
    ]
    c.executemany("INSERT INTO tokens (id, user_id, token) VALUES (?,?,?)", tokens)

    conn.commit()
    conn.close()
    print("[+] Database initialized at", DB_PATH)

if __name__ == "__main__":
    init_db()
