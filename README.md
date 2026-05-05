# Vuln-Shop — Intentionally Vulnerable Web App
> ⚠️ FOR LOCAL SECURITY TESTING ONLY. Do NOT deploy publicly.

A deliberately vulnerable Flask e-commerce app for practicing 
offensive security techniques on localhost.

VulnShop is an intentionally vulnerable e-commerce web application built for **localhost security testing, offensive security validation, and educational vulnerability research**.

This project simulates a small online shopping platform with deliberately insecure implementations to test security tools, practice manual web testing, and validate vulnerability detection workflows.

> ⚠️ **Warning**  
> This application is intentionally insecure by design.  
> Run only in a controlled local environment and never deploy publicly.

---

## Tech Stack

- **Backend:** Python Flask
- **Database:** SQLite
- **Frontend:** HTML, CSS, Bootstrap
- **Templates:** Jinja2

---

## Features

### Core Application
- Home page
- Product listing
- Product detail pages
- Search functionality
- User registration
- User login/logout
- Shopping cart
- Order history
- User profile page
- Admin dashboard
- API endpoints

---

## Included Vulnerabilities

This application intentionally includes the following vulnerabilities for testing:

1. SQL Injection in:
   - Login form
   - Product search
   - API parameters

2. Cross-Site Scripting (XSS)
   - Reflected XSS in search results
   - Stored XSS in product reviews

3. Insecure Direct Object Reference (IDOR)
   - Order history endpoint
   - Profile endpoints

4. Authentication Issues
   - Admin auth bypass

5. Hidden/Fuzzable Routes
   - Directory-enumerable admin routes

6. File Vulnerabilities
   - Path traversal in invoice download
   - Local File Inclusion (LFI) in preview endpoint

7. API Security Weaknesses
   - Weak token validation
   - Missing rate limiting

8. Scanner-Friendly Testing
   - SQLMap-detectable injectable parameters

---

## Excluded Vulnerabilities

The following are intentionally **not included**:

- SSRF
- Command Injection
- Password Spray Logic
- SSH Functionality

---

## Project Structure

```bash
vulnshop/
│
├── app.py
├── init_db.py
├── requirements.txt
├── database.db
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── uploads/
│
├── templates/
│   ├── base.html
│   ├── home.html
│   ├── login.html
│   ├── register.html
│   ├── products.html
│   ├── product_detail.html
│   ├── cart.html
│   ├── orders.html
│   ├── profile.html
│   ├── admin.html
│   └── search.html
│
└── invoices/
```

---

## Installation

### 1. Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/vulnshop.git
cd vulnshop
```

### 2. Create Virtual Environment

```bash
python -m venv venv
```

Activate environment:

**Windows**
```bash
venv\Scripts\activate
```

**Linux/macOS**
```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Initialize Database

```bash
python init_db.py
```

### 5. Run Application

```bash
python app.py
```

Application runs on:

```bash
http://127.0.0.1:5000
```

---

## Dummy Credentials

### User Accounts

| Username | Password |
|---|---|
| user1 | password123 |
| user2 | test123 |

### Admin Account

| Username | Password |
|---|---|
| admin | admin123 |

---

## Recommended Testing Tools

This project can be used with:

- Burp Suite
- sqlmap
- ffuf
- dirsearch
- OWASP ZAP
- Postman

---

## Example Testing Areas

- Login SQLi testing
- Search XSS validation
- Stored XSS review payloads
- IDOR endpoint enumeration
- Directory brute-forcing hidden routes
- LFI/path traversal testing
- API abuse testing

---

## Usage Notice

Use this application only for:

- Localhost testing
- Security tool validation
- Educational demonstrations
- Controlled offensive security practice

**Do not expose this application to the public internet.**

---

## Run Configuration

Application is configured to run only on:

```python
127.0.0.1:5000
```

---

## License

This project is intended for **educational and research purposes only**.

Users are responsible for ensuring safe and lawful usage.