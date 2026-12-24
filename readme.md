# NV ProjectLab Cybersecurity - Task 3

This repository contains my work for Task 3 (Web Application Vulnerabilities and OWASP Top 10) in the NV ProjectLab Cybersecurity internship. All testing ran locally on CachyOS against an OWASP Juice Shop Docker container at `http://127.0.0.1:3000`. I used browser DevTools, Burp Suite, and `strings` to document five weaknesses, explain why each one happens, and show how to fix it in code.

| Finding | OWASP 2025 Category | Main Cause |
| :--- | :--- | :--- |
| SQL Injection (Admin Login Bypass) | A05 Injection | User input concatenated directly into a SQL query |
| DOM XSS (Search Bar) | A05 Injection | Query string inserted into the DOM as active HTML |
| IDOR (Basket API) | A01 Broken Access Control | Server skips basket ownership verification |
| Open `/ftp/quarantine` & SSRF | A02 Security Misconfiguration / A01 | Directory listing left enabled and unvalidated image URL fetch |
| Sensitive Data in JWT | A04 Cryptographic Failures | Admin fields and MD5 password hash stored in client-side token |

## 1. SQL Injection (Admin Login Bypass)

The login endpoint builds its SQL query by joining the email field directly into the query text. Because there is no separation between code and data, entering a boolean-true condition in the email box breaks out of the quotes, skips the password check, and signs in as the first user in the database (`admin@juice-sh.op`).





Checking `main.js` in the browser Debugger also turned up the `/administration` route. With the admin session active, that page opened the list of registered users and customer feedback.





How to fix it: use parameterized queries so the database treats user input as plain data rather than SQL syntax.

```javascript
// Vulnerable
const query = `SELECT * FROM Users WHERE email = '${email}' AND password = '${hash}'`;

// Fixed
const [users] = await sequelize.query(
  'SELECT id, email, role, password FROM Users WHERE email = :email LIMIT 1',
  { replacements: { email } }
);
```

## 2. DOM-Based Cross-Site Scripting (XSS)

The search bar reflects the query parameter directly into the page as HTML instead of plain text. When an HTML tag carrying a `javascript:` URL was entered, the browser executed it inside the Juice Shop origin and opened an alert dialog.



How to fix it: treat untrusted input as plain text with safe DOM APIs such as `textContent`, sanitize any HTML that needs to be rendered with a maintained library like DOMPurify, and enforce a strict Content Security Policy (CSP).

```javascript
// Vulnerable
element.innerHTML = searchQuery;

// Fixed
element.textContent = searchQuery;
```

## 3. Broken Access Control / IDOR (Basket API)

While logged in as `1234@gmail.com` (`id: 26`, `bid: 6`), I intercepted requests to `/rest/basket/...` in Burp Suite and changed the ID to `3` and `1`. The server checked that my JWT was valid, but it never verified whether those baskets belonged to my user ID. Both requests returned `200 OK` along with other customers' basket items.





How to fix it: verify ownership on the server on every request using the authenticated user's ID instead of trusting the identifier from the URL or client storage.

```javascript
app.get('/rest/basket/:id', authMiddleware, async (req, res) => {
  const basket = await Basket.findOne({
    where: { id: req.params.id, UserId: req.user.id }
  });
  if (!basket) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  return res.json({ status: 'success', data: basket });
});
```

## 4. Security Misconfiguration (`/ftp/quarantine`) and SSRF

Directory listing is enabled on `/ftp/quarantine`, allowing unauthenticated access to internal files. Checking one of the downloaded files with `strings` uncovered a hardcoded local URL pointing to `http://localhost:3000/solve/challenges/server-side?...`. I then tested that address in the User Profile image URL field to check for unvalidated server-side fetching.







How to fix it: disable directory listing, keep internal files outside the public web root, and restrict server-side URL fetches with a strict protocol and host allowlist.

```javascript
const allowedHosts = new Set(['images.example.com']);
const parsed = new URL(imageUrl);

if (parsed.protocol !== 'https:' || !allowedHosts.has(parsed.hostname)) {
  throw new Error('Disallowed image URL');
}
```

## 5. Sensitive Data Exposure in JWT

Inspecting `GET /profile` in Burp Suite showed an `RS256` JWT stored in the `token` cookie. Decoding the Base64 payload revealed internal account fields, including the admin email, role, and an MD5 password hash. JWT payloads are only encoded, not encrypted, so anyone who obtains the token can read every field inside it. The same response also included `'unsafe-eval'` inside its `Content-Security-Policy` header.





How to fix it: store only minimal non-sensitive claims (like `sub` and `role`) in a JWT, replace MD5 with Argon2id or bcrypt for password hashing, and set `HttpOnly`, `Secure`, and `SameSite` flags on auth cookies.

```javascript
const token = jwt.sign(
  { sub: user.id, role: user.role },
  privateKey,
  { algorithm: 'RS256', expiresIn: '1h' }
);

res.cookie('token', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax'
});
```