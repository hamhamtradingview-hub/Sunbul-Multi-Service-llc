# Sunbul Multi-Service: website + admin dashboard

Each page is ONE self-contained file (CSS and JS inside):
index.html (website) | admin.html (dashboard) | server.js, package.json, .gitignore

## Run
1. Install Node.js 18+
2. `npm install`
3. `ADMIN_PASSWORD='your-long-password' SESSION_SECRET='long-random-string' npm start`
   (Windows PowerShell: `$env:ADMIN_PASSWORD='your-long-password'; $env:SESSION_SECRET='long-random-string'; npm start`)
4. Website: http://localhost:3000  |  Dashboard: http://localhost:3000/admin

## Deploy
Use a Node host (Render, Railway, VPS). Set NODE_ENV=production, SESSION_SECRET, ADMIN_PASSWORD, and use HTTPS. Keep data.db on a persistent disk and back it up. GitHub Pages cannot run this (it needs a server).

## Security
bcrypt password, httpOnly SameSite=strict session cookie, rate-limited login and contact form, parameterised SQL, Helmet headers.

## Limits
Images are added by https link. In-memory sessions (use a persistent store in production). No password-change screen yet. Review the default service wording so it matches what you really offer.
