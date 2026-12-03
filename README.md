# CV Tailor Pro (with user login)

Files: index.html, server.js, package.json, .gitignore. No npm dependencies. Node 18+.

## Environment variables
- ANTHROPIC_API_KEY  your key from console.anthropic.com (set a spending limit there)
- SESSION_SECRET     random 32+ chars: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
- NODE_ENV=production (enables Secure cookies, needs HTTPS)
- DATA_DIR           folder that survives restarts (holds users.json). Default ./data
- ALLOW_SIGNUP       true/false. Set false to close registration after your users sign up
- DAILY_LIMIT        AI calls per user per day (default 40; one CV uses 2)

## Run locally
ANTHROPIC_API_KEY=sk-ant-... SESSION_SECRET=<random> node server.js   ->  http://localhost:3000

## Deploy (Render)
1. Put the folder on GitHub (private repo). 2. Render > New > Web Service > pick repo.
3. Build: npm install | Start: npm start. 4. Add the env vars above, DATA_DIR=/var/data.
5. Add a Disk mounted at /var/data (needs a paid instance), otherwise users are lost on restart.
6. Deploy, then add your domain in Settings > Custom Domains.
