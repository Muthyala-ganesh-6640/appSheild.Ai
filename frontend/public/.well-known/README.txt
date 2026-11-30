Place domain verification plain-text files (such as appshield-verification.txt) in this directory when serving a verified domain from this frontend.
Vite copies files from frontend/public/.well-known/ directly into frontend/dist/.well-known/.
Vercel (vercel.json), Nginx (frontend/nginx.conf), and Netlify (frontend/public/_redirects) are configured to exclude /.well-known/ from SPA index.html rewrites and serve files as text/plain.
