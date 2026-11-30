export type CalloutTone = 'info' | 'warning' | 'tip';

export interface GuideStep {
  title: string;
  detail: string;
}

export interface GuideCodeBlock {
  label: string;
  language: string;
  code: string;
  copyLabel?: string;
}

export interface GuideSubBlock {
  id: string;
  heading: string;
  paragraphs?: string[];
  bullets?: string[];
  steps?: GuideStep[];
  callout?: {
    tone: CalloutTone;
    title: string;
    body: string;
  };
  codeBlocks?: GuideCodeBlock[];
  table?: {
    headers: string[];
    rows: string[][];
  };
  actionLink?: {
    label: string;
    to: string;
  };
}

export interface TroubleshootingItem {
  id: string;
  errorTitle: string;
  badgeText: string;
  description: string;
  whyItHappens: string;
  howToIdentify: string;
  steps: string[];
  whenToRetry: string;
  codeExample?: GuideCodeBlock;
}

export interface FAQItem {
  id: string;
  question: string;
  answer: string;
  category: string;
}

export interface GuideSection {
  id: string;
  number: string;
  title: string;
  category: 'Core Basics' | 'Verification' | 'Scanning & AI' | 'Operations & Safety' | 'Help';
  summary: string;
  parentId?: string;
  isPopular?: boolean;
  blocks: GuideSubBlock[];
}

export const GUIDE_CATEGORIES = [
  {
    name: 'Core Basics' as const,
    description: 'Registration, login, Demo Mode, dashboard telemetry, and managing registered websites.',
    targetSectionId: 'getting-started',
  },
  {
    name: 'Verification' as const,
    description: 'Prove domain ownership with DNS TXT records or HTTP .well-known plain-text files.',
    targetSectionId: 'domain-verification',
  },
  {
    name: 'Scanning & AI' as const,
    description: 'Run passive security checks, inspect weighted scores, query the AI Security Advisor, and download PDF/JSON reports.',
    targetSectionId: 'running-scans',
  },
  {
    name: 'Operations & Safety' as const,
    description: 'Monitoring schedules, alert triggers, hardening best practices, troubleshooting errors, and FAQs.',
    targetSectionId: 'troubleshooting',
  },
];

export const QUICK_START_STEPS = [
  {
    step: 1,
    title: 'Create Account or Explore Demo',
    detail: 'Sign up with a strong password or click Explore Demo to inspect isolated simulated websites immediately.',
    sectionId: 'getting-started',
  },
  {
    step: 2,
    title: 'Register Your Domain',
    detail: 'Open My Websites, click Add Website, enter your HTTPS domain, and pick DNS TXT or HTTP .well-known.',
    sectionId: 'adding-website',
  },
  {
    step: 3,
    title: 'Verify Domain Ownership',
    detail: 'Publish the generated token in your DNS TXT record or /.well-known/appshield-verification.txt and verify.',
    sectionId: 'domain-verification',
  },
  {
    step: 4,
    title: 'Scan, Score & Remediate',
    detail: 'Run a security scan, inspect weighted scores and findings, query the AI Advisor, and download PDF/JSON reports.',
    sectionId: 'running-scans',
  },
];

export const TROUBLESHOOTING_ITEMS: TroubleshootingItem[] = [
  {
    id: 'ts-dns-not-propagated',
    errorTitle: 'DNS Not Propagated',
    badgeText: 'dns_not_propagated',
    description: 'AppShield AI queried DNS TXT records for your domain and could not yet find your current verification token.',
    whyItHappens:
      'DNS providers cache TXT updates across authoritative and recursive resolvers. A newly added or edited TXT record may take several minutes to propagate globally, or the record host/name may include a duplicated domain suffix.',
    howToIdentify:
      'In the Verify Domain Ownership modal or My Websites table, status reads "DNS Not Propagated" and Checked Target lists TXT _appshield-verification.<yourdomain>.',
    steps: [
      'Open your DNS provider (Cloudflare, Route 53, GoDaddy, Namecheap, etc.) and inspect your TXT records.',
      'Ensure the host is _appshield-verification (not root-duplicated such as _appshield-verification.yourdomain.com.yourdomain.com). AppShield AI also checks the apex domain as a fallback.',
      'Ensure the TXT value matches the exact token shown in the modal without extra quotes or prefixes (or uses appshield=<token>).',
      'Wait 2–10 minutes (or up to your DNS record TTL) for DNS propagation.',
    ],
    whenToRetry: 'Retry after your DNS dashboard shows the TXT record is active and TTL propagation has elapsed (usually 2–10 minutes).',
  },
  {
    id: 'ts-file-not-found',
    errorTitle: 'File Not Found',
    badgeText: 'file_not_found',
    description: 'The remote web server returned HTTP 404 when AppShield AI requested /.well-known/appshield-verification.txt.',
    whyItHappens:
      'The verification file has not been uploaded to the deployed website root, was placed in the wrong directory (missing .well-known), was misspelled, or the production site has not been rebuilt and redeployed yet.',
    howToIdentify:
      'Response Diagnostics shows HTTP 404 and status reads "File Not Found". Opening https://yourdomain.com/.well-known/appshield-verification.txt in a browser also returns 404.',
    steps: [
      'Create the folder path public/.well-known/ inside your target website project.',
      'Save the verification file strictly as appshield-verification.txt containing only the exact current token.',
      'Rebuild and redeploy your target website so the file is published under dist/.well-known/appshield-verification.txt (or web root).',
      'Confirm https://yourdomain.com/.well-known/appshield-verification.txt loads in your browser without a 404 error.',
    ],
    whenToRetry: 'Retry immediately once your hosting deployment finishes and the public URL loads your plain-text token.',
  },
  {
    id: 'ts-token-mismatch',
    errorTitle: 'Token Mismatch',
    badgeText: 'token_mismatch',
    description: 'AppShield AI received an HTTP 200 plain-text response (or DNS TXT record), but its token does not match the current token stored in MongoDB.',
    whyItHappens:
      'An outdated token from a prior attempt or from clicking Regenerate Token is still deployed, the file contains extra text/JSON/comments, or you copied a token belonging to a different user account or domain entry.',
    howToIdentify:
      'Status displays "Token Mismatch" with Response Diagnostics showing HTTP 200 | Content-Type: text/plain.',
    steps: [
      'Open Verify Domain Ownership in AppShield AI and click Copy Token to copy the active token shown on screen.',
      'Replace the entire contents of /.well-known/appshield-verification.txt (or your DNS TXT record) with only that exact token — no HTML, no JSON, no quotation marks.',
      'Redeploy your target website and purge any CDN cache (e.g., Cloudflare cache).',
      'Do not click Regenerate Token after deploying unless you intend to upload the new token again.',
    ],
    whenToRetry: 'Retry as soon as opening the public verification URL displays the exact matching token.',
  },
  {
    id: 'ts-invalid-verification-response',
    errorTitle: 'Invalid Verification Response',
    badgeText: 'invalid_verification_response',
    description: 'HTTP 200 was returned, but the server sent HTML (SPA index.html fallback), JSON, or another non-plain-text Content-Type instead of text/plain.',
    whyItHappens:
      'Modern Single Page Applications (React, Vite, Next.js, Vue) often configure catch-all rewrites forwarding all unknown paths to /index.html. When a hosting rewrite intercepts /.well-known/appshield-verification.txt, it replies with HTTP 200 and Content-Type: text/html; charset=UTF-8 ("You need to enable JavaScript to run this app."). AppShield AI never accepts HTTP 200 alone as proof of ownership.',
    howToIdentify:
      'Response Diagnostics shows HTTP 200 | Content-Type: text/html; charset=UTF-8 (or application/json) and status reads "Invalid Verification Response".',
    steps: [
      'Ensure the static file exists inside your target website build output (e.g., frontend/public/.well-known/appshield-verification.txt copied into dist/.well-known/appshield-verification.txt).',
      'Update your hosting server rewrite rules so requests to /.well-known/* are excluded from the SPA index.html fallback and return Content-Type: text/plain (or HTTP 404 if absent).',
      'Redeploy your target site and purge CDN edge caches.',
      'Test the public verification URL directly in your browser or curl and confirm it shows raw plain text rather than HTML.',
    ],
    whenToRetry: 'Retry once curl or your browser confirms HTTP 200 with Content-Type: text/plain and exact token body.',
    codeExample: {
      label: 'Required production file layout & Nginx / Vercel /.well-known exclusion example',
      language: 'text',
      code: `frontend/
  public/
    .well-known/
      appshield-verification.txt   # Exact current token only (text/plain)

# Builds to -> dist/.well-known/appshield-verification.txt

# Vercel (vercel.json) SPA rewrite excluding /.well-known/:
{
  "headers": [
    {
      "source": "/.well-known/(.*)",
      "headers": [{ "key": "Content-Type", "value": "text/plain; charset=utf-8" }]
    }
  ],
  "rewrites": [
    { "source": "/((?!\\\\.well-known/).*)", "destination": "/index.html" }
  ]
}

# Nginx location block before SPA fallback:
location ^~ /.well-known/ {
    default_type text/plain;
    charset utf-8;
    try_files $uri =404;
}`,
    },
  },
  {
    id: 'ts-http-404',
    errorTitle: 'HTTP 404',
    badgeText: '404 Not Found',
    description: 'The origin server or CDN returned HTTP status 404 at the verification path.',
    whyItHappens:
      'Static deployment excludes dotfiles (folders starting with a dot like .well-known), build output did not copy public/.well-known, or the file was placed inside a subdirectory rather than the domain root.',
    howToIdentify:
      'The error message states that https://yourdomain.com/.well-known/appshield-verification.txt returned HTTP 404 (Not Found).',
    steps: [
      'Verify your static host serves dot-directories (.well-known).',
      'Confirm your build output directory includes .well-known/appshield-verification.txt at the root.',
      'Redeploy and check the exact URL shown in the verification modal.',
    ],
    whenToRetry: 'Retry after verifying the URL loads HTTP 200 in a fresh browser tab.',
  },
  {
    id: 'ts-http-403',
    errorTitle: 'HTTP 403',
    badgeText: '403 Forbidden',
    description: 'The target web server or Web Application Firewall (WAF) actively blocked AppShield AI from reading the verification file.',
    whyItHappens:
      'Cloudflare WAF rules, IP allowlists, Basic Auth protection, S3 bucket policies, or Nginx dotfile rules (location ~ /\\.) block public read access to /.well-known/.',
    howToIdentify:
      'The verification error explicitly reports HTTP 403 (or 401 Access Denied) while checking the HTTPS verification URL.',
    steps: [
      'Inspect Nginx/Apache config for overly broad hidden-file deny rules (ensure /.well-known/ is explicitly permitted).',
      'Check CDN/WAF rules (Cloudflare, AWS WAF) and allow unauthenticated GET requests to /.well-known/appshield-verification.txt.',
      'Ensure S3/object-storage permissions or static hosting rules allow public read on the verification file.',
    ],
    whenToRetry: 'Retry once an incognito browser session can read the verification URL without authentication or a WAF challenge.',
  },
  {
    id: 'ts-ssl-cert-error',
    errorTitle: 'SSL Certificate Error',
    badgeText: 'connection_failed',
    description: 'HTTPS verification or scanning could not establish a verified TLS connection to the target domain.',
    whyItHappens:
      'The certificate is expired, self-signed, missing intermediate CA chain certificates, or issued for a different hostname (SAN mismatch). AppShield AI does not silently ignore invalid TLS certificates during HTTPS verification.',
    howToIdentify:
      'Verification reports "HTTPS TLS/certificate error when connecting to https://..." or SSL findings show certificate validation failure.',
    steps: [
      'Check your SSL/TLS certificate expiration date and ensure the leaf certificate covers both apex and www/subdomain hostnames.',
      'Verify your server serves the full intermediate certificate chain.',
      'If provisioning a new certificate via Let\'s Encrypt, wait for issuance to complete or verify via DNS TXT first.',
    ],
    whenToRetry: 'Retry after renewing or installing a valid trusted certificate.',
  },
  {
    id: 'ts-scan-failed',
    errorTitle: 'Security Scan Failed',
    badgeText: 'scan_failed / 403 / 429',
    description: 'A scan could not start or completed with unknown/failed transport checks.',
    whyItHappens:
      'Either the website is not yet Verified (403 Forbidden), the per-domain scan rate limit was reached (429 Too Many Requests), a scan is already running (409), or the target timed out / blocked scanner requests.',
    howToIdentify:
      'An error banner appears when clicking Start Scan, or Scan History shows a failed/partial status.',
    steps: [
      'Confirm the domain badge on My Websites reads "Verified" before running a real scan.',
      'If you hit the rate limit (maximum 3 scans per interval, default 60s), wait the indicated cooldown seconds.',
      'If the target server was temporarily unreachable or timed out, verify site availability and inspect firewall rules.',
    ],
    whenToRetry: 'Retry once ownership is verified, cooldown expires, and the target responds to HTTPS requests.',
  },
  {
    id: 'ts-ai-unavailable',
    errorTitle: 'AI Advisor Unavailable',
    badgeText: 'Offline / Fallback',
    description: 'The configured LLM provider (Ollama or Cloud AI endpoint) could not be reached.',
    whyItHappens:
      'Ollama is not running locally on the configured OLLAMA_BASE_URL, the configured model is not pulled, or an optional Cloud AI key/URL is unreachable.',
    howToIdentify:
      'The AI Security Advisor page shows an offline provider pill, or answers note that AppShield AI used the deterministic evidence-only fallback.',
    steps: [
      'Check AI provider status on Settings or at the top-right of AI Security Advisor.',
      'If using local Ollama, ensure Ollama is running (`ollama serve`) and your configured model is installed.',
      'Note that you do not need to pause remediation: AppShield AI automatically generates structured, evidence-grounded guidance from your real findings even when the LLM is offline.',
    ],
    whenToRetry: 'Retry AI Advisor prompts immediately for evidence-based guidance, or after starting Ollama for full conversational LLM explanations.',
  },
  {
    id: 'ts-pdf-download-failed',
    errorTitle: 'PDF Report Download Failed',
    badgeText: 'download_error',
    description: 'Downloading a PDF or JSON report from the Reports or Security Scans page returned an error.',
    whyItHappens:
      'You may be logged out (expired JWT session), in Demo Mode requesting an expired simulated file before resetting demo data, or missing write permissions/directory on REPORTS_DIR on the backend.',
    howToIdentify:
      'Clicking Download PDF or Download JSON shows a red alert banner instead of saving the file.',
    steps: [
      'Refresh the page and confirm your session is active (re-login if prompted).',
      'On Reports, verify the scan is in Completed status and try Download JSON to isolate ReportLab/PDF generation issues.',
      'In Demo Mode, click Reset Demo Data in the header if sample report artifacts were cleared.',
      'If self-hosting the backend, confirm REPORTS_DIR exists and is writable by the FastAPI process.',
    ],
    whenToRetry: 'Retry after refreshing your session or confirming the scan completed cleanly.',
  },
];

export const FAQ_ITEMS: FAQItem[] = [
  {
    id: 'faq-what-is',
    category: 'General',
    question: 'What is AppShield AI?',
    answer:
      'AppShield AI is an application security posture monitoring platform powered by React, TypeScript, FastAPI, MongoDB, and configurable AI (Ollama/Cloud). It verifies domain ownership, performs non-invasive passive checks across SSL/TLS, HTTP security headers, cookies, HTTP configuration, and DNS records, calculates transparent weighted security scores (0–100), generates PDF/JSON reports, tracks alerts, and provides an evidence-grounded AI Security Advisor.',
  },
  {
    id: 'faq-register',
    category: 'Accounts',
    question: 'How do I register?',
    answer:
      'Open the Register page (/register), enter your Full Name (at least 2 characters), Email Address, and a strong password meeting all three checks (minimum 8 characters, uppercase and lowercase letters, plus at least one digit and one special character). Submitting creates your isolated user account in MongoDB and logs you in immediately.',
  },
  {
    id: 'faq-add-website',
    category: 'Websites',
    question: 'How do I add a website?',
    answer:
      'Go to My Websites, click Add Website, enter a public domain or HTTPS URL you own or have written authorization to assess (such as https://yourdomain.com), select DNS TXT Record or HTTP .well-known File, and click Register Website.',
  },
  {
    id: 'faq-why-verify',
    category: 'Verification',
    question: 'Why must I verify domain ownership?',
    answer:
      'Mandatory ownership verification prevents unauthorized users from running automated assessments against third-party websites they do not own or manage. The backend enforces a strict 403 check blocking scans until verification succeeds.',
  },
  {
    id: 'faq-dns-txt',
    category: 'Verification',
    question: 'What is DNS TXT verification?',
    answer:
      'DNS TXT verification confirms domain control by checking public DNS TXT records on _appshield-verification.<yourdomain> (or your apex domain) for your unique MongoDB verification token.',
  },
  {
    id: 'faq-http-well-known',
    category: 'Verification',
    question: 'What is HTTP .well-known verification?',
    answer:
      'HTTP .well-known verification requests https://<yourdomain>/.well-known/appshield-verification.txt over HTTPS, checks for HTTP 200 and Content-Type: text/plain, rejects HTML/JSON fallbacks, and compares the plain-text response body against your exact current verification token stored in MongoDB.',
  },
  {
    id: 'faq-token-mismatch',
    category: 'Verification',
    question: 'Why am I getting a token mismatch?',
    answer:
      'Token Mismatch occurs when your DNS TXT record or deployed .well-known/appshield-verification.txt file returns plain text containing an older or wrong token—such as after clicking Regenerate Token, switching accounts, or leaving extra text/quotes in the file. Copy the active token shown in the modal, update the deployed file or TXT record, wait for propagation/redeploy, and retry.',
  },
  {
    id: 'faq-invalid-response',
    category: 'Verification',
    question: 'Why is my website showing an invalid verification response?',
    answer:
      'Invalid Verification Response means the verification URL returned HTTP 200 with HTML (text/html; charset=UTF-8) or JSON instead of plain text. This most commonly happens when a React/Vite/SPA router fallback returns index.html ("You need to enable JavaScript to run this app.") for paths under /.well-known/. Place appshield-verification.txt in public/.well-known/, exclude /.well-known/ from your SPA rewrite rules, and redeploy.',
  },
  {
    id: 'faq-scan-any-site',
    category: 'Safety & Scope',
    question: 'Can I scan any website?',
    answer:
      'No. You can only scan public domains that you own or are explicitly authorized to monitor and that pass DNS TXT or HTTP .well-known ownership verification. Localhost, private/internal IPs, metadata endpoints, non-HTTP(S) schemes, and arbitrary non-80/443 ports are also blocked by AppShield AI SSRF protections.',
  },
  {
    id: 'faq-score-meaning',
    category: 'Scoring',
    question: 'What does my security score mean?',
    answer:
      'Your 0–100 security score measures applicable passive security checks weighted across 5 categories: HTTP Security Headers (30 pts), SSL/TLS Security (25 pts), Cookie Security (15 pts), HTTPS & HTTP Configuration (15 pts), and DNS Security Configuration (15 pts). Risk grades map to Excellent (90–100), Good (75–89.99), Needs Improvement (50–74.99), Poor (25–49.99), and Critical (0–24.99).',
  },
  {
    id: 'faq-security-headers',
    category: 'Concepts',
    question: 'What are security headers?',
    answer:
      'HTTP security headers (Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy) are response headers sent by your web server that instruct browsers to enforce HTTPS, restrict script injection/XSS, block MIME sniffing, and prevent clickjacking.',
  },
  {
    id: 'faq-ssl-cert',
    category: 'Concepts',
    question: 'What is an SSL certificate?',
    answer:
      'An SSL/TLS certificate is a cryptographic credential issued by a trusted Certificate Authority (CA) that proves your server identity and encrypts traffic in transit between visitors and your website. AppShield AI checks HTTPS availability, chain trust, hostname SAN match, expiry days remaining, and TLS protocol version.',
  },
  {
    id: 'faq-download-report',
    category: 'Reports',
    question: 'How do I download a security report?',
    answer:
      'Navigate to Reports (or open a completed scan on Security Scans), locate the report row, and click PDF to download the formatted ReportLab PDF report or JSON for the machine-readable report. You can also click View to inspect the executive summary or compare any two selected reports.',
  },
  {
    id: 'faq-demo-real',
    category: 'Demo Mode',
    question: 'Are demo results real?',
    answer:
      'No. Demo Mode uses isolated simulated sample data stored in separate demo collections (e.g., secure-demo.example, warning-demo.example, critical-demo.example). Demo websites, scores, vulnerabilities, reports, and alerts are purely illustrative and do not scan real external domains or touch production user records.',
  },
  {
    id: 'faq-delete-website',
    category: 'Websites',
    question: 'How do I delete a registered website?',
    answer:
      'Open My Websites, click the trash icon next to the website row, and confirm deletion. AppShield AI deletes the domain document along with its associated scans, findings, reports, schedules, alerts, and AI conversations from MongoDB, and immediately removes it from your list.',
  },
];

export const GUIDE_SECTIONS: GuideSection[] = [
  {
    id: 'introduction',
    number: '01',
    title: 'Introduction',
    category: 'Core Basics',
    summary: 'Overview of AppShield AI capabilities, passive scanning scope, and ownership-first security model.',
    isPopular: true,
    blocks: [
      {
        id: 'intro-what-is',
        heading: 'What AppShield AI Does',
        paragraphs: [
          'AppShield AI is an intelligent application security posture monitoring platform designed to help engineering teams and site owners verify domain ownership, assess real passive web security configurations, understand risk scores, remediate misconfigurations with an evidence-grounded AI Security Advisor, and track posture drift over time.',
          'All production user accounts, domains, scans, findings, reports, schedules, and alerts are persisted in MongoDB with per-user access isolation.',
        ],
        table: {
          headers: ['Security Domain', 'Checks Performed', 'Max Weight'],
          rows: [
            ['HTTP Security Headers', 'HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy', '30 pts'],
            ['SSL/TLS Security', 'HTTPS reachability, trusted CA chain, hostname/SAN match, certificate expiry, TLS protocol', '25 pts'],
            ['Cookie Security', 'Secure, HttpOnly, SameSite attributes (skipped cleanly if no cookies are set)', '15 pts'],
            ['HTTPS & HTTP Configuration', 'HTTP-to-HTTPS redirect behavior, server header disclosure, mixed http:// links, risky redirects', '15 pts'],
            ['DNS Security Configuration', 'A/AAAA/MX/NS/CAA records, SPF (v=spf1), DMARC (_dmarc), discoverable DKIM selectors', '15 pts'],
          ],
        },
        callout: {
          tone: 'info',
          title: 'Passive & Non-Invasive Only',
          body: 'AppShield AI strictly performs passive configuration analysis. It never conducts brute-force attacks, vulnerability fuzzing, authenticated crawling, or exploitation.',
        },
      },
    ],
  },
  {
    id: 'getting-started',
    number: '02',
    title: 'Getting Started',
    category: 'Core Basics',
    summary: 'Register your account, sign in securely, explore the dashboard, or launch isolated Demo Mode.',
    isPopular: true,
    blocks: [
      {
        id: 'gs-register-login',
        heading: 'Register, Log In & Explore',
        steps: [
          {
            title: 'Open AppShield AI',
            detail: 'Visit the Login page (/login) or Registration page (/register) in your browser.',
          },
          {
            title: 'Register an account (or open Demo Mode)',
            detail: 'Click Create Account and fill in your Full Name (minimum 2 characters), Email Address, and a password with at least 8 characters including uppercase, lowercase, digit, and special character. Passwords are hashed using Argon2/bcrypt.',
          },
          {
            title: 'Log in to your workspace',
            detail: 'Sign in with your registered email and password to receive short-lived JWT access and refresh credentials.',
          },
          {
            title: 'Explore the dashboard',
            detail: 'Review the Overview telemetry page, sidebar navigation, notification bell, scanner status pill, and light/dark theme toggle.',
          },
          {
            title: 'Verify available capabilities',
            detail: 'Use My Websites to verify domains you control, Security Scans & Vulnerabilities for assessments, AI Security Advisor for prioritized guidance, Reports for PDF/JSON downloads, Scan History for schedules, Alerts for change monitoring, and Settings for preferences.',
          },
        ],
        actionLink: { label: 'Go to Overview Dashboard', to: '/dashboard' },
      },
    ],
  },
  {
    id: 'dashboard-overview',
    number: '03',
    title: 'Dashboard Overview',
    category: 'Core Basics',
    summary: 'Interpret KPI telemetry cards, Security Score Gauge, trend visualizations, and quick actions.',
    blocks: [
      {
        id: 'dash-telemetry',
        heading: 'Understanding Dashboard Telemetry',
        paragraphs: [
          'The Overview page aggregates your active websites, verified domain count, average portfolio security score, latest risk grade, open alerts, and historical scan charts in real time from MongoDB.',
          'The top navigation bar provides instant domain search (filtering My Websites), a live Scanner Idle / Active poll indicator, unread alert counters, Demo Mode switcher, and theme toggle.',
        ],
        bullets: [
          'Security Score Gauge: Displays portfolio posture health on a 0–100 scale.',
          'Score Trend & Scan Activity Charts: Track score changes and scan runs across time.',
          'Severity & Check Distribution Charts: Break down Critical/High/Medium/Low issues vs Passed/Warning/Failed/Skipped checks.',
          'Website Comparison Chart: Compares latest scores across your monitored verified domains.',
        ],
      },
    ],
  },
  {
    id: 'adding-website',
    number: '04',
    title: 'Adding Your Website',
    category: 'Verification',
    summary: 'Register authorized public domains cleanly while respecting SSRF input validation rules.',
    isPopular: true,
    blocks: [
      {
        id: 'add-site-workflow',
        heading: 'Registering a Domain in My Websites',
        steps: [
          {
            title: 'Navigate to My Websites',
            detail: 'Select My Websites in the left sidebar navigation.',
          },
          {
            title: 'Click Add Website',
            detail: 'Open the Add Website for Security Monitoring dialog (disabled in read-only Demo Mode).',
          },
          {
            title: 'Enter your public domain or URL',
            detail: 'Provide a public domain you own or have written authorization to assess (for example, https://yourdomain.com). AppShield AI normalizes the domain cleanly.',
          },
          {
            title: 'Select your verification method',
            detail: 'Choose DNS TXT Record (if you manage DNS zones such as Cloudflare, Route 53, GoDaddy, or Namecheap) or HTTP .well-known File (ideal for hosted apps like Vercel, Netlify, Nginx, or Docker frontends).',
          },
          {
            title: 'Complete ownership verification',
            detail: 'Click Register Website to store the unique verification token in MongoDB and open the verification instructions modal.',
          },
        ],
        callout: {
          tone: 'warning',
          title: 'Private & Restricted Targets Blocked',
          body: 'SSRF validation rejects localhost, loopback/private IPs (127.0.0.1, 10.x, 172.16.x, 192.168.x), cloud metadata hosts, .local domains, credentials in URLs, and arbitrary non-80/443 ports.',
        },
        actionLink: { label: 'Open My Websites', to: '/websites' },
      },
    ],
  },
  {
    id: 'domain-verification',
    number: '05',
    title: 'Domain Ownership Verification',
    category: 'Verification',
    summary: 'How AppShield AI enforces strict proof of ownership before unlocking real security scans.',
    blocks: [
      {
        id: 'ver-why-strict',
        heading: 'Zero-Bypass Ownership Rules',
        paragraphs: [
          'Every newly registered production domain starts in Pending Verification status and cannot be scanned (POST /api/scans returns HTTP 403 Forbidden) until AppShield AI confirms your exact current token stored in MongoDB.',
          'You can switch verification methods (DNS TXT vs HTTP .well-known) at any time inside the Verify Domain Ownership modal or use Regenerate Token to invalidate an older token and issue a fresh one.',
        ],
      },
    ],
  },
  {
    id: 'dns-txt-verification',
    number: '05.A',
    title: 'DNS TXT Verification',
    parentId: 'domain-verification',
    category: 'Verification',
    summary: 'Verify ownership by publishing a TXT record on your domain DNS zone.',
    isPopular: true,
    blocks: [
      {
        id: 'dns-txt-steps',
        heading: 'Step-by-Step DNS TXT Instructions',
        steps: [
          {
            title: 'Copy the DNS record host / name',
            detail: 'In the Verify Domain Ownership modal under DNS TXT Verification, click Copy next to Record Host / Name (_appshield-verification.yourdomain.com). Note: some DNS panels automatically append your domain name, so enter _appshield-verification as the host if required.',
          },
          {
            title: 'Copy the exact verification token',
            detail: 'Click Copy next to TXT Value (Exact Token) to copy the active appshield-verify-... token.',
          },
          {
            title: 'Add the TXT record at your DNS provider',
            detail: 'Log into your DNS dashboard (Cloudflare, Route 53, GoDaddy, Namecheap, etc.), create a new TXT record with that name and exact token value (AppShield AI also checks apex root TXT records as fallback).',
          },
          {
            title: 'Wait for DNS propagation',
            detail: 'DNS updates commonly take 1–10 minutes to propagate. AppShield AI disables stale negative caching during lookup, but your authoritative/recursive DNS provider still needs time to publish the record.',
          },
          {
            title: 'Retry verification',
            detail: 'Click Verify Ownership (or Retry Verification). If you see DNS Not Propagated, wait a few minutes and retry.',
          },
        ],
        codeBlocks: [
          {
            label: 'Illustrative DNS TXT record configuration (example only)',
            language: 'text',
            code: `Record Type : TXT
Host / Name : _appshield-verification.yourdomain.com
Value       : appshield-verify-<your-current-token-from-modal>
TTL         : Auto / 300 seconds`,
            copyLabel: 'Copy DNS Example',
          },
        ],
        callout: {
          tone: 'tip',
          title: 'Subdomains Managed by Hosting Platforms (e.g. *.vercel.app)',
          body: 'If your site uses a platform-managed subdomain like example.vercel.app where you do not control public DNS TXT records, switch to the HTTP .well-known File tab instead.',
        },
      },
    ],
  },
  {
    id: 'http-well-known-verification',
    number: '05.B',
    title: 'HTTP .well-known File Verification',
    parentId: 'domain-verification',
    category: 'Verification',
    summary: 'Verify ownership by serving your exact plain-text token at /.well-known/appshield-verification.txt.',
    isPopular: true,
    blocks: [
      {
        id: 'wk-steps',
        heading: 'Step-by-Step HTTP .well-known Instructions',
        steps: [
          {
            title: 'Create the .well-known directory in your target website',
            detail: 'Inside your target website frontend project (not inside AppShield AI unless verifying AppShield itself), create public/.well-known/ (or the static root folder copied to your production document root).',
          },
          {
            title: 'Create appshield-verification.txt',
            detail: 'Save a UTF-8 plain-text file named exactly appshield-verification.txt inside .well-known/.',
          },
          {
            title: 'Paste only the exact current token',
            detail: 'Use Copy Token in the AppShield AI modal and paste only that exact token string. Include no HTML, no JSON, no quotation marks, and no extra commentary.',
          },
          {
            title: 'Deploy the updated website',
            detail: 'Build and deploy your website so dist/.well-known/appshield-verification.txt (or web root) is live in production, and exclude /.well-known/* from any SPA fallback rewrite to index.html.',
          },
          {
            title: 'Check the public verification URL first',
            detail: 'Open https://yourdomain.com/.well-known/appshield-verification.txt in a browser or curl and verify it returns HTTP 200 with Content-Type: text/plain and your exact token.',
          },
          {
            title: 'Understand expected vs rejected responses',
            detail: 'AppShield AI requires HTTP 200, plain-text Content-Type, no HTML/JSON markup, same-domain final host after safe redirects, and exact match to the current MongoDB token. Returning index.html triggers Invalid Verification Response; an outdated token triggers Token Mismatch.',
          },
        ],
        codeBlocks: [
          {
            label: 'Example Verification URL (replace with your domain)',
            language: 'text',
            code: 'https://yourdomain.com/.well-known/appshield-verification.txt',
            copyLabel: 'Copy Verification URL Example',
          },
          {
            label: 'Production Directory & Hosting Config Exclusions',
            language: 'json',
            code: `{
  "headers": [
    {
      "source": "/.well-known/(.*)",
      "headers": [
        { "key": "Content-Type", "value": "text/plain; charset=utf-8" },
        { "key": "Cache-Control", "value": "no-store" }
      ]
    }
  ],
  "rewrites": [
    { "source": "/((?!\\\\.well-known/).*)", "destination": "/index.html" }
  ]
}`,
            copyLabel: 'Copy Vercel Routing Rule',
          },
        ],
        callout: {
          tone: 'warning',
          title: 'Do Not Use HTML Fallbacks or Hardcoded Examples',
          body: 'HTTP 200 alone never verifies a domain. If your hosting provider serves React/Vite index.html with Content-Type: text/html; charset=UTF-8 on /.well-known/ paths, verification fails with Invalid Verification Response.',
        },
      },
    ],
  },
  {
    id: 'running-scans',
    number: '06',
    title: 'Running Security Scans',
    category: 'Scanning & AI',
    summary: 'Execute passive security assessments on verified domains and interpret detailed results.',
    isPopular: true,
    blocks: [
      {
        id: 'scans-workflow',
        heading: 'Running & Inspecting Passive Assessments',
        steps: [
          {
            title: 'Confirm domain verification status',
            detail: 'Only websites marked Verified can be scanned. Unverified sites display Verify Domain / Retry Verification instead of Start Scan.',
          },
          {
            title: 'Select a verified website and start a scan',
            detail: 'Click Start Scan directly in My Websites, or open Security Scans, select a verified site in the dropdown, and click Run Security Scan.',
          },
          {
            title: 'Wait for completion and review telemetry',
            detail: 'AppShield AI runs HTTPS/TLS checks, security header analysis, cookie attribute checks, HTTP redirect & mixed-content inspection, and DNS hygiene checks.',
          },
          {
            title: 'Inspect category breakdowns and findings',
            detail: 'Review the score gauge, SSL certificate issuer/expiry/TLS version, per-header status table, cookie table, DNS records (SPF/DMARC/CAA), and individual findings with evidence and remediation guidance.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'Scan Rate Limiting',
          body: 'To protect target websites, production scans are rate-limited (up to 3 requests per configured cooldown interval, default 60 seconds per domain).',
        },
        actionLink: { label: 'Open Security Scans', to: '/scans' },
      },
    ],
  },
  {
    id: 'security-scores',
    number: '07',
    title: 'Understanding Security Scores',
    category: 'Scanning & AI',
    summary: 'How AppShield AI calculates transparent weighted scores (0–100), risk grades, and coverage.',
    blocks: [
      {
        id: 'scores-breakdown',
        heading: 'Scoring Formula, Risk Levels & Check States',
        paragraphs: [
          'AppShield AI computes your 0–100 security score strictly from applicable checks actually performed — never awarding points for unperformed or simulated failures in production.',
          'Each passed check earns 100% of its weight, warnings earn 50%, and failed or unknown checks earn 0%. Skipped checks (marked N/A, such as cookie flags when a website sets no cookies) are excluded from the applicable denominator so you are not penalized unfairly.',
        ],
        table: {
          headers: ['Score Range', 'Risk Level / Grade', 'Interpretation'],
          rows: [
            ['90 – 100', 'Excellent', 'Strong baseline posture across TLS, headers, cookies, HTTP config, and DNS.'],
            ['75 – 89.99', 'Good', 'Solid posture with minor hardening opportunities.'],
            ['50 – 74.99', 'Needs Improvement', 'Meaningful security headers or transport protections are missing.'],
            ['25 – 49.99', 'Poor', 'Multiple high-impact weaknesses expose users or configuration posture.'],
            ['0 – 24.99', 'Critical', 'Severe misconfigurations such as invalid/missing HTTPS or absent core controls.'],
          ],
        },
        callout: {
          tone: 'warning',
          title: 'Always Inspect Individual Findings',
          body: 'A high overall score can still mask a single Critical or High issue (for instance, missing Content-Security-Policy or expiring TLS certificate). Always inspect the Findings and Vulnerabilities tabs alongside your numeric score.',
        },
      },
    ],
  },
  {
    id: 'findings-severity',
    number: '08',
    title: 'Security Findings and Severity Levels',
    category: 'Scanning & AI',
    summary: 'Filter failed checks vs warnings and prioritize remediation by Critical, High, Medium, Low, and Info.',
    blocks: [
      {
        id: 'findings-overview',
        heading: 'Check Statuses & Severity Tiers',
        paragraphs: [
          'Every completed scan stores granular Finding documents in MongoDB covering category, title, description, severity, real observed evidence, and actionable remediation steps.',
        ],
        bullets: [
          'Check Statuses: Passed (verified healthy), Warning (partial configuration / info leak), Failed (missing or insecure control), Skipped (N/A), Unknown (network timeout or unverified error reducing assessment coverage).',
          'Severity Levels: CRITICAL and HIGH issues should be remediated first (e.g., invalid SSL, missing HSTS/CSP, insecure session cookies), followed by MEDIUM, LOW, and INFO.',
          'Use the Vulnerabilities page to filter latest findings across all websites by Failed & Warnings Only or specific severity.',
        ],
        actionLink: { label: 'View Vulnerabilities', to: '/vulnerabilities' },
      },
    ],
  },
  {
    id: 'ai-advisor',
    number: '09',
    title: 'AI Security Advisor',
    category: 'Scanning & AI',
    summary: 'Ask plain-English remediation questions grounded strictly in your actual recorded scan findings.',
    isPopular: true,
    blocks: [
      {
        id: 'ai-how-to-use',
        heading: 'Asking Evidence-Grounded Questions',
        paragraphs: [
          'The AI Security Advisor connects to your configured AI provider (Ollama locally by default, or an optional OpenAI-compatible cloud endpoint configured by the administrator). If the AI service is offline, AppShield AI automatically falls back to deterministic evidence-based analysis so guidance remains available.',
          'AI responses reference only your selected website and scan telemetry stored in MongoDB — treat AI outputs as recommendations and verify server changes before applying to production.',
        ],
        steps: [
          {
            title: 'Open AI Security Advisor',
            detail: 'Navigate to AI Security Advisor from the sidebar or click Ask AI Advisor directly inside a scan report.',
          },
          {
            title: 'Select website and completed scan context',
            detail: 'Pick the website and specific completed scan you want the advisor to analyze.',
          },
          {
            title: 'Choose a suggested prompt or ask your own question',
            detail: 'Click one of the built-in prompts or enter a tailored question about remediation priorities, HTTP headers, cookies, TLS, or DNS.',
          },
        ],
        codeBlocks: [
          {
            label: 'Example AI Advisor Prompts',
            language: 'text',
            code: `Why is my security score low?
How do I fix missing security headers?
What is an SSL certificate?
How can I improve my website security?
Explain my critical vulnerabilities.`,
            copyLabel: 'Copy Sample Prompts',
          },
        ],
        actionLink: { label: 'Open AI Security Advisor', to: '/advisor' },
      },
    ],
  },
  {
    id: 'security-reports',
    number: '10',
    title: 'Security Reports',
    category: 'Scanning & AI',
    summary: 'Inspect executive summaries, download PDF/JSON reports, and compare scan history side-by-side.',
    blocks: [
      {
        id: 'reports-workflow',
        heading: 'Viewing, Exporting & Comparing Reports',
        steps: [
          {
            title: 'Navigate to Reports',
            detail: 'Open Reports in the main sidebar to list reports generated automatically for your scans.',
          },
          {
            title: 'Generate or view executive summary',
            detail: 'Click View to read the full summary and findings snapshot, or click Generate AI Summary to enrich a report.',
          },
          {
            title: 'Download PDF or JSON',
            detail: 'Click PDF to download a formatted ReportLab PDF document or JSON to export machine-readable assessment data.',
          },
          {
            title: 'Compare two reports',
            detail: 'Select any two report checkboxes and click Compare Selected to review score deltas and security changes between assessments.',
          },
        ],
        actionLink: { label: 'Open Reports', to: '/reports' },
      },
    ],
  },
  {
    id: 'alerts-notifications',
    number: '11',
    title: 'Alerts and Notifications',
    category: 'Operations & Safety',
    summary: 'Track SSL expiration, score drops, critical findings, configuration drift, and schedule alerts.',
    blocks: [
      {
        id: 'alerts-workflow',
        heading: 'Monitoring & Managing Security Alerts',
        paragraphs: [
          'AppShield AI generates alerts automatically when notable posture changes occur across monitored sites, displaying an unread count badge on both the sidebar and header notification bell.',
        ],
        bullets: [
          'Alert Triggers (configurable in Settings): SSL Certificate Expiry warnings, Security Score drops, new Critical findings, Header/Configuration changes, and Scheduled scan failures.',
          'Filtering & Triage: Open Alerts, toggle Unread only, mark individual alerts read, or click Mark All Read.',
          'Email Alerts: Optional SMTP delivery can be enabled in Settings alongside backend SMTP environment settings.',
        ],
        actionLink: { label: 'Open Alerts', to: '/alerts' },
      },
    ],
  },
  {
    id: 'website-management',
    number: '12',
    title: 'Website Management',
    category: 'Operations & Safety',
    summary: 'Lifecycle guide for adding, verifying, regenerating tokens, scanning, and permanently deleting domains.',
    blocks: [
      {
        id: 'wm-lifecycle',
        heading: 'Managing Domain Lifecycle Actions',
        bullets: [
          'Add Domain: Register any authorized public domain via Add Website.',
          'Switch Verification Method: Inside Verify Domain Ownership, switch freely between DNS TXT Verification and HTTP .well-known File.',
          'Regenerate Token: Issues a brand-new random verification token in MongoDB, resets verification status to Pending Verification, and immediately invalidates all old tokens.',
          'Retry Verification: Re-checks your live DNS TXT record or HTTPS .well-known URL and updates Response Diagnostics.',
          'Start Scan & Scheduled Monitoring: Trigger on-demand scans from My Websites or configure Daily / Weekly / Monthly schedules on Scan History.',
          'Delete Website: Clicking the trash button deletes the website and its associated scans, findings, reports, schedules, alerts, and AI conversations from MongoDB and removes the row immediately after confirmation.',
        ],
      },
    ],
  },
  {
    id: 'demo-mode',
    number: '13',
    title: 'Demo Mode',
    category: 'Core Basics',
    summary: 'Explore pre-seeded websites, scores, findings, reports, and alerts safely without verifying a public domain.',
    blocks: [
      {
        id: 'demo-isolation',
        heading: 'How Demo Mode Works & Data Separation',
        paragraphs: [
          'Demo Mode provides an isolated sandbox experience via Explore Demo on the Login page or Demo Mode in the header bar. It uses separate demo_* MongoDB collections so sample data never touches real user accounts or production collections.',
        ],
        table: {
          headers: ['Sample Domain', 'Score / Grade', 'Simulated Posture'],
          rows: [
            ['secure-demo.example', '95 / Excellent', 'Verified (simulated), valid TLSv1.3, security headers mostly present.'],
            ['warning-demo.example', '68 / Needs Improvement', 'Demo (simulated), valid SSL, some security headers missing.'],
            ['critical-demo.example', '32 / Poor', 'Demo (simulated), weak/invalid SSL & critical configuration gaps.'],
          ],
        },
        callout: {
          tone: 'info',
          title: 'Simulated vs Real Data',
          body: 'Demo Mode is clearly labeled with DEMO / Simulated badges, is read-only for adding or scanning external domains, and supports resetting sample telemetry anytime via Reset Demo Data.',
        },
      },
    ],
  },
  {
    id: 'best-practices',
    number: '14',
    title: 'Security Best Practices',
    category: 'Operations & Safety',
    summary: 'Practical hardening checklist to improve scores and strengthen web application resilience.',
    blocks: [
      {
        id: 'bp-checklist',
        heading: 'Recommended Production Hardening Controls',
        bullets: [
          'Enforce HTTPS everywhere with automatic 301/308 redirects from HTTP and Strict-Transport-Security (HSTS).',
          'Configure a strict Content-Security-Policy (CSP), X-Content-Type-Options: nosniff, X-Frame-Options (DENY/SAMEORIGIN), Referrer-Policy, and Permissions-Policy.',
          'Mark all session/auth cookies with HttpOnly, Secure, and SameSite=Lax or Strict.',
          'Use automated TLS certificate renewal (TLSv1.2/TLSv1.3) and remove mixed http:// asset references.',
          'Publish SPF (v=spf1), DMARC (v=DMARC1), and CAA DNS records to reduce domain spoofing and unauthorized certificate issuance.',
          'Suppress detailed Server / X-Powered-By version headers in web server responses.',
        ],
        codeBlocks: [
          {
            label: 'Sample Security Headers Block (Nginx reference)',
            language: 'nginx',
            code: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;`,
            copyLabel: 'Copy Nginx Headers',
          },
        ],
      },
    ],
  },
  {
    id: 'troubleshooting',
    number: '15',
    title: 'Troubleshooting',
    category: 'Operations & Safety',
    summary: 'Root causes, diagnostics, and step-by-step fixes for all 10 verification, scan, AI, and report errors.',
    isPopular: true,
    blocks: [
      {
        id: 'ts-intro',
        heading: 'Troubleshooting Center (10 Common Errors)',
        paragraphs: [
          'Select or expand any error below to view why it occurs, how to confirm it using AppShield AI diagnostics, exact remediation steps, and when to retry.',
        ],
      },
    ],
  },
  {
    id: 'security-privacy',
    number: '16',
    title: 'Security and Privacy',
    category: 'Operations & Safety',
    summary: 'How AppShield AI protects credentials, prevents SSRF abuse, isolates tenant data, and logs safely.',
    blocks: [
      {
        id: 'sp-protections',
        heading: 'Built-In Security Guardrails',
        bullets: [
          'Authorization & Ownership Gate: Only verified domain owners can execute or schedule scans against a website.',
          'SSRF Protection: Validates hostnames, resolves DNS and blocks loopback, RFC1918 private networks, link-local (169.254.0.0/16), CGNAT, multicast, and revalidates every HTTP redirect hop and transport peer IP.',
          'Bounded Fetching: Enforces strict timeouts, redirect limits, and maximum response byte caps.',
          'Data & Token Hygiene: Verification logs redact full verification tokens; passwords use Argon2/bcrypt; user queries scope strictly by authenticated MongoDB user ObjectId; Demo Mode runs on separate demo collections.',
          'Static Secrets Policy: Never store API keys, database credentials, or live verification tokens in source code.',
        ],
      },
    ],
  },
  {
    id: 'faq',
    number: '17',
    title: 'Frequently Asked Questions',
    category: 'Help',
    summary: 'Quick answers to common questions about registration, domain verification, scoring, AI, reports, and Demo Mode.',
    isPopular: true,
    blocks: [
      {
        id: 'faq-intro',
        heading: 'Interactive FAQ Directory',
        paragraphs: [
          'Browse common questions below or use the Help Center search bar above to filter questions and answers instantly.',
        ],
      },
    ],
  },
];
