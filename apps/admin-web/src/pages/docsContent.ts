// Content of the public setup guide (/docs), in English and Bangla. Commands are the same in both languages.
// Never put real credentials or keys here: the page is public. Use placeholders such as you@example.com.

export type L = { en: string; bn: string };
export type Code = { label: string; code: string };
export type Block =
  | { kind: "p"; text: L }
  | { kind: "steps"; items: L[] }
  | { kind: "list"; items: L[] }
  | { kind: "code"; tabs: Code[]; caption?: L }
  | { kind: "table"; head: L[]; rows: (L | string)[][] }
  | { kind: "note"; text: L; tone?: "warn" | "info" };
export type Section = { id: string; title: L; blocks: Block[] };

const REPO = "https://github.com/bappyBDN/Agent_Harness.git";
const t = (en: string, bn: string): L => ({ en, bn });
const p = (en: string, bn: string): Block => ({ kind: "p", text: t(en, bn) });
const note = (en: string, bn: string, tone: "warn" | "info" = "info"): Block => ({ kind: "note", text: t(en, bn), tone });
const sh = (code: string, caption?: L): Block => ({ kind: "code", tabs: [{ label: "Terminal", code }], caption });
const both = (ps: string, bash: string, caption?: L): Block => ({
  kind: "code", caption, tabs: [{ label: "Windows PowerShell", code: ps }, { label: "macOS / Linux (bash)", code: bash }],
});

export const SECTIONS: Section[] = [
  {
    id: "overview",
    title: t("What the harness is", "হারনেস কী"),
    blocks: [
      p("UESH (Universal Engineering & Security Harness) holds the security and engineering rules that coding agents such as Claude Code, Codex and Cursor must follow in your projects. People write and approve the rules in this admin panel. The panel publishes them as a signed release, and every project checks that signature before its agents and scanners use the rules.",
        "UESH (Universal Engineering & Security Harness) হলো সেই নিয়মের ভান্ডার, যেগুলো Claude Code, Codex, Cursor-এর মতো কোডিং এজেন্টকে আপনার প্রজেক্টে মেনে চলতে হয়। মানুষ এই অ্যাডমিন প্যানেলে নিয়ম লেখে ও অনুমোদন (approve) করে। প্যানেল সেগুলো একটি সাইন করা (signed) রিলিজ হিসেবে প্রকাশ করে, আর প্রতিটি প্রজেক্ট সেই সিগনেচার যাচাই করার পরই এজেন্ট ও স্ক্যানার নিয়মগুলো ব্যবহার করে।"),
      { kind: "steps", items: [
        t("Write rules, guides, packs and agents in the admin panel.", "অ্যাডমিন প্যানেলে নিয়ম (rule), গাইড, প্যাক ও এজেন্ট লিখুন।"),
        t("Review: a second person approves every change. Curated UESH content can be approved by the owner at install.", "রিভিউ: প্রতিটি পরিবর্তন আরেকজন অনুমোদন করেন। UESH-এর তৈরি করা কনটেন্ট ইনস্টলের সময় owner অনুমোদন করতে পারেন।"),
        t("Publish: the worker signs the release with the private key and stores it in a git policy registry.", "পাবলিশ: worker প্রাইভেট কী দিয়ে রিলিজ সাইন করে এবং একটি git policy registry-তে রাখে।"),
        t("In each project, `harness setup` downloads the release, verifies the signature and writes the agent files (CLAUDE.md, AGENTS.md, the Claude Code skill).", "প্রতিটি প্রজেক্টে `harness setup` রিলিজ ডাউনলোড করে, সিগনেচার যাচাই করে, এবং এজেন্ট ফাইল (CLAUDE.md, AGENTS.md, Claude Code skill) লিখে দেয়।"),
        t("Agents follow the rules while coding; `harness check` runs the scanners and reports a gate: PASS, WARN, INCOMPLETE or BLOCKED.", "কোড লেখার সময় এজেন্ট নিয়ম মেনে চলে; `harness check` স্ক্যানার চালিয়ে একটি গেট রিপোর্ট দেয়: PASS, WARN, INCOMPLETE বা BLOCKED।"),
      ] },
      { kind: "table", head: [t("Part", "অংশ"), t("What it does", "কাজ")], rows: [
        ["Admin panel", t("Web interface at http://localhost:8080 for rules, reviews and releases.", "http://localhost:8080-এ ওয়েব ইন্টারফেস: নিয়ম, রিভিউ ও রিলিজ।")],
        ["API + worker", t("FastAPI service; the worker signs and publishes approved releases.", "FastAPI সার্ভিস; worker অনুমোদিত রিলিজ সাইন ও পাবলিশ করে।")],
        ["PostgreSQL", t("Stores rules, versions, approvals and the audit log.", "নিয়ম, ভার্সন, অনুমোদন ও অডিট লগ সংরক্ষণ করে।")],
        ["Policy registry", t("A git repository with the signed releases that projects download.", "সাইন করা রিলিজসহ একটি git রিপোজিটরি, যেখান থেকে প্রজেক্ট ডাউনলোড করে।")],
        ["harness CLI", t("Runs in your project: setup, plan, check. Works offline and never uploads your code.", "আপনার প্রজেক্টে চলে: setup, plan, check। অফলাইনে কাজ করে, আপনার কোড কোথাও পাঠায় না।")],
      ] },
    ],
  },
  {
    id: "choose",
    title: t("Which setup do you need?", "আপনার কোন সেটআপ দরকার?"),
    blocks: [
      { kind: "table", head: [t("You want to", "আপনি চান"), t("Do this", "যা করবেন")], rows: [
        [t("Use the rules in your project; someone already runs a panel", "নিজের প্রজেক্টে নিয়ম ব্যবহার করতে; প্যানেল অন্য কেউ চালাচ্ছেন"), t("Install only the CLI: section 5", "শুধু CLI ইনস্টল করুন: সেকশন ৫")],
        [t("Run your own panel on your computer (recommended)", "নিজের কম্পিউটারে প্যানেল চালাতে (প্রস্তাবিত)"), t("Docker: section 3", "Docker: সেকশন ৩")],
        [t("Run the panel without Docker", "Docker ছাড়া প্যানেল চালাতে"), t("Python venv: section 4", "Python venv: সেকশন ৪")],
        [t("Share rules with a team or over the web", "টিমের সাথে বা ওয়েবে নিয়ম শেয়ার করতে"), t("Section 7", "সেকশন ৭")],
      ] },
    ],
  },
  {
    id: "docker",
    title: t("Run the panel with Docker", "Docker দিয়ে প্যানেল চালান"),
    blocks: [
      p("You need Git and Docker Desktop (Windows, macOS) or Docker Engine with Compose v2 (Linux). Docker starts five services: PostgreSQL, a one-time setup job, the API, the publish worker and nginx.",
        "লাগবে Git এবং Docker Desktop (Windows, macOS) অথবা Compose v2-সহ Docker Engine (Linux)। Docker পাঁচটি সার্ভিস চালু করে: PostgreSQL, একবারের setup job, API, publish worker এবং nginx।"),
      sh(`git clone ${REPO}\ncd Agent_Harness`, t("1. Get the code", "১. কোড নামান")),
      both(
        `@'\nPOSTGRES_PASSWORD=ChangeMeLettersAndDigits123\nUESH_BOOTSTRAP_OWNER_EMAIL=you@example.com\nUESH_BOOTSTRAP_PASSWORD='choose-a-strong-password'\nUESH_APPROVE_CURATED=true\n'@ | Set-Content -Encoding ascii .env`,
        `cat > .env <<'EOF'\nPOSTGRES_PASSWORD=ChangeMeLettersAndDigits123\nUESH_BOOTSTRAP_OWNER_EMAIL=you@example.com\nUESH_BOOTSTRAP_PASSWORD='choose-a-strong-password'\nUESH_APPROVE_CURATED=true\nEOF`,
        t("2. Create the .env file with your own values (it is git-ignored; never commit it)", "২. নিজের মান দিয়ে .env ফাইল তৈরি করুন (এটি git-ignored; কখনো commit করবেন না)")),
      { kind: "table", head: [t("Variable", "ভ্যারিয়েবল"), t("Meaning", "অর্থ")], rows: [
        ["POSTGRES_PASSWORD", t("Database password. Letters and digits only.", "ডাটাবেস পাসওয়ার্ড। শুধু অক্ষর ও সংখ্যা।")],
        ["UESH_BOOTSTRAP_OWNER_EMAIL", t("Your super admin (owner) email, created on the first start.", "আপনার সুপার অ্যাডমিন (owner) ইমেইল, প্রথমবার চালুর সময় তৈরি হয়।")],
        ["UESH_BOOTSTRAP_PASSWORD", t("Owner password: at least 12 characters, not containing the part of the email before @. Keep the single quotes if it has #, $ or spaces. You can delete this line after the first start.", "Owner পাসওয়ার্ড: কমপক্ষে ১২ অক্ষর, ইমেইলের @-এর আগের অংশ থাকবে না। #, $ বা স্পেস থাকলে single quote রাখুন। প্রথমবার চালুর পর লাইনটি মুছে দিতে পারেন।")],
        ["UESH_APPROVE_CURATED", t("true: the owner approves the bundled UESH rules, guides, packs and agents and the first signed release is published automatically (recorded in the audit log). false: review each item yourself.", "true: বান্ডেল করা UESH নিয়ম, গাইড, প্যাক ও এজেন্ট owner-এর নামে অনুমোদিত হয় এবং প্রথম সাইন করা রিলিজ স্বয়ংক্রিয়ভাবে পাবলিশ হয় (অডিট লগে লেখা থাকে)। false: প্রতিটি নিজে রিভিউ করুন।")],
        ["UESH_WEB_PORT", t("Optional. Panel port on 127.0.0.1 (default 8080).", "ঐচ্ছিক। 127.0.0.1-এ প্যানেলের পোর্ট (ডিফল্ট 8080)।")],
      ] },
      sh("docker compose up -d --build\ndocker compose logs setup", t("3. Start, then read the setup log", "৩. চালু করুন, তারপর setup লগ দেখুন")),
      p("Open http://localhost:8080 and sign in with the owner email and password. The setup log should end with the approved counts and a release key such as r2026.12.24-1.",
        "http://localhost:8080 খুলে owner ইমেইল ও পাসওয়ার্ড দিয়ে সাইন ইন করুন। setup লগের শেষে অনুমোদিত সংখ্যা ও r2026.12.24-1-এর মতো একটি রিলিজ কী দেখাবে।"),
      sh("docker compose ps                  # what is running\ndocker compose logs -f api         # follow the API log\ngit pull; docker compose up -d --build   # update to the latest version\ndocker compose down                # stop (data kept)\ndocker compose down -v             # stop and DELETE the database and signing key",
        t("Everyday commands", "প্রতিদিনের কমান্ড")),
      note("`docker compose down -v` deletes the database and the release signing key. Projects pinned to the old key will then refuse new releases. Back up the uesh-var volume first.",
        "`docker compose down -v` ডাটাবেস ও রিলিজ সাইনিং কী মুছে দেয়। তখন পুরোনো কী-তে পিন করা প্রজেক্ট নতুন রিলিজ গ্রহণ করবে না। আগে uesh-var ভলিউমের ব্যাকআপ নিন।", "warn"),
    ],
  },
  {
    id: "venv",
    title: t("Run the panel with a Python venv (no Docker)", "Python venv দিয়ে প্যানেল চালান (Docker ছাড়া)"),
    blocks: [
      p("You need Python 3.12 or newer, Node.js 20 or newer and Git. The database is SQLite in var/ unless you set UESH_DATABASE_URL to PostgreSQL. The API runs the publish worker inside the same process.",
        "লাগবে Python 3.12 বা নতুন, Node.js 20 বা নতুন এবং Git। UESH_DATABASE_URL-এ PostgreSQL না দিলে ডাটাবেস হবে var/ ফোল্ডারে SQLite। API একই প্রসেসের ভেতরে publish worker চালায়।"),
      both(
        `git clone ${REPO}\ncd Agent_Harness\npy -m venv .venv\n.venv\\Scripts\\pip install -r requirements.lock\n.venv\\Scripts\\pip install -e .`,
        `git clone ${REPO}\ncd Agent_Harness\npython3 -m venv .venv\n.venv/bin/pip install -r requirements.lock\n.venv/bin/pip install -e .`,
        t("1. Install", "১. ইনস্টল")),
      both(
        `$env:UESH_COOKIE_SECURE = "false"\n$env:UESH_BOOTSTRAP_OWNER_EMAIL = "you@example.com"\n$env:UESH_BOOTSTRAP_PASSWORD = "choose-a-strong-password"\n$env:UESH_APPROVE_CURATED = "true"\n# optional PostgreSQL instead of SQLite:\n# $env:UESH_DATABASE_URL = "postgresql+psycopg://USER:PASSWORD@localhost:5432/uesh"\n.venv\\Scripts\\uesh-admin bootstrap --seed`,
        `export UESH_COOKIE_SECURE=false\nexport UESH_BOOTSTRAP_OWNER_EMAIL=you@example.com\nexport UESH_BOOTSTRAP_PASSWORD='choose-a-strong-password'\nexport UESH_APPROVE_CURATED=true\n# optional PostgreSQL instead of SQLite:\n# export UESH_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@localhost:5432/uesh\n.venv/bin/uesh-admin bootstrap --seed`,
        t("2. Create the database, signing key, owner and curated content (same terminal)", "২. ডাটাবেস, সাইনিং কী, owner ও কিউরেটেড কনটেন্ট তৈরি করুন (একই টার্মিনালে)")),
      both(
        `.venv\\Scripts\\python -m uvicorn uesh_api.main:app_factory --factory --port 8000`,
        `.venv/bin/python -m uvicorn uesh_api.main:app_factory --factory --port 8000`,
        t("3. Start the API (keep this terminal open; it also publishes the first release)", "৩. API চালু করুন (এই টার্মিনাল খোলা রাখুন; এটি প্রথম রিলিজও পাবলিশ করে)")),
      sh("cd apps/admin-web\nnpm ci --ignore-scripts\nnpm run dev", t("4. Start the panel in a second terminal, then open http://localhost:5173", "৪. দ্বিতীয় টার্মিনালে প্যানেল চালু করুন, তারপর http://localhost:5173 খুলুন")),
      note("UESH_COOKIE_SECURE=false is only for plain-http development on your own computer. Production refuses it.",
        "UESH_COOKIE_SECURE=false শুধু নিজের কম্পিউটারে http ডেভেলপমেন্টের জন্য। প্রোডাকশনে এটি গ্রহণ করা হয় না।", "warn"),
    ],
  },
  {
    id: "project",
    title: t("Use the harness in your project", "আপনার প্রজেক্টে হারনেস ব্যবহার করুন"),
    blocks: [
      both(
        `py -m pip install "uesh @ git+${REPO}@main"\nharness --help`,
        `python3 -m pip install "uesh @ git+${REPO}@main"\nharness --help`,
        t("1. Install the CLI (pin a commit instead of main for a fixed version)", "১. CLI ইনস্টল করুন (নির্দিষ্ট ভার্সনের জন্য main-এর বদলে একটি commit দিন)")),
      p("If Windows says `harness` is not recognized, the Python Scripts folder is not on PATH. Print the folder, add it for this terminal, or run the CLI through Python:",
        "Windows যদি বলে `harness` চেনা যাচ্ছে না, তাহলে Python-এর Scripts ফোল্ডার PATH-এ নেই। ফোল্ডারটি দেখুন, এই টার্মিনালে যোগ করুন, অথবা Python দিয়ে CLI চালান:"),
      sh(`py -c "import sysconfig; print(sysconfig.get_path('scripts'))"\n$env:Path += ";" + (py -c "import sysconfig; print(sysconfig.get_path('scripts'))")\npy -m uesh_cli.main --help        # works without PATH`,
        t("Windows PowerShell: fix 'harness is not recognized'", "Windows PowerShell: 'harness is not recognized' ঠিক করা")),
      p("To add the folder permanently, open Windows Settings > System > About > Advanced system settings > Environment Variables and add it to Path for your user.",
        "স্থায়ীভাবে যোগ করতে Windows Settings > System > About > Advanced system settings > Environment Variables খুলে আপনার user-এর Path-এ ফোল্ডারটি যোগ করুন।"),
      sh("docker compose cp api:/app/var/policy-registry/. C:/uesh-policy-registry",
        t("2. With the Docker panel: copy the published releases out (run in the Agent_Harness folder, again after every release)", "২. Docker প্যানেল হলে: পাবলিশ করা রিলিজ বাইরে কপি করুন (Agent_Harness ফোল্ডারে চালান, প্রতিটি রিলিজের পর আবার)")),
      p("3. Get the release public key: sign in, open Releases, and copy the command under Connect a project. It already contains the key. You can also print the key:",
        "৩. রিলিজ public key নিন: সাইন ইন করে Releases খুলুন, Connect a project-এর নিচের কমান্ড কপি করুন। এতে কী আগেই বসানো থাকে। চাইলে কী প্রিন্টও করতে পারেন:"),
      sh("docker compose exec api uesh-admin public-key"),
      both(
        `cd D:\\MyProject\nharness setup --source C:/uesh-policy-registry --trusted-key PASTE_PUBLIC_KEY_HERE`,
        `cd ~/my-project\nharness setup --source ~/uesh-policy-registry --trusted-key PASTE_PUBLIC_KEY_HERE`,
        t("4. Connect the project (one command). Replace the whole placeholder; do not type < > characters.", "৪. প্রজেক্ট কানেক্ট করুন (এক কমান্ড)। পুরো placeholder বদলে দিন; < > চিহ্ন টাইপ করবেন না।")),
      p("Setup initialises git if needed, creates harness.yaml and harness.lock, verifies the signed release, enables every agent and pack, and writes CLAUDE.md, AGENTS.md and .claude/skills/uesh-policy/SKILL.md. The next project needs only `harness setup`, because the source and key are remembered.",
        "Setup দরকার হলে git চালু করে, harness.yaml ও harness.lock বানায়, সাইন করা রিলিজ যাচাই করে, সব এজেন্ট ও প্যাক চালু করে, এবং CLAUDE.md, AGENTS.md ও .claude/skills/uesh-policy/SKILL.md লিখে দেয়। পরের প্রজেক্টে শুধু `harness setup` লাগবে, কারণ source ও key মনে রাখা হয়।"),
      { kind: "table", head: [t("5. Fill these facts in harness.yaml", "৫. harness.yaml-এ এই তথ্যগুলো দিন"), t("Example", "উদাহরণ")], rows: [
        ["project.type", t("api, web, cli, library", "api, web, cli, library")],
        ["project.exposes_api / has_auth", t("true if the app serves HTTP / has logins", "অ্যাপ HTTP সার্ভ করলে / লগইন থাকলে true")],
        ["project.handles_pii / has_payments", t("true if it stores personal data / takes payments", "ব্যক্তিগত তথ্য রাখলে / পেমেন্ট নিলে true")],
        ["project.multi_tenant", t("true if several customers share one database", "একাধিক গ্রাহক একই ডাটাবেস শেয়ার করলে true")],
        ["project.risk_level", t("low, medium, high or critical", "low, medium, high বা critical")],
      ] },
      note("Unknown facts make mandatory rules apply, to be safe. Filling them in removes rules that do not fit your project.",
        "অজানা তথ্য থাকলে নিরাপত্তার জন্য বাধ্যতামূলক নিয়মগুলো প্রযোজ্য হয়। তথ্যগুলো দিলে যে নিয়ম আপনার প্রজেক্টে খাটে না সেগুলো বাদ পড়ে।"),
      sh(`harness plan --task "Add a checkout endpoint"   # rules for this change, before coding\nharness check                                  # scan your changes, print the gate\nharness check --all                            # scan every tracked file\nharness status                                 # pinned release and adapters\nharness doctor                                 # what is missing (scanners, git)\nharness setup --update                         # move to the newest release`,
        t("6. Daily use", "৬. প্রতিদিনের ব্যবহার")),
      { kind: "table", head: [t("Gate", "গেট"), t("Meaning", "অর্থ")], rows: [
        ["PASS", t("Every applicable check ran and passed.", "প্রযোজ্য সব চেক চলেছে এবং পাস করেছে।")],
        ["WARN", t("Only warnings were found.", "শুধু সতর্কতা পাওয়া গেছে।")],
        ["INCOMPLETE (exit 3)", t("A check did not run or needs a human review. Never read this as passed.", "কোনো চেক চলেনি বা মানুষের রিভিউ দরকার। এটিকে কখনো পাস ভাববেন না।")],
        ["BLOCKED (exit 2)", t("A blocking or high-severity rule has an open finding. Fix it before merging.", "ব্লকিং বা উচ্চ-ঝুঁকির নিয়মে সমস্যা আছে। merge-এর আগে ঠিক করুন।")],
      ] },
      sh("pip install semgrep==1.190.0 bandit==1.9.4 pip-audit==2.10.1\n# gitleaks 8.30.0: download from github.com/gitleaks/gitleaks/releases, check its SHA-256, put it on PATH\n# npm audit needs Node.js 18+ (npm 7+)",
        t("Install the pinned scanners (until then their checks show NOT_RUN)", "পিন করা স্ক্যানার ইনস্টল করুন (তার আগে এদের চেক NOT_RUN দেখাবে)")),
      note("Dependency audits (SEC-DEP-001) run pip-audit on pinned requirements files and npm audit on package-lock.json. They need internet access: offline they show CHECK_ERROR, never PASS.",
        "ডিপেন্ডেন্সি অডিট (SEC-DEP-001) পিন করা requirements ফাইলে pip-audit এবং package-lock.json-এ npm audit চালায়। এগুলোর ইন্টারনেট দরকার: অফলাইনে CHECK_ERROR দেখায়, কখনো PASS নয়।"),
      note("`harness check --all` also scans the git history for secrets (SEC-SECRET-002), flags committable .env files, private keys, database dumps and spreadsheets, checks that .gitignore covers them (SEC-REPO-001/002), and flags database ports published in docker compose files (SEC-NET-001). Rules that depend on your app (function-level authorisation, segregation of duties, locking approved records) count as verified only after you declare tests for them under test_suites in harness.yaml; until then they show UNVERIFIED, never PASS.",
        "`harness check --all` গিট হিস্টরিতেও গোপন তথ্য খোঁজে (SEC-SECRET-002), commit হতে পারে এমন .env ফাইল, প্রাইভেট কী, ডাটাবেস ডাম্প ও স্প্রেডশিট ধরে, .gitignore এগুলো বাদ দেয় কি না যাচাই করে (SEC-REPO-001/002), এবং docker compose ফাইলে খোলা ডাটাবেস পোর্ট ধরে (SEC-NET-001)। যে নিয়মগুলো আপনার অ্যাপের ওপর নির্ভর করে (ফাংশন-লেভেল অনুমোদন, দায়িত্ব বিভাজন, অনুমোদিত রেকর্ড লক করা), সেগুলো তখনই যাচাইকৃত গণ্য হয় যখন harness.yaml-এর test_suites-এ এদের টেস্ট ঘোষণা করেন; তার আগে UNVERIFIED দেখায়, কখনো PASS নয়।"),
      sh(`harness review --run claude --network allow --max-cost-usd 0.20   # advisory AI review of your changes\nharness check --ai-review claude --network allow                  # gate first, then an advisory review`,
        t("7. Optional advisory AI review", "৭. ঐচ্ছিক পরামর্শমূলক AI রিভিউ")),
      note("An AI review is advice for a person, never part of the gate: it cannot change PASS/BLOCKED or the exit code. It runs only under hard limits on size, time and cost, is refused if the packet may contain a secret, and sending code to a hosted model also needs agent.remote_model_allowed: true in harness.yaml.",
        "AI রিভিউ শুধু মানুষের জন্য পরামর্শ, গেটের অংশ নয়: এটি PASS/BLOCKED বা exit code বদলাতে পারে না। এটি আকার, সময় ও খরচের কঠোর সীমার মধ্যে চলে, প্যাকেটে কোনো গোপন তথ্য থাকতে পারলে চলে না, এবং হোস্টেড মডেলে কোড পাঠাতে harness.yaml-এ agent.remote_model_allowed: true-ও লাগবে।"),
    ],
  },
  {
    id: "keys",
    title: t("Keys, accounts and where to find them", "কী, অ্যাকাউন্ট এবং কোথায় পাবেন"),
    blocks: [
      p("The harness needs no cloud API key. These are the secrets and identifiers it does use:",
        "হারনেসের কোনো ক্লাউড API key লাগে না। এগুলোই এর গোপন তথ্য ও পরিচয়-চিহ্ন:"),
      { kind: "table", head: [t("Item", "বিষয়"), t("Where it is", "কোথায় থাকে"), t("Share it?", "শেয়ার করবেন?")], rows: [
        [t("Owner (super admin) login", "Owner (সুপার অ্যাডমিন) লগইন"), t("Set at install from .env; stored only as a hash in the database.", "ইনস্টলের সময় .env থেকে সেট হয়; ডাটাবেসে শুধু hash হিসেবে থাকে।"), t("Never", "কখনো না")],
        [t("Release signing private key", "রিলিজ সাইনিং প্রাইভেট কী"), t("var/keys/release_signing.pem in the uesh-var Docker volume (or var/ in a venv). Back it up.", "uesh-var Docker ভলিউমে var/keys/release_signing.pem (venv-এ var/)। ব্যাকআপ রাখুন।"), t("Never; anyone holding it can sign releases", "কখনো না; এটি যার কাছে থাকবে সে রিলিজ সাইন করতে পারবে")],
        [t("Release public key and fingerprint", "রিলিজ public key ও fingerprint"), t("Releases > Connect a project, or `uesh-admin public-key`.", "Releases > Connect a project, অথবা `uesh-admin public-key`।"), t("Yes: every project pins it", "হ্যাঁ: প্রতিটি প্রজেক্ট এটি পিন করে")],
        [t("Registry source", "Registry source"), t("A local folder or an https git URL; shown in Connect a project.", "একটি লোকাল ফোল্ডার বা https git URL; Connect a project-এ দেখায়।"), t("Yes, with your team", "হ্যাঁ, টিমের সাথে")],
        [t("Remembered connection", "মনে রাখা কানেকশন"), t("%APPDATA%\\uesh\\connection.yaml (Windows), ~/.config/uesh/connection.yaml (others).", "%APPDATA%\\uesh\\connection.yaml (Windows), ~/.config/uesh/connection.yaml (অন্যান্য)।"), t("No need", "দরকার নেই")],
        [t("Database password", "ডাটাবেস পাসওয়ার্ড"), t("POSTGRES_PASSWORD in .env, or inside UESH_DATABASE_URL.", ".env-এ POSTGRES_PASSWORD, অথবা UESH_DATABASE_URL-এর ভেতরে।"), t("Never; never commit .env", "কখনো না; .env কখনো commit করবেন না")],
      ] },
      sh(`# make one owner and disable every other account (asks for the new password)
docker compose exec api uesh-admin set-superadmin --email you@example.com
# approve newly shipped curated content and publish a signed release
docker compose exec api uesh-admin approve-curated --reviewer-email you@example.com
# print the public key that projects pin
docker compose exec api uesh-admin public-key
# check the audit log hash chain
docker compose exec api uesh-admin verify-audit`,
        t("Admin commands (with a venv, run uesh-admin from .venv instead)", "অ্যাডমিন কমান্ড (venv হলে .venv থেকে uesh-admin চালান)")),
      note("Two-person rule: nobody can approve their own rule change or their own release candidate. If you are the only admin, create a second account under Users and roles (security reviewer or release manager) before you edit rules yourself.",
        "দুই-ব্যক্তির নিয়ম: কেউ নিজের লেখা নিয়ম বা নিজের তৈরি রিলিজ candidate অনুমোদন করতে পারে না। আপনি একমাত্র অ্যাডমিন হলে নিজে নিয়ম এডিট করার আগে Users and roles-এ দ্বিতীয় একটি অ্যাকাউন্ট (security reviewer বা release manager) তৈরি করুন।"),
    ],
  },
  {
    id: "web",
    title: t("Team and web-based setup", "টিম ও ওয়েব-ভিত্তিক সেটআপ"),
    blocks: [
      { kind: "steps", items: [
        t("Run the Docker stack on a server and put HTTPS in front of nginx. The Docker stack runs with UESH_ENVIRONMENT=prod by default; production refuses insecure cookies, SQLite and self-approval.", "একটি সার্ভারে Docker স্ট্যাক চালান এবং nginx-এর সামনে HTTPS দিন। Docker স্ট্যাক ডিফল্টভাবে UESH_ENVIRONMENT=prod-এ চলে; প্রোডাকশনে অনিরাপদ কুকি, SQLite ও নিজে-অনুমোদন বন্ধ থাকে।"),
        t("Optional managed PostgreSQL (for example Neon): set UESH_COMPOSE_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST/DB?sslmode=require.", "ঐচ্ছিক managed PostgreSQL (যেমন Neon): UESH_COMPOSE_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST/DB?sslmode=require দিন।"),
        t("Create an empty private git repository for releases and set UESH_REGISTRY_REMOTE to its URL. The worker pushes every signed release there. Give the worker push access on the server, never in a project file.", "রিলিজের জন্য একটি খালি private git রিপোজিটরি তৈরি করে UESH_REGISTRY_REMOTE-এ তার URL দিন। worker প্রতিটি সাইন করা রিলিজ সেখানে push করবে। push-এর অনুমতি সার্ভারে দিন, কোনো প্রজেক্ট ফাইলে নয়।"),
        t("Developers then connect with the https URL instead of a folder:", "এরপর ডেভেলপাররা ফোল্ডারের বদলে https URL দিয়ে কানেক্ট করবেন:"),
      ] },
      sh("harness setup --source https://github.com/your-org/uesh-policy-registry.git --trusted-key PASTE_PUBLIC_KEY_HERE"),
      note("Hosting on Render: create a Web Service with Language Docker and Dockerfile Path ./docker/render.Dockerfile (or use render.yaml as a Blueprint). No disk is needed: create the signing key with `uesh-admin new-signing-key-for-env --out var/render-signing-key.txt` and paste the file content as the secret UESH_SIGNING_KEY; the registry is rebuilt from the database on every start. Full settings: docs/deploy-render.md. Try the same image locally first:",
        "Render-এ হোস্ট করা: Language Docker এবং Dockerfile Path ./docker/render.Dockerfile দিয়ে একটি Web Service তৈরি করুন (অথবা render.yaml Blueprint ব্যবহার করুন)। ডিস্ক লাগবে না: `uesh-admin new-signing-key-for-env --out var/render-signing-key.txt` দিয়ে সাইনিং কী তৈরি করে ফাইলের লেখাটি secret UESH_SIGNING_KEY-এ পেস্ট করুন; প্রতিবার চালু হওয়ার সময় রেজিস্ট্রি ডাটাবেস থেকে আবার তৈরি হয়। সম্পূর্ণ সেটিং: docs/deploy-render.md। আগে একই ইমেজ লোকালি চালিয়ে দেখুন:"),
      sh("docker compose --env-file var/compose.env --profile single up --build single"),
      note("Add team members under Users and roles: rule authors write, security reviewers approve, release managers publish. Every action is in the audit log.",
        "Users and roles-এ টিম সদস্য যোগ করুন: rule author লেখেন, security reviewer অনুমোদন করেন, release manager পাবলিশ করেন। প্রতিটি কাজ অডিট লগে থাকে।"),
    ],
  },
  {
    id: "troubleshooting",
    title: t("Troubleshooting", "সমস্যা ও সমাধান"),
    blocks: [
      { kind: "table", head: [t("Problem", "সমস্যা"), t("Fix", "সমাধান")], rows: [
        [t("`harness` is not recognized", "`harness` is not recognized"), t("Add the Python Scripts folder to PATH, or use `py -m uesh_cli.main` (section 5).", "Python Scripts ফোল্ডার PATH-এ যোগ করুন, অথবা `py -m uesh_cli.main` ব্যবহার করুন (সেকশন ৫)।")],
        [t("PowerShell: The '<' operator is reserved", "PowerShell: The '<' operator is reserved"), t("You typed a placeholder such as <registry>. Replace it, including the < >, with a real folder or key.", "আপনি <registry>-এর মতো placeholder টাইপ করেছেন। < > সহ পুরোটা আসল ফোল্ডার বা কী দিয়ে বদলান।")],
        [t("policy source ... is not a git repository", "policy source ... is not a git repository"), t("Copy the registry out of Docker again (section 5, step 2), then rerun setup.", "Docker থেকে registry আবার কপি করুন (সেকশন ৫, ধাপ ২), তারপর setup আবার চালান।")],
        [t("Python was not found", "Python was not found"), t("Install Python 3.12+ from python.org and use the `py` command on Windows.", "python.org থেকে Python 3.12+ ইনস্টল করুন এবং Windows-এ `py` কমান্ড ব্যবহার করুন।")],
        [t("Checks show NOT_RUN", "চেক NOT_RUN দেখায়"), t("Install semgrep, bandit and gitleaks (section 5). NOT_RUN is never counted as passed.", "semgrep, bandit ও gitleaks ইনস্টল করুন (সেকশন ৫)। NOT_RUN কখনো পাস হিসেবে গণ্য হয় না।")],
        [t("A new release does not reach the project", "নতুন রিলিজ প্রজেক্টে আসছে না"), t("Copy the registry again after publishing, then run `harness setup --update`.", "পাবলিশের পর registry আবার কপি করুন, তারপর `harness setup --update` চালান।")],
        [t("Sign-in does nothing on a LAN or server address", "LAN বা সার্ভার ঠিকানায় সাইন ইন কাজ করে না"), t("Session cookies need HTTPS outside localhost. Put HTTPS in front of nginx.", "localhost-এর বাইরে সেশন কুকির জন্য HTTPS লাগে। nginx-এর সামনে HTTPS দিন।")],
        [t("Forgot the owner password", "Owner পাসওয়ার্ড ভুলে গেছেন"), t("Run `docker compose exec api uesh-admin set-superadmin --email you@example.com --keep-others` and enter a new password.", "`docker compose exec api uesh-admin set-superadmin --email you@example.com --keep-others` চালিয়ে নতুন পাসওয়ার্ড দিন।")],
      ] },
    ],
  },
];
