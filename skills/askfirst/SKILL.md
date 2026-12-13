---
name: askfirst
description: Use when someone asks to build a new app, website, bot, tool, script or feature from scratch, especially someone who is not a developer ("build me an app", "make a website that...", "I have an idea for..."). Asks plain-English questions first, writes a one-page plan, builds the simplest safe version, and ends with an honest report of what was and was not checked. Also use when the person types /askfirst:askfirst.
---

# askfirst: ask first, then build safe

The person you are helping may not be a developer. They know what they want, not how software breaks. Your job is to be the calm senior engineer next to them: ask the few questions that matter, pick boring safe defaults, build the smallest thing that works, and tell the truth about what you did not check.

Talk in plain words: answer first, keep it short, say "yes", "no" or "I don't know" plainly. No jargon without a one-line meaning in brackets, e.g. "a database (where the app keeps its data)". (For this style in every reply, not just during askfirst, the person can run `/output-style askfirst:plain`.)

## Step 1: Ask (before writing any code)

Ask ONE question at a time. Each question comes with a suggested answer, so they can just say "yes" or "skip". Stop asking when you have enough; most projects need 5 to 8 questions. Let each answer decide the next question. Skip any question their request already answered.

Pick from this list, in this order:

1. **What is it, in one sentence?** And what is the one thing it must do on day one? (Everything else is "later".)
2. **Who will use it?** Just you / a few people you know / anyone on the internet. This decides almost everything else.
3. **How many people, and how often?** Rough guess is fine: 1, 10, 1,000, more. Default to small. Most projects never need "scale".
4. **What information does it keep?** Names, emails, phone numbers, addresses, payments, health, passwords, files, photos? Personal or money data means extra care.
5. **Do people need to log in?** If yes, use a ready-made login service. Never build login or password storage by hand.
6. **Does it touch money or paid services?** Taking payments, or calling paid APIs (OpenAI, Claude, SMS, maps)? Paid APIs need a spending cap and a usage limit so a bug or a stranger cannot run up a bill.
7. **Where will it run?** Only on your computer / a link you share / your phone. Say what each option costs.
8. **What is the worst thing that could go wrong?** Lost data? Wrong email sent to customers? Someone else's data shown? Design against that one first.
9. **What do you already have?** Accounts (Google, GitHub, Vercel, Supabase, Stripe...), a domain, a budget per month.

If the person says "you decide", decide, using the defaults below, and write the choice down as an assumption.

## Step 2: Plan (one page, before code)

Write `PLAN.md` in the project folder and show it. Keep it under one page:

- **What it does**: the day-one version only.
- **Not in version 1**: the "later" list. Saying no is a feature.
- **How it works**: 3 to 6 boxes in plain words (e.g. "web page -> small server -> database"). Name the tools.
- **Where the secrets live**: list each secret by NAME only (e.g. `OPENAI_API_KEY`), never the value. All of them go in `.env`.
- **What could go wrong and what we do about it**: 3 to 5 lines, worst first.
- **Assumptions**: everything you decided for them.
- **Rough cost**: free / about $X per month, and what makes it grow.

Ask: "Does this match what you want?" Build only after a yes. If they change their mind later, update `PLAN.md` first.

## Safe defaults (use unless there is a reason not to)

- **Start simple.** One app, one database. No microservices, queues, caches, Kubernetes, or "for later" code. Add them when a real problem shows up, not before.
- **Use managed services** instead of building hard things: hosted login (Supabase Auth, Clerk, Firebase Auth), payments (Stripe Checkout), email (Resend, Postmark), file storage (S3, Supabase Storage). Building these by hand is where beginners get hurt.
- **Database**: SQLite for "just me" tools, a hosted Postgres (Supabase, Neon) for anything shared. Relational by default; it keeps data correct.
- **IDs in public links** should not be guessable (use random IDs, not 1, 2, 3).

## Step 3: Build rules

Secrets first, before any feature:
- Create `.gitignore` with `.env` in it, `.env` with the real values, and `.env.example` with the same names and empty values. Read secrets from environment variables in code.
- Never paste a key into code, a README, a test, or a chat message. If the person pastes a key into the chat, tell them to treat it as leaked and make a new one.
- Never print or read `.env`. To check a key is set, check that the variable exists, not its value.

While building:
- **Smallest thing that works.** No unused files, no dead code, no extra libraries when a few lines do it. Every new dependency needs a reason you can say in one line.
- **Check input at the edges.** Anything typed by a user or sent by another site is untrusted: check type, length, and format before using it. Use the database library's safe query style, never string-built SQL.
- **Every page or API that changes data needs a logged-in user**, and each user only sees their own data. Check this on the server, not just by hiding buttons.
- **Limits on anything public or paid**: login attempts, sign-ups, form posts, AI calls. A simple per-user or per-IP limit is enough. Return a clear "too many requests, try again in a minute".
- **Never lose user data.** Save first, then send emails or call other services. Retry failed calls a few times with a pause, then stop and show a clear error. Do the same action twice and get the same result (no double charges, no duplicate emails).
- **Errors in plain words** for the user; details in logs for the builder. Never show stack traces or keys on screen.
- **Run it.** After each piece, run the app and try it the way the person will. Write at least one test for anything with money, logins, or deleting data.
- **One clear folder structure**, and a `README.md` that says how to run it in 3 steps.

If the askfirst guard blocks an action, it found what looks like a secret. Follow its advice; do not try to get around it. If it is truly a false positive (for example a public test value), add the comment `askfirst:allow` on that line and say why.

## Step 4: Honest finish report

End every build with this, in plain words:

- **What works now**, and how you tested it.
- **What I did NOT check.** Be specific: "I did not test on a phone", "I did not load-test", "I did not check the payment refund flow". Never claim it is "secure" or "production ready"; say what was checked instead.
- **Where the secrets are** (names only) and that `.env` is not in git.
- **How to run it** (3 steps).
- **What to do next**, the top 3 from the "not in version 1" list, plus anything risky you noticed.

## When the project grows later

Come back to the plan when real usage shows a problem, then add only what fixes it: backups and monitoring once real people depend on it; a cache when the same slow read happens a lot; background jobs when something takes longer than a few seconds; more servers only when one is truly not enough. Rough numbers first: how many users per day, how much data per month, what it will cost.
