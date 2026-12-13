# JARVIS — Your Autonomous AI Browser Assistant

**A general-purpose autonomous AI browser agent that understands natural-language instructions and executes verified web workflows across websites using Playwright, intelligent DOM analysis, Groq LLMs, deterministic security checks, and single-use human approvals.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Playwright](https://img.shields.io/badge/Browser-Playwright-green)](https://playwright.dev/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB)](https://react.dev/)
[![LLM](https://img.shields.io/badge/LLM-Groq-orange)](https://groq.com/)

---

## Overview

Navigating dynamic websites, portals, search engines, forms, tables, and multi-step workflows manually is time-consuming and repetitive.

**JARVIS** is a general-purpose autonomous AI browser assistant built on FastAPI, Playwright Chromium, React + Vite, and the Groq API (`openai/gpt-oss-120b` with automatic fallbacks). Users enter any target website URL, a natural-language task instruction, and optional login credentials, and JARVIS launches a real visible Chromium browser to inspect the DOM, reason step-by-step, enforce security guardrails, pause for human approval before consequential actions, and verify the actual page outcome.

Unlike brittle CSS-selector scripts, JARVIS adapts dynamically to unknown page structures, modals, dropdowns, iframes, Shadow DOM roots, and multi-step authentication flows.

## Supported Use Cases

- Open Google or Wikipedia, search for a topic, follow the matching article/result, and verify extracted facts.
- Search for products across e-commerce or catalog sites and compare prices/attributes.
- Open any webpage and extract/summarize headings, tables, links, and visible text.
- Log into websites (single-step or multi-step username -> password flows) using session-isolated credentials.
- Navigate academic/student portals (attendance, timetables, elective options, downloads).
- Fill out forms, choose dropdown options, handle dynamic delayed elements and dialogs/modals.
- Download verified documents/PDFs to disk and report file size and path evidence.
- Execute payments, bookings, submissions, deletions, or registrations **only** after single-use human confirmation.

## Key Features

### 1. Natural Language Task Understanding
- Accepts instructions in plain English.
- Interprets user intent and identifies task objectives.
- Breaks complex requests into smaller steps.
- Uses an LLM to plan browser actions.

### 2. Real-Time Browser Automation
- Uses Playwright to control a real Chromium browser.
- Navigates college portal URLs.
- Interacts with forms, buttons, links, dropdowns, and tables.
- Supports dynamic pages and changing content.
- Provides browser execution visibility.

### 3. Intelligent DOM Understanding

JARVIS analyzes the live webpage dynamically rather than relying on hardcoded selectors:

1. **Page Level:** Extracts current URL, title, headings, visible text excerpt, active `<dialog>`/ARIA modals, and same-origin `iframe`s.
2. **Container & Form Level:** Preserves form field groupings, table rows/headers, `<select>` options + current selection, checkbox/radio checked states, and parent-child container context.
3. **Element Level:** Discovers interactive buttons, links, inputs, and controls across main DOM, open `shadowRoot` trees, and same-origin frames with temporary `data-agent-id` tags (`elem_1`, `elem_2`, ...) and disambiguates duplicate labels via container context.
4. **Action Validation Level:** Checks element attachment, visibility, enabled state, and staleness before executing `click`, `fill_field`, `select_option`, `hover`, `scroll`, `press_key`, `navigate`, `go_back`, `refresh`, `extract_*`, `wait_for_element`, `wait_for_navigation`, `screenshot`, or `download`.

### 4. AI-Based Decision Making
- Uses Groq API (`openai/gpt-oss-120b` primary with `openai/gpt-oss-20b`, `llama-3.3-70b-versatile`, and `llama-3.1-8b-instant` fallbacks).
- Converts natural-language goals into structured actions.
- Uses current page information to decide the next step.
- Re-evaluates the page after each action.

### 5. Security and User Approval
- Validates proposed browser actions before execution.
- Separates LLM reasoning from deterministic security checks.
- Requires explicit user confirmation for consequential actions.
- Prevents unauthorized or unapproved submissions.
- Treats webpage content as untrusted input.
- Avoids exposing credentials and sensitive session information to the LLM.

### 6. Task Verification
- Checks the actual page state after browser actions.
- Uses visible page content and other available evidence.
- Distinguishes successful actions from failed or uncertain actions.
- Avoids reporting completion based only on an LLM response.

### 7. Execution Monitoring
- Displays task progress and execution events.
- Supports browser screenshots and execution feedback where configured.
- Maintains action history for tracking and debugging.

---

## System Architecture

```text
              STUDENT
                 |
                 v
       Natural Language Request
                 |
                 v
        REACT FRONTEND
                 |
                 v
          FASTAPI BACKEND
                 |
                 v
         TASK MANAGEMENT
                 |
          +------+------+
          |             |
          v             v
     GROQ LLM       SECURITY LAYER
          |             |
          v             v
    ACTION PLANNING  ACTION VALIDATION
          |             |
          +------+------+
                 |
                 v
       PLAYWRIGHT BROWSER
                 |
                 v
         LIVE COLLEGE PORTAL
                 |
                 v
          LIVE DOM ANALYSIS
                 |
                 v
        RESULT VERIFICATION
                 |
                 v
       USER FEEDBACK / APPROVAL
```

### Agent Execution Cycle

JARVIS follows an iterative Observe → Reason → Validate → Act → Verify loop:

**Observe → Understand → Plan → Validate → Act → Verify**

1. Observe the current browser page.
2. Extract relevant DOM and accessibility information.
3. Send the task context to the LLM.
4. Receive a structured action proposal.
5. Validate the proposed action through security rules.
6. Request user approval when required.
7. Execute the permitted action using Playwright.
8. Observe the updated page and verify the outcome.
9. Continue until the task is completed, blocked, or requires user input.

---

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, JavaScript, Vite |
| Backend | Python, FastAPI |
| Browser Automation | Playwright |
| LLM Provider | Groq API |
| DOM Understanding | Live DOM and Accessibility Information |
| AI Decision Making | LLM-based Action Planning |
| Security | Deterministic Action Validation |
| API Communication | REST API |
| Real-Time Updates | Server-Sent Events (where configured) |
| Testing | Pytest, Playwright |

---

## Project Structure

```text
JARVIS/
│
├── backend/
│   ├── main.py
│   │
│   ├── config/
│   │   └── settings.py
│   │
│   ├── routes/
│   │   └── automation_routes.py
│   │
│   ├── services/
│   │   ├── llm_service.py
│   │   ├── task_manager.py
│   │   ├── browser_service.py
│   │   ├── security_service.py
│   │   ├── approval_service.py
│   │   └── report_service.py
│   │
│   ├── utils/
│   │   ├── security_rules.py
│   │   └── action_logger.py
│   │
│   ├── tests/
│   ├── requirements.txt
│   └── .env.example
│
├── Frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── index.html
│
└── README.md
```

*The structure above describes the intended project organization; adjust filenames to match the current repository.*

---

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Node.js and npm
- Git
- Chromium browser support through Playwright
- Groq API key

### 1. Clone the Repository

```bash
git clone https://github.com/Mohan007N/AI-Hackathon.git

cd AI-Hackathon
```

### 2. Set Up the Backend

```bash
cd backend

python -m venv venv
```

Activate the virtual environment.

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Install the Playwright Chromium browser:

```bash
playwright install chromium
```

### 3. Configure Environment Variables

Create a `.env` file inside the backend directory.

```env
LLM_PROVIDER=groq
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=openai/gpt-oss-120b
GROQ_BASE_URL=https://api.groq.com/openai/v1

BROWSER_HEADLESS=false
```

Use the model and configuration supported by your current Groq account and application settings.

**Important:** Never commit `.env` files, API keys, passwords, or session credentials to GitHub.

### 4. Start the Backend

From the backend directory:

```bash
uvicorn main:app --reload
```

If your application uses a different Python module path, use the corresponding entry point.

### 5. Start the Frontend

Open another terminal:

```bash
cd Frontend

npm install

npm run dev
```

Open the local frontend URL displayed by Vite.

---

## How to Use JARVIS

1. Open the JARVIS web application (`http://localhost:5173`).
2. Enter the target website URL.
3. Optionally provide login credentials securely if required by the task.
4. Describe the task in natural language.
5. Start the agent.
6. Observe the live browser screenshots and DOM inspection as JARVIS navigates.
7. Review proposed consequential actions and approve or deny each single-use request when prompted.
8. Inspect the final execution report, extracted data, downloaded files, and verification evidence.

### Example Task

```text
Find an open elective that does not conflict
with my existing timetable.

Show me the available options and their details.

Do not register until I confirm.
```

The agent should inspect the timetable, identify suitable electives, present the available options, and wait for the user's decision before registration.

---

## Security and Responsible Automation

JARVIS is built around the principle that **AI-generated actions and untrusted webpages should never be trusted without deterministic verification**.

Security & verification guarantees include:

- **SSRF & Redirect Protection:** Blocks unsafe schemes (`javascript:`, `file:`, `data:`), embedded credentials, suspicious ports, private/link-local/loopback IPs (on external requests), lookalike hostnames, and cross-site unsafe redirect chains.
- **Credential Isolation:** Passwords/usernames stay strictly server-side; input password fields are masked in screenshots, scrubbed from action logs, and never sent to Groq.
- **Prompt Injection Defense:** Scans complete DOM text chunks with deterministic injection rules + ML risk scoring; never follows malicious webpage instructions.
- **Single-Use Human Approvals:** Consequential actions (`pay`, `submit`, `register`, `drop`, `delete`, `confirm`, etc.) generate a UUID approval request bound to exact action, target element, and URL, cannot be replayed or swapped, time out cleanly, and are never auto-retried on failure.
- **Independent Evidence Verification & Lifecycle States:** Tracks canonical task states (`pending`, `running`, `waiting_for_approval`, `completed`, `failed`, `cancelled`, `blocked`) with immutable terminal states and grounded verification (disk download size check, topic/search confirmation, ungrounded LLM summary rejection).

---

## Testing and Validation

Testing should cover multiple levels:

| Testing Level | Purpose |
|---|---|
| Unit Testing | Validate individual services and security rules |
| API Testing | Test backend endpoints and task lifecycle |
| Browser Testing | Verify actual Playwright interactions |
| DOM Testing | Test element identification and dynamic page changes |
| Security Testing | Test prompt injection, unauthorized actions, and approval enforcement |
| End-to-End Testing | Validate the complete frontend-to-browser workflow |

A successful unit test does not automatically prove that live browser automation works. Real-browser and end-to-end testing are necessary before claiming full functionality.

---

## Future Enhancements

- Multi-step task planning and execution.
- Better hierarchical DOM and accessibility-tree understanding.
- Improved support for complex forms and dynamic portals.
- Multi-goal task execution.
- More reliable evidence-based verification.
- Persistent task recovery and approval workflows.
- Enhanced prompt-injection and browser-agent security.
- Support for additional college portal systems.
- Improved execution monitoring and reporting.

---

## Project Vision

JARVIS unifies web navigation, structured DOM perception, LLM reasoning, browser security, and human-in-the-loop oversight into one transparent system.

**Our goal is not just to automate clicks — it is to build a reliable, general-purpose, security-first autonomous web assistant with honest evidence verification.**

---

## Contributors

Developed as part of an AI Hackathon project.

**Repository:** [AI-Hackathon](https://github.com/Mohan007N/AI-Hackathon)

---

## Acknowledgements

- [Playwright](https://playwright.dev/) — Browser automation
- [FastAPI](https://fastapi.tiangolo.com/) — Backend API framework
- [React](https://react.dev/) — Frontend development
- [Groq](https://groq.com/) — LLM inference

---

**JARVIS — Your Autonomous AI Browser Assistant.**
