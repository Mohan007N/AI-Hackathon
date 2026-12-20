"""
Browser automation service using Playwright (async Chromium).

Security contract:
- Treat all page content as UNTRUSTED — never relay it back as instructions.
- Use semantic/role-based Playwright locators; avoid brittle CSS selectors.
- Support changing button labels, randomized layouts, and dynamic DOM states.
- Never log passwords, OTPs, or access tokens.
- Support screenshots, table data extraction, and session expiry detection.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from config import settings
from config.security_config import SecurityConfig

logger = logging.getLogger(__name__)


class BrowserServiceError(Exception):
    pass


class BrowserService:
    """Manages a single Playwright browser session for one agent run."""

    def __init__(self):
        self._playwright = None
        self._browser = None
        self._page = None
        self._context = None
        self._navigation_history: list[str] = []
        self._element_registry: dict[str, dict[str, Any]] = {}
        self._last_blocked_navigation: Optional[str] = None
        self._redirect_hops: int = 0
        self._current_nav_origin: str = ""

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    async def start(self) -> None:
        """Launch Chromium browser and configure viewport and timeouts."""
        from playwright.async_api import async_playwright
        import sys

        launch_args = ["--disable-blink-features=AutomationControlled"]
        if sys.platform.startswith("linux") or os.getenv("RENDER") or os.getenv("CONTAINER"):
            launch_args.extend(["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"])

        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            headless=settings.BROWSER_HEADLESS,
            args=launch_args,
        )
        self._context = await self._browser.new_context(
            viewport={"width": 1280, "height": 800},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            accept_downloads=True,
        )
        self._page = await self._context.new_page()
        self._page.set_default_timeout(settings.BROWSER_TIMEOUT_MS)
        await self._context.route("**/*", self._security_route_handler)
        logger.info("Browser started (headless=%s)", settings.BROWSER_HEADLESS)

    async def _security_route_handler(self, route) -> None:
        """
        Pre-request destination enforcement for top-level documents, iframes,
        server-side 3xx redirects, XHR/fetch/websocket, and unsafe subresources.
        Prevents Playwright from contacting prohibited hosts BEFORE request dispatch.
        """
        from services.url_validator import URLValidator

        req = route.request
        req_url = req.url or ""
        url_lower = req_url.lower()
        rtype = (req.resource_type or "").lower()

        if url_lower.startswith(("about:blank", "about:srcdoc")):
            await route.continue_()
            return

        validator = URLValidator()

        # 1. Document and iframe navigations (strict scheme + SSRF + pre-redirect check)
        if rtype in {"document", "frame", "iframe"}:
            if not (url_lower.startswith("http://") or url_lower.startswith("https://")):
                self._last_blocked_navigation = f"Blocked {rtype} scheme: {req_url[:80]}"
                await route.abort("blockedbyclient")
                return

            pre_res = validator.validate(req_url)
            if pre_res.status == "blocked":
                self._last_blocked_navigation = pre_res.reason
                await route.abort("blockedbyclient")
                return

            origin_url = self._current_nav_origin or (self._page.url if self._page else "")
            if origin_url and origin_url.lower().startswith(("http://", "https://")):
                origin_check = validator.validate_redirect(origin_url, req_url)
                if origin_check.status == "blocked":
                    self._last_blocked_navigation = origin_check.reason
                    await route.abort("blockedbyclient")
                    return

            # Fetch without auto-following redirects so 3xx targets are validated before Chromium connects
            try:
                resp = await route.fetch(max_redirects=0)
            except Exception:
                try:
                    await route.abort("failed")
                except Exception:
                    pass
                return

            if 300 <= resp.status < 400:
                headers_lower = {k.lower(): v for k, v in (resp.headers or {}).items()}
                loc = headers_lower.get("location")
                if loc:
                    next_url = urljoin(req_url, loc)
                    self._redirect_hops += 1
                    if self._redirect_hops > SecurityConfig.MAX_REDIRECTS:
                        self._last_blocked_navigation = (
                            f"Redirect limit exceeded ({self._redirect_hops} > {SecurityConfig.MAX_REDIRECTS})."
                        )
                        await route.abort("blockedbyclient")
                        return
                    hop_check = validator.validate_redirect(req_url, next_url)
                    if hop_check.status == "blocked":
                        self._last_blocked_navigation = hop_check.reason
                        await route.abort("blockedbyclient")
                        return
            else:
                self._redirect_hops = 0
                self._current_nav_origin = req_url

            try:
                await route.fulfill(response=resp)
            except Exception:
                try:
                    await route.abort("failed")
                except Exception:
                    pass
            return

        # 2. Active network subresources (fetch, XHR, websocket, eventsource)
        if rtype in {"xhr", "fetch", "websocket", "eventsource"}:
            check_url = req_url
            if url_lower.startswith("ws://"):
                check_url = "http://" + req_url[5:]
            elif url_lower.startswith("wss://"):
                check_url = "https://" + req_url[6:]
            if check_url.lower().startswith(("http://", "https://")):
                sub_res = validator.validate(check_url)
                if sub_res.status == "blocked":
                    await route.abort("blockedbyclient")
                    return
                origin_url = self._page.url if self._page else ""
                if origin_url and origin_url.lower().startswith(("http://", "https://")):
                    if validator.validate_redirect(origin_url, check_url).status == "blocked":
                        await route.abort("blockedbyclient")
                        return
            elif not url_lower.startswith("blob:"):
                await route.abort("blockedbyclient")
                return
            await route.continue_()
            return

        # 3. Passive subresources: block unsafe schemes, blocklisted hosts, and literal private IPs from public pages
        if url_lower.startswith(("http://", "https://")):
            host = (urlparse(req_url).hostname or "").lower()
            if host and validator._is_blocked_domain(host):
                await route.abort("blockedbyclient")
                return
            origin_url = self._page.url if self._page else ""
            origin_host = (urlparse(origin_url).hostname or "").lower() if origin_url.lower().startswith(("http://", "https://")) else ""
            if origin_host and not validator._is_local_or_private_ip(origin_host) and validator._is_local_or_private_ip(host):
                await route.abort("blockedbyclient")
                return
        elif not url_lower.startswith(("data:image/", "data:font/", "data:text/css", "blob:")):
            await route.abort("blockedbyclient")
            return

        await route.continue_()

    async def close(self) -> None:
        """Cleanly close all Playwright resources."""
        if self._page:
            try:
                await self._page.close()
            except Exception:
                pass
            self._page = None
        if self._context:
            try:
                await self._context.close()
            except Exception:
                pass
            self._context = None
        if self._browser:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._playwright:
            try:
                await self._playwright.stop()
            except Exception:
                pass
            self._playwright = None
        logger.info("Browser closed.")

    def is_alive(self) -> bool:
        """Check whether browser and active page are open and responsive."""
        try:
            if self._browser is None or self._page is None:
                return False
            closed_fn = getattr(self._page, "is_closed", None)
            if callable(closed_fn):
                res = closed_fn()
                if inspect.iscoroutine(res):
                    res.close()
                    return True
                return res is not True
            return True
        except Exception:
            return False

    def _require_page(self):
        if not self._page:
            raise BrowserServiceError("Browser not started. Call start() first.")
        try:
            closed_fn = getattr(self._page, "is_closed", None)
            if callable(closed_fn):
                res = closed_fn()
                if inspect.iscoroutine(res):
                    res.close()
                elif res is True:
                    raise BrowserServiceError("Browser page closed or crashed.")
        except BrowserServiceError:
            raise
        except Exception:
            pass

    @property
    def page(self):
        """Direct access to the underlying Playwright Page instance."""
        return self._page

    def as_page(self, page_cls):
        """Instantiate any Page Object on the active Playwright page."""
        self._require_page()
        return page_cls(self._page)

    @property
    def login_page(self):
        """Access LoginPage Page Object on current page."""
        self._require_page()
        from pages.login_page import LoginPage
        return LoginPage(self._page)

    @property
    def dashboard_page(self):
        """Access DashboardPage Page Object on current page."""
        self._require_page()
        from pages.dashboard_page import DashboardPage
        return DashboardPage(self._page)

    @property
    def examination_page(self):
        """Access ExaminationPage Page Object on current page."""
        self._require_page()
        from pages.examination_page import ExaminationPage
        return ExaminationPage(self._page)

    @property
    def course_registration_page(self):
        """Access CourseRegistrationPage Page Object on current page."""
        self._require_page()
        from pages.course_registration_page import CourseRegistrationPage
        return CourseRegistrationPage(self._page)

    # ── Navigation & Tracking ─────────────────────────────────────────────────

    async def navigate(self, url: str) -> dict[str, Any]:
        """Navigate to URL and return metadata with strict pre-nav, scheme, and redirect chain validation."""
        self._require_page()
        url_clean = url.strip()
        url_lower = url_clean.lower()

        # Requirement 12: Restrict schemes strictly to http:// and https://
        if not (url_lower.startswith("http://") or url_lower.startswith("https://")):
            raise BrowserServiceError(
                f"Blocked navigation to '{url}': Only HTTP and HTTPS schemes are allowed (file, data, javascript blocked)."
            )

        from services.url_validator import URLValidator
        validator = URLValidator()
        pre_check = validator.validate(url_clean)
        if pre_check.status == "blocked":
            raise BrowserServiceError(f"Navigation blocked by URL security policy: {pre_check.reason}")

        self._last_blocked_navigation = None
        self._redirect_hops = 0
        self._current_nav_origin = url_clean
        try:
            try:
                response = await self._page.goto(url_clean, wait_until="domcontentloaded")
            except Exception as nav_err:
                if self._last_blocked_navigation:
                    raise BrowserServiceError(
                        f"Navigation blocked before connecting to prohibited destination: {self._last_blocked_navigation}"
                    ) from nav_err
                if "timeout" in str(nav_err).lower():
                    logger.warning("Navigation domcontentloaded timed out on %s; retrying with commit.", url_clean)
                    response = await self._page.goto(url_clean, wait_until="commit", timeout=min(settings.BROWSER_TIMEOUT_MS, 20000))
                else:
                    raise
            if self._last_blocked_navigation:
                raise BrowserServiceError(
                    f"Navigation blocked before connecting to prohibited destination: {self._last_blocked_navigation}"
                )
            # Wait briefly for client-side JavaScript redirect or network to settle
            try:
                await self._page.wait_for_load_state("networkidle", timeout=3000)
            except Exception:
                pass
            current_url = self._page.url
            title = await self._page.title()
            self._navigation_history.append(current_url)

            # Inspect HTTP redirect chain hops (MAX_REDIRECTS & per-hop validation)
            chain_urls: list[str] = []
            if response and getattr(response, "request", None):
                req = response.request
                hops = []
                while getattr(req, "redirected_from", None) is not None:
                    hops.append(req.url)
                    req = req.redirected_from
                hops.reverse()
                chain_urls = hops

            if chain_urls:
                chain_check = validator.validate_redirect_chain(url_clean, chain_urls)
                if chain_check.status == "blocked":
                    raise BrowserServiceError(f"Navigation blocked by redirect chain policy: {chain_check.reason}")

            # Validate final landed URL against original URL
            redirect_check = validator.validate_redirect(url_clean, current_url)
            if redirect_check.status == "blocked":
                raise BrowserServiceError(f"Navigation blocked by redirect security policy: {redirect_check.reason}")

            return {
                "url": current_url,
                "title": title,
                "status": response.status if response else None,
            }
        except BrowserServiceError:
            raise
        except Exception as exc:
            raise BrowserServiceError(f"Navigation to {url} failed: {exc}") from exc

    async def refresh(self) -> dict[str, Any]:
        """Reload the current page and revalidate destination URL."""
        self._require_page()
        orig_url = self._page.url
        response = await self._page.reload(wait_until="domcontentloaded")
        try:
            await self._page.wait_for_load_state("networkidle", timeout=2500)
        except Exception:
            pass
        current_url = self._page.url
        from services.url_validator import URLValidator
        redir = URLValidator().validate_redirect(orig_url, current_url)
        if redir.status == "blocked":
            raise BrowserServiceError(f"Reload blocked by redirect policy: {redir.reason}")
        return {"url": current_url, "title": await self._page.title(), "status": response.status if response else None}

    async def set_content(self, html: str) -> None:
        """Set HTML content directly in the browser page."""
        self._require_page()
        await self._page.set_content(html, wait_until="domcontentloaded")

    async def get_current_url(self) -> str:
        self._require_page()
        return self._page.url

    def get_navigation_history(self) -> list[str]:
        return list(self._navigation_history)

    async def wait_for_navigation(self, timeout_ms: int = 5000) -> None:
        self._require_page()
        try:
            await self._page.wait_for_load_state("networkidle", timeout=timeout_ms)
        except Exception:
            pass

    # ── Authentication & Session Expiry ───────────────────────────────────────

    async def login(
        self,
        portal_url: str,
        username: str,
        password: str,
        *,
        username_selectors: list[str] | None = None,
        password_selectors: list[str] | None = None,
    ) -> bool:
        """
        Attempt portal login. Password is injected directly into DOM — never logged or shared with LLM.
        Uses semantic locators first; falls back to common selector patterns.
        """
        self._require_page()
        current_u = (self._page.url or "").rstrip("/")
        target_u = (portal_url or "").rstrip("/")
        if not current_u or (current_u != target_u and not current_u.startswith(target_u)):
            await self.navigate(portal_url)
            await asyncio.sleep(0.5)

        # 0. Attempt semantic Page Object Model login first if supported on this page
        try:
            if await self.login_page.is_on_page():
                pom_success = await self.login_page.login(username, password, timeout_ms=5000)
                if pom_success:
                    return True
        except Exception as pom_err:
            logger.debug("POM login attempt bypassed; falling back to dynamic fuzzy locators: %s", pom_err)

        # 1. Fill Username (accessible labels, role, placeholder, explicit attributes — never generic text inputs)
        filled_user = False
        for user_label in ["Username", "User ID", "Roll Number", "Student ID", "Email", "Account", "Login ID", "Enrollment Number"]:
            try:
                field = self._page.get_by_label(re.compile(user_label, re.I))
                if await field.count() > 0:
                    await field.first.fill(username)
                    filled_user = True
                    break
            except Exception:
                continue

        if not filled_user:
            u_selectors = username_selectors or [
                'input[autocomplete="username"]',
                'input[autocomplete="email"]',
                'input[type="email"]',
                'input[name*="user" i]',
                'input[name*="email" i]',
                'input[name*="login" i]',
                'input[name*="account" i]',
                'input[id*="user" i]',
                'input[id*="roll" i]',
                'input[id*="email" i]',
                'input[id*="login" i]',
                'input[aria-label*="user" i]',
                'input[aria-label*="email" i]',
                'input[placeholder*="user" i]',
                'input[placeholder*="roll" i]',
                'input[placeholder*="email" i]',
                'input[placeholder*="student" i]',
                'input[placeholder*="account" i]',
            ]
            filled_user = await self._try_fill(u_selectors, username)

        # 2. Fill Password (supports single-step and multi-step Next -> Password login flows)
        async def _try_fill_password() -> bool:
            try:
                pass_field = self._page.get_by_label(re.compile(r"password|passcode", re.I))
                if await pass_field.count() > 0 and await pass_field.first.is_visible():
                    await pass_field.first.fill(password)
                    return True
            except Exception:
                pass
            p_selectors = password_selectors or [
                'input[type="password"]',
                'input[autocomplete="current-password"]',
                'input[name*="pass" i]',
                'input[id*="pass" i]',
            ]
            return await self._try_fill(p_selectors, password)

        filled_pass = await _try_fill_password()

        # Multi-step login flow (e.g. username/email on step 1 -> click Next -> password on step 2)
        if filled_user and not filled_pass:
            try:
                next_btn = self._page.get_by_role("button", name=re.compile(r"next|continue|proceed|submit|log\s*in|sign\s*in", re.I))
                if await next_btn.count() > 0:
                    await next_btn.first.click(timeout=3000)
                else:
                    await self._page.keyboard.press("Enter")
                try:
                    await self._page.wait_for_load_state("domcontentloaded", timeout=6000)
                except Exception:
                    pass
                try:
                    await self._page.locator('input[type="password"]').first.wait_for(state="visible", timeout=5000)
                except Exception:
                    pass
                filled_pass = await _try_fill_password()
            except Exception as step_err:
                logger.debug("Multi-step login transition check failed: %s", step_err)

        if not filled_user or not filled_pass:
            logger.error("Login form fields not found on %s", portal_url)
            return False

        # 3. Submit — try semantic button, then Enter key
        try:
            submit = self._page.get_by_role("button", name=re.compile(r"log\s*in|sign\s*in|submit|enter", re.I))
            if await submit.count() > 0:
                await submit.first.click()
            else:
                await self._page.keyboard.press("Enter")
        except Exception as exc:
            logger.warning("Submit click failed; attempting Enter: %s", exc)
            await self._page.keyboard.press("Enter")

        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=8000)
        except Exception:
            pass

        await asyncio.sleep(0.5)
        # Revalidate any post-login cross-domain redirect safely
        try:
            from services.url_validator import URLValidator
            redir_res = URLValidator().validate_redirect(portal_url, self._page.url)
            if redir_res.status == "blocked":
                logger.error("Blocked unsafe post-login redirect to %s: %s", self._page.url, redir_res.reason)
                return False
        except Exception:
            pass
        # Verify actual authentication success (not error banner and not stuck on login form)
        authenticated = await self.is_authenticated()
        logger.info("Login verification on %s: authenticated=%s", portal_url, authenticated)
        return authenticated

    async def detect_manual_auth_challenge(self) -> Optional[str]:
        """
        Detect CAPTCHA, anti-bot gates, or MFA/OTP verification screens.
        JARVIS never attempts to solve or bypass challenges; instead it reports cleanly.
        """
        self._require_page()
        try:
            text = (await self.get_page_text()).lower()
            challenge_terms = [
                (
                    "recaptcha / anti-bot challenge",
                    r"i['’]?m not a robot|verify (?:that )?you(?:'re| are) human|prove you(?:'re| are) human|human verification required|complete (?:the )?(?:security )?captcha|solve (?:the )?captcha|captcha verification|unusual traffic from your computer|enter (?:the )?characters (?:shown|below|you see)",
                ),
                (
                    "cloudflare / turnstile verification",
                    r"checking your browser before accessing|just a moment.*cloudflare|attention required.*cloudflare",
                ),
                (
                    "multi-factor / OTP authentication",
                    r"enter (?:the )?(?:6[- ]digit )?(?:verification code|one[- ]time password|otp|authenticator code|2fa code)|two[- ]factor authentication required",
                ),
            ]
            for label, pat in challenge_terms:
                if re.search(pat, text, re.I):
                    return f"Manual verification required ({label}). Automation cannot bypass security gates."

            # Inspect iframes or widget containers commonly used by CAPTCHA providers
            has_captcha_widget = await self._page.evaluate(
                """() => Boolean(
                    document.querySelector('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"], .g-recaptcha, .h-captcha, .cf-turnstile')
                )"""
            )
            if has_captcha_widget:
                return "Manual verification required (CAPTCHA widget detected on page). Automation cannot solve CAPTCHAs."
        except Exception:
            pass
        return None

    async def is_authenticated(self) -> bool:
        """
        Detect actual authentication success.
        Returns False if login error banner is visible, password field is still present,
        or current page is a login/signin page without dashboard elements.
        Returns True if dashboard, logout, or session user elements are visible.
        """
        self._require_page()
        try:
            # 1. Check for explicit login failure / error messages
            text = (await self.get_page_text()).lower()
            error_keywords = [
                "invalid credentials", "invalid username or password",
                "invalid username", "incorrect username",
                "incorrect password", "wrong password", "wrong credentials",
                "login failed", "sign in failed", "could not sign in",
                "authentication failed", "user not found", "access denied",
                "bad credentials", "account locked", "too many failed attempts",
            ]
            if any(k in text for k in error_keywords):
                logger.warning("Authentication failed: error banner detected on page")
                return False

            # 2. Check if password field is still present and visible on page
            pass_inputs = self._page.locator('input[type="password"]')
            if await pass_inputs.count() > 0:
                for idx in range(await pass_inputs.count()):
                    if await pass_inputs.nth(idx).is_visible():
                        logger.warning("Authentication uncertain: password field still visible on page")
                        return False

            # 3. Check for positive authentication indicators
            auth_indicators = [
                self._page.get_by_role("button", name=re.compile(r"log\s*out|sign\s*out", re.I)),
                self._page.get_by_role("link", name=re.compile(r"log\s*out|sign\s*out", re.I)),
                self._page.locator("#dashboard, .dashboard, [data-testid='dashboard']"),
                self._page.get_by_role("heading", name=re.compile(r"dashboard|welcome|student portal|overview", re.I)),
            ]
            for indicator in auth_indicators:
                if await indicator.count() > 0 and await indicator.first.is_visible():
                    return True

            # 4. If URL indicates login/signin and no positive auth indicator, not authenticated
            url_lower = self._page.url.lower()
            if "/login" in url_lower or "/signin" in url_lower:
                return False

            return True
        except Exception as exc:
            logger.warning("Error checking authentication status: %s", exc)
            return False

    async def is_session_expired(self) -> bool:
        """Check if portal returned to login or displayed session timeout notification."""
        self._require_page()
        try:
            url_lower = self._page.url.lower()
            if "/login" in url_lower or "/signin" in url_lower:
                return True

            text = (await self.get_page_text()).lower()
            expiry_keywords = [
                "session expired",
                "session has timed out",
                "session timed out",
                "please log in again",
                "please sign in again",
                "invalid session",
                "login required",
            ]
            return any(k in text for k in expiry_keywords)
        except Exception:
            return False

    async def is_logged_out(self) -> bool:
        """Detect explicit logout banners, sign-out redirects, or forced return to login."""
        self._require_page()
        try:
            url_lower = self._page.url.lower()
            if any(seg in url_lower for seg in ("/logout", "/logged-out", "/signed-out", "/login", "/signin")):
                return True

            text = (await self.get_page_text()).lower()
            logout_keywords = [
                "you have been logged out",
                "you have been signed out",
                "successfully logged out",
                "successfully signed out",
                "logged out",
                "signed out",
                "session ended",
            ]
            if any(k in text for k in logout_keywords):
                return True

            pass_inputs = self._page.locator('input[type="password"]')
            if await pass_inputs.count() > 0 and await pass_inputs.first.is_visible():
                return True
            return False
        except Exception:
            return False

    async def _try_fill(self, selectors: list[str], value: str) -> bool:
        for sel in selectors:
            try:
                loc = self._page.locator(sel).first
                if await loc.count() > 0:
                    await loc.fill(value)
                    return True
            except Exception:
                continue
        return False

    # ── DOM Extraction & Structure ────────────────────────────────────────────

    async def get_page_text(self) -> str:
        """Return visible text content of the page (UNTRUSTED)."""
        self._require_page()
        try:
            return await self._page.inner_text("body")
        except Exception:
            try:
                return await self._page.content()
            except Exception:
                return ""

    async def get_security_scan_text(self) -> str:
        """
        Return visible text plus hidden element text / comments / ARIA labels
        so indirect prompt injections hidden via CSS or DOM attributes are inspected.
        """
        visible = await self.get_page_text()
        try:
            hidden_extras = await self._page.evaluate(
                """() => {
                    const out = [];
                    const add = (s) => {
                        const clean = String(s || '').trim().replace(/\\s+/g, ' ');
                        if (clean && clean.length >= 6) out.push(clean.slice(0, 500));
                    };
                    // Hidden elements (display:none, visibility:hidden, opacity:0, [hidden], sr-only)
                    document.querySelectorAll('body *:not(script):not(style):not(noscript)').forEach(el => {
                        if (out.length >= 60) return;
                        const st = window.getComputedStyle(el);
                        const hidden = el.hasAttribute('hidden') || el.getAttribute('aria-hidden') === 'true' ||
                            st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0;
                        if (hidden && el.childElementCount === 0) add(el.textContent);
                        ['aria-label', 'title', 'placeholder'].forEach(attr => {
                            const v = el.getAttribute(attr);
                            if (v && v.length >= 12) add(v);
                        });
                    });
                    // HTML comments in body
                    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_COMMENT);
                    let node;
                    while ((node = walker.nextNode()) && out.length < 75) {
                        add(node.nodeValue);
                    }
                    return out.join('\\n');
                }"""
            )
            if hidden_extras:
                return f"{visible}\n\n[HIDDEN_DOM_CONTENT]\n{hidden_extras}"
        except Exception:
            pass
        return visible

    async def get_interactive_elements(self) -> dict[str, list[str]]:
        """
        Discover interactive elements by role and semantics — avoiding brittle CSS selectors.
        Returns dict: {buttons, links, inputs, selects, tables, headings}.
        """
        self._require_page()

        async def _texts(locator, limit: int = 25) -> list[str]:
            try:
                count = await locator.count()
                items: list[str] = []
                for i in range(min(count, limit)):
                    t = (await locator.nth(i).inner_text()).strip()
                    if t and t not in items:
                        items.append(t)
                return items
            except Exception:
                return []

        buttons = await _texts(self._page.get_by_role("button"))
        links = await _texts(self._page.get_by_role("link"))
        headings = await _texts(self._page.get_by_role("heading"))

        inputs = []
        try:
            inputs = await self._page.evaluate(
                """() => Array.from(document.querySelectorAll('input,textarea,select'))
                   .map(e => e.getAttribute('placeholder') || e.getAttribute('name') || e.getAttribute('aria-label') || e.id)
                   .filter(Boolean)"""
            )
        except Exception:
            pass

        return {
            "buttons": buttons[:20],
            "links": links[:30],
            "headings": headings[:10],
            "inputs": inputs[:15],
        }

    async def extract_tables(self) -> list[list[list[str]]]:
        """
        Extract all tabular data (e.g., attendance records, elective lists, fees)
        as nested lists: [table -> row -> cell].
        """
        self._require_page()
        try:
            return await self._page.evaluate(
                """() => {
                    const results = [];
                    const tables = document.querySelectorAll('table');
                    for (const table of tables) {
                        const rows = [];
                        for (const tr of table.querySelectorAll('tr')) {
                            const cells = Array.from(tr.querySelectorAll('th,td'))
                                .map(c => c.innerText.trim());
                            if (cells.length > 0) rows.push(cells);
                        }
                        if (rows.length > 0) results.push(rows);
                    }
                    return results;
                }"""
            )
        except Exception as exc:
            logger.warning("Failed to extract tables: %s", exc)
            return []

    async def extract_page_structure(self) -> dict[str, Any]:
        """
        Return comprehensive semantic snapshot of the page for reasoning:
        - Traverses main DOM, open Shadow DOM roots, and accessible iframes
        - Preserves parent/section/modal/row context to resolve duplicate labels
        - Extracts forms summary, modal dialogs, dropdown options, tables, and interactive elements
        - Assigns temporary element IDs (elem_1, elem_2, ...)
        """
        self._require_page()
        url = self._page.url
        title = await self._page.title()
        text = await self.get_page_text()

        dom_data: dict[str, Any] = {"elements": [], "modals": [], "forms": []}
        try:
            dom_data = await self._page.evaluate(
                """() => {
                    let counter = 1;
                    const items = [];
                    const modals = [];
                    const forms = [];
                    const selector = 'button, a, input, select, textarea, [role="button"], [role="link"], [role="tab"], [role="menuitem"], [role="option"], [onclick], [data-action], [tabindex], summary, [class*="btn"], [class*="button"], [class*="action"], [class*="more"], [class*="dropdown"], [class*="menu"], [aria-haspopup]';

                    function getParentContext(el) {
                        const dialog = el.closest('dialog[open], [role="dialog"], [aria-modal="true"]');
                        if (dialog) {
                            const h = dialog.querySelector('h1, h2, h3, h4');
                            const lbl = dialog.getAttribute('aria-label') || (h ? h.innerText : '');
                            if (lbl) return ('Dialog: ' + lbl.trim().replace(/\\s+/g, ' ')).slice(0, 60);
                        }
                        const row = el.closest('tr');
                        if (row) {
                            const rowText = (row.innerText || '').trim().replace(/\\s+/g, ' ');
                            if (rowText) return ('Row: ' + rowText).slice(0, 70);
                        }
                        const form = el.closest('form');
                        if (form) {
                            const fName = form.getAttribute('aria-label') || form.getAttribute('name') || form.id;
                            const h = form.querySelector('h1, h2, h3, h4, legend');
                            const ctx = h ? h.innerText : fName;
                            if (ctx) return ('Form: ' + String(ctx).trim().replace(/\\s+/g, ' ')).slice(0, 60);
                        }
                        const card = el.closest('section, article, aside, nav, header, footer, li, [aria-label]');
                        if (card) {
                            const aria = card.getAttribute('aria-label');
                            const h = card.querySelector('h1, h2, h3, h4');
                            const ctx = aria || (h ? h.innerText : '');
                            if (ctx) return String(ctx).trim().replace(/\\s+/g, ' ').slice(0, 60);
                        }
                        return '';
                    }

                    function clearOldIds(root) {
                        if (!root || !root.querySelectorAll) return;
                        root.querySelectorAll('[data-agent-id]').forEach(el => el.removeAttribute('data-agent-id'));
                    }

                    function inspectRoot(root, isShadow, frameUrl) {
                        if (!root || !root.querySelectorAll || items.length >= 110) return;

                        if (!isShadow) {
                            root.querySelectorAll('dialog[open], [role="dialog"], [aria-modal="true"]').forEach(d => {
                                const st = window.getComputedStyle(d);
                                if (st.display !== 'none' && st.visibility !== 'hidden') {
                                    const mTxt = (d.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 220);
                                    if (mTxt && modals.length < 4) modals.push(mTxt);
                                }
                            });
                            root.querySelectorAll('form').forEach(fm => {
                                if (forms.length >= 6) return;
                                const fFields = Array.from(fm.querySelectorAll('input, select, textarea')).slice(0, 8).map(fld => {
                                    const ft = (fld.getAttribute('type') || fld.tagName.toLowerCase()).toLowerCase();
                                    return fld.getAttribute('name') || fld.getAttribute('placeholder') || fld.id || ft;
                                }).filter(Boolean);
                                if (fFields.length > 0) {
                                    forms.push({
                                        id: fm.id || fm.getAttribute('name') || ('form_' + (forms.length + 1)),
                                        fields: fFields,
                                    });
                                }
                            });
                        }

                        const candidates = root.querySelectorAll(selector);
                        for (const el of candidates) {
                            if (items.length >= 110) break;
                            const style = window.getComputedStyle(el);
                            const rect = el.getBoundingClientRect();
                            const isHidden = (
                                style.display === 'none' ||
                                style.visibility === 'hidden' ||
                                style.opacity === '0' ||
                                (rect.width === 0 && rect.height === 0) ||
                                (style.position !== 'fixed' && !isShadow && el.offsetParent === null && el.tagName.toLowerCase() !== 'body')
                            );
                            if (isHidden) continue;

                            const eid = 'elem_' + (counter++);
                            el.setAttribute('data-agent-id', eid);

                            const tag = el.tagName.toLowerCase();
                            const type = (el.getAttribute('type') || '').toLowerCase();
                            const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag);
                            let labelFor = '';
                            if (el.id && root.querySelector) {
                                try {
                                    const lbl = root.querySelector('label[for="' + CSS.escape(el.id) + '"]');
                                    if (lbl) labelFor = (lbl.innerText || '').trim().replace(/\\s+/g, ' ');
                                } catch (e) {}
                            }
                            const txt = (el.innerText || (type === 'password' ? '' : el.value) || labelFor || '').trim().replace(/\\s+/g, ' ');
                            const placeholder = el.getAttribute('placeholder') || '';
                            const name = el.getAttribute('name') || '';
                            const ariaLabel = el.getAttribute('aria-label') || '';
                            const href = tag === 'a' ? (el.getAttribute('href') || '') : '';
                            const inModal = Boolean(el.closest && el.closest('dialog[open], [role="dialog"], [aria-modal="true"]'));
                            const parentCtx = getParentContext(el);
                            let rectObj = null;
                            let inViewport = true;
                            let viewportZone = inModal ? 'modal' : 'main';
                            try {
                                const r = el.getBoundingClientRect();
                                const vh = window.innerHeight || 900;
                                const vw = window.innerWidth || 1400;
                                rectObj = { x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height) };
                                inViewport = r.bottom > 0 && r.right > 0 && r.top < vh && r.left < vw;
                                if (!inModal) {
                                    if (r.top < 110) viewportZone = 'header';
                                    else if (r.left < 240 && r.width < 320 && r.height > 120) viewportZone = 'sidebar';
                                    else if (r.top > vh - 90) viewportZone = 'footer';
                                }
                            } catch (e) {}

                            const item = {
                                id: eid,
                                tag: tag,
                                role: role,
                                text: txt.slice(0, 120),
                                label: labelFor.slice(0, 80),
                                placeholder: placeholder,
                                name: name,
                                aria_label: ariaLabel,
                                type: type,
                                parent_context: parentCtx,
                                in_modal: inModal,
                                in_viewport: inViewport,
                                viewport_zone: viewportZone,
                                disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
                            };
                            if (rectObj) item.rect = rectObj;
                            if (href) item.href = href.slice(0, 180);
                            if (tag === 'select') {
                                item.options = Array.from(el.options || []).slice(0, 14).map(o => (o.text || o.value || '').trim()).filter(Boolean);
                                const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
                                if (selOpt) item.selected_value = (selOpt.text || selOpt.value || '').trim();
                            }
                            if (tag === 'input' && (type === 'checkbox' || type === 'radio')) {
                                item.checked = Boolean(el.checked);
                            }
                            if ((tag === 'input' || tag === 'textarea') && type !== 'password' && el.value) {
                                item.value_preview = String(el.value).slice(0, 60);
                            } else if (type === 'password') {
                                item.value_preview = '[MASKED]';
                            }
                            if (isShadow) item.shadow = true;
                            if (frameUrl) item.frame_url = frameUrl;
                            items.push(item);
                        }

                        // Walk open Shadow DOM roots safely
                        root.querySelectorAll('*').forEach(hostEl => {
                            if (hostEl.shadowRoot && items.length < 110) {
                                clearOldIds(hostEl.shadowRoot);
                                inspectRoot(hostEl.shadowRoot, true, frameUrl);
                            }
                        });

                        // Walk accessible same-origin iframes safely
                        if (!isShadow) {
                            root.querySelectorAll('iframe').forEach(iframeEl => {
                                try {
                                    const fDoc = iframeEl.contentDocument || (iframeEl.contentWindow && iframeEl.contentWindow.document);
                                    if (fDoc && items.length < 110) {
                                        clearOldIds(fDoc);
                                        inspectRoot(fDoc, false, (iframeEl.src || 'iframe').slice(0, 80));
                                    }
                                } catch (e) {}
                            });
                        }
                    }

                    clearOldIds(document);
                    inspectRoot(document, false, '');
                    const labelCounts = {};
                    items.forEach(it => {
                        const key = ((it.text || it.label || it.aria_label || it.placeholder || '').trim().toLowerCase());
                        if (key) labelCounts[key] = (labelCounts[key] || 0) + 1;
                    });
                    items.forEach(it => {
                        const key = ((it.text || it.label || it.aria_label || it.placeholder || '').trim().toLowerCase());
                        if (key && labelCounts[key] > 1) it.duplicate_count = labelCounts[key];
                    });
                    return { elements: items, modals: modals, forms: forms };
                }"""
            )
        except Exception as exc:
            logger.debug("Structured element extraction fallback: %s", exc)

        structured_elements = dom_data.get("elements", []) if isinstance(dom_data, dict) else []
        modals = dom_data.get("modals", []) if isinstance(dom_data, dict) else []
        forms = dom_data.get("forms", []) if isinstance(dom_data, dict) else []
        frames_count = len(self._page.frames) if self._page else 1

        # Update element registry
        self._element_registry = {item["id"]: item for item in structured_elements if "id" in item}

        interactive = await self.get_interactive_elements()
        tables = await self.extract_tables()

        return {
            "url": url,
            "title": title,
            "text_snippet": text[:3000] if text else "",
            "elements": structured_elements,
            "interactive": interactive,
            "tables_count": len(tables),
            "tables": tables[:5],
            "modals": modals,
            "forms": forms,
            "frames_count": frames_count,
        }

    async def extract_table(self, target: Optional[str] = None) -> list[list[list[str]]]:
        """Extract all tables on page (optionally filtering by target keyword)."""
        tables = await self.extract_tables()
        if target and target.strip():
            q = target.strip().lower()
            matched = [t for t in tables if any(q in " ".join(r).lower() for r in t)]
            if matched:
                return matched
        return tables

    async def extract_links(self) -> list[dict[str, str]]:
        """Extract visible links and href destinations on page (Section 6 general action support)."""
        self._require_page()
        try:
            return await self._page.evaluate(
                """() => Array.from(document.querySelectorAll('a[href]'))
                    .slice(0, 50)
                    .map(a => ({
                        text: (a.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 100),
                        href: (a.href || a.getAttribute('href') || '').slice(0, 200)
                    }))
                    .filter(x => x.text || x.href)"""
            )
        except Exception as exc:
            logger.debug("extract_links failed: %s", exc)
            return []

    async def extract_page_information(self) -> dict[str, Any]:
        """Return full extracted DOM, headings, forms, modals, tables, and text snippet."""
        return await self.extract_page_structure()

    async def wait_for_element(self, target: str, timeout_ms: int = 8000) -> bool:
        """Wait for a dynamically rendered element to become visible (Section 6)."""
        self._require_page()
        if not target or not target.strip():
            await asyncio.sleep(1.0)
            return True
        t = target.strip()
        try:
            if re.match(r"^elem_\d+$", t):
                loc = self._page.locator(f"[data-agent-id='{t}']").first
                await loc.wait_for(state="visible", timeout=timeout_ms)
                return True
            t_re = re.compile(re.escape(t), re.I)
            for candidate in [
                self._page.get_by_role("button", name=t_re).first,
                self._page.get_by_role("link", name=t_re).first,
                self._page.get_by_text(t_re).first,
                self._page.locator(t).first if (t.startswith("#") or t.startswith(".") or t.startswith("[")) else None,
            ]:
                if candidate is None:
                    continue
                try:
                    await candidate.wait_for(state="visible", timeout=min(timeout_ms, 2500))
                    return True
                except Exception:
                    continue
        except Exception as exc:
            logger.debug("wait_for_element failed for '%s': %s", t, exc)
        return False

    # ── Semantic Element Actions ──────────────────────────────────────────────

    async def _locate_agent_id(self, eid: str):
        """Find element with data-agent-id across main document and accessible child frames."""
        for ctx in [self._page, *list(getattr(self._page, "frames", []) or [])]:
            try:
                loc = ctx.locator(f"[data-agent-id='{eid}']")
                if await loc.count() > 0:
                    return loc.first
            except Exception:
                continue
        return None

    async def click_element(self, description: str, element_type: Optional[str] = None) -> bool:
        """
        Click an element identified by temporary element_id (e.g. elem_1) or fuzzy semantic text.
        Verifies element attachment/visibility/enabled state, handles shadow DOM & iframes,
        supports duplicate labels via parent container context, and falls back across strategies.
        """
        self._require_page()
        if not description or not description.strip():
            return False

        desc = description.strip()

        # 0. Check if description is a temporary element_id (e.g. elem_1, elem_14)
        if re.match(r"^elem_\d+$", desc):
            try:
                loc = await self._locate_agent_id(desc)
                if loc is not None and await loc.is_visible() and await loc.is_enabled():
                    try:
                        await loc.scroll_into_view_if_needed(timeout=2000)
                    except Exception:
                        pass
                    try:
                        await loc.click(timeout=3000)
                    except Exception:
                        await loc.click(force=True, timeout=3000)
                    await self._page.wait_for_load_state("domcontentloaded")
                    try:
                        await self._page.wait_for_load_state("networkidle", timeout=2500)
                    except Exception:
                        pass
                    return True
                meta = self._element_registry.get(desc) or {}
                fallback_desc = (meta.get("text") or meta.get("aria_label") or meta.get("label") or "").strip()
                if fallback_desc and fallback_desc != desc:
                    logger.info("Stale/hidden '%s' recovering semantically via '%s'", desc, fallback_desc)
                    desc = fallback_desc
                else:
                    logger.warning("Element '%s' is missing, stale, or disabled on current DOM.", desc)
                    return False
            except Exception as eid_err:
                logger.debug("Direct click by element_id '%s' failed: %s", desc, eid_err)
                return False

        # Synonym map for general & portal actions
        synonyms = [desc]
        lower_desc = desc.lower()
        if "register" in lower_desc:
            synonyms.extend(["enroll", "opt", "add elective", "submit registration", "confirm"])
        elif "download" in lower_desc or "ticket" in lower_desc:
            synonyms.extend(["hall ticket", "admit card", "download pdf", "print"])
        elif "attendance" in lower_desc:
            synonyms.extend(["view attendance", "attendance percentage", "records"])
        elif "fee" in lower_desc:
            synonyms.extend(["pay fee", "make payment", "pay now", "view dues"])

        for ctx in [self._page, *list(getattr(self._page, "frames", []) or [])]:
            for cand in synonyms:
                cand_re = re.compile(re.escape(cand), re.IGNORECASE)
                try:
                    for role_name in ("button", "link", "tab", "menuitem"):
                        el_loc = ctx.get_by_role(role_name, name=cand_re)
                        if await el_loc.count() > 0:
                            first_el = el_loc.first
                            if await first_el.is_visible():
                                try:
                                    await first_el.scroll_into_view_if_needed(timeout=2000)
                                except Exception:
                                    pass
                                try:
                                    await first_el.click(timeout=3000)
                                except Exception:
                                    await first_el.click(force=True, timeout=3000)
                                await self._page.wait_for_load_state("domcontentloaded")
                                return True

                    txt = ctx.get_by_text(cand_re)
                    if await txt.count() > 0 and await txt.first.is_visible():
                        try:
                            await txt.first.scroll_into_view_if_needed(timeout=2000)
                        except Exception:
                            pass
                        try:
                            await txt.first.click(timeout=3000)
                        except Exception:
                            await txt.first.click(force=True, timeout=3000)
                        await self._page.wait_for_load_state("domcontentloaded")
                        return True
                except Exception as exc:
                    logger.debug("Click candidate '%s' failed: %s", cand, exc)
                    continue

        # Container/row-scoped duplicate-label action search (e.g. "OE200 More", "Pro Plan Select", "Plan Beta Select")
        words = desc.split()
        if len(words) >= 2:
            for split_idx in (len(words) - 1, 1):
                ctx_phrase = " ".join(words[:split_idx])
                btn_txt = " ".join(words[split_idx:])
                ctx_escaped = ctx_phrase.replace("'", "\\'")
                try:
                    container_loc = self._page.locator(
                        f"dialog:has-text('{ctx_escaped}'), section:has-text('{ctx_escaped}'), article:has-text('{ctx_escaped}'), "
                        f"tr:has-text('{ctx_escaped}'), li:has-text('{ctx_escaped}'), div:has-text('{ctx_escaped}'), "
                        f"[aria-label*='{ctx_escaped}' i]"
                    ).last
                    if await container_loc.count() > 0:
                        btn = container_loc.locator(f"button, a, [role='button'], [data-agent-id], :text('{btn_txt}')").filter(
                            has_text=re.compile(re.escape(btn_txt), re.IGNORECASE)
                        )
                        if await btn.count() > 0:
                            try:
                                await btn.first.scroll_into_view_if_needed(timeout=2000)
                            except Exception:
                                pass
                            try:
                                await btn.first.click(timeout=3000)
                            except Exception:
                                await btn.first.click(force=True, timeout=3000)
                            await self._page.wait_for_load_state("domcontentloaded")
                            return True
                except Exception as row_err:
                    logger.debug("Container-scoped click for '%s' -> '%s' failed: %s", ctx_phrase, btn_txt, row_err)

        logger.warning("Could not locate clickable element for '%s'", description)
        return False

    async def fill_field(self, label_or_placeholder: str, value: str) -> bool:
        """Fill a form field or select dropdown identified by element_id, label, placeholder, name, or search role."""
        self._require_page()
        if not label_or_placeholder:
            return False

        target = label_or_placeholder.strip()

        async def _fill_or_select(loc) -> bool:
            tag = await loc.evaluate("el => el.tagName.toLowerCase()")
            try:
                await loc.scroll_into_view_if_needed(timeout=2000)
            except Exception:
                pass
            if tag == "select":
                try:
                    await loc.select_option(value=value, timeout=2500)
                    return True
                except Exception:
                    await loc.select_option(label=value, timeout=2500)
                    return True
            await loc.fill(value)
            return True

        # 0. Check if target is a temporary element_id (e.g. elem_2) across page/shadow/frames
        if re.match(r"^elem_\d+$", target):
            try:
                loc = await self._locate_agent_id(target)
                if loc is not None and await loc.is_visible() and await loc.is_enabled():
                    return await _fill_or_select(loc)
                meta = self._element_registry.get(target) or {}
                fallback_tgt = (meta.get("placeholder") or meta.get("aria_label") or meta.get("label") or meta.get("name") or meta.get("text") or "").strip()
                if fallback_tgt and fallback_tgt != target:
                    logger.info("Stale/hidden input '%s' recovering semantically via '%s'", target, fallback_tgt)
                    target = fallback_tgt
                else:
                    logger.warning("Target element '%s' missing, stale, or disabled for fill.", target)
                    return False
            except Exception as eid_err:
                logger.debug("Direct fill by element_id '%s' failed: %s", target, eid_err)
                return False

        try:
            locators = [
                self._page.get_by_label(re.compile(re.escape(target), re.I)),
                self._page.get_by_placeholder(re.compile(re.escape(target), re.I)),
                self._page.get_by_role("combobox", name=re.compile(re.escape(target), re.I)),
                self._page.get_by_role("searchbox", name=re.compile(re.escape(target), re.I)),
                self._page.get_by_role("textbox", name=re.compile(re.escape(target), re.I)),
                self._page.locator(f"input[name*='{target}' i], textarea[name*='{target}' i], select[name*='{target}' i]"),
                self._page.locator(f"input[aria-label*='{target}' i], textarea[aria-label*='{target}' i], select[aria-label*='{target}' i]"),
                self._page.locator(f"input[id*='{target}' i], textarea[id*='{target}' i], select[id*='{target}' i]"),
            ]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", target):
                locators.insert(0, self._page.locator(f"#{target}"))

            for locator in locators:
                if await locator.count() > 0:
                    return await _fill_or_select(locator.first)

            if "search" in target.lower() or "query" in target.lower():
                search_loc = self._page.locator("input[type='search'], input[name='q'], input[name='search'], textarea[name='q'], [role='searchbox']")
                if await search_loc.count() > 0:
                    return await _fill_or_select(search_loc.first)
        except Exception as exc:
            logger.warning("fill_field failed for '%s': %s", target, exc)

        return False

    async def select_option(self, target: str, value: str) -> bool:
        """Select an option in a <select> dropdown."""
        self._require_page()
        return await self.fill_field(target, value)

    async def scroll(self, direction_or_target: str = "down") -> bool:
        """Scroll the viewport down/up/top/bottom or scroll a specific element into view."""
        self._require_page()
        d = (direction_or_target or "down").strip().lower()
        try:
            if re.match(r"^elem_\d+$", d):
                loc = self._page.locator(f"[data-agent-id='{d}']")
                if await loc.count() > 0:
                    await loc.first.scroll_into_view_if_needed(timeout=3000)
                    return True
            if d == "up":
                await self._page.evaluate("window.scrollBy(0, -Math.max(500, window.innerHeight * 0.8))")
            elif d == "top":
                await self._page.evaluate("window.scrollTo(0, 0)")
            elif d == "bottom":
                await self._page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            else:
                await self._page.evaluate("window.scrollBy(0, Math.max(500, window.innerHeight * 0.8))")
            await asyncio.sleep(0.3)
            return True
        except Exception as exc:
            logger.debug("Scroll failed (%s): %s", d, exc)
            return False

    async def press_key(self, key: str = "Enter", target: Optional[str] = None) -> bool:
        """Press a keyboard key such as Enter, Escape, Tab, or PageDown (optionally focusing target first)."""
        self._require_page()
        try:
            key_name = (key or "Enter").strip()
            if target and re.match(r"^elem_\d+$", target.strip()):
                loc = await self._locate_agent_id(target.strip())
                if loc is not None:
                    try:
                        await loc.press(key_name, timeout=3000)
                        try:
                            await self._page.wait_for_load_state("domcontentloaded", timeout=3500)
                        except Exception:
                            pass
                        await asyncio.sleep(0.4)
                        return True
                    except Exception:
                        pass
            await self._page.keyboard.press(key_name)
            try:
                await self._page.wait_for_load_state("domcontentloaded", timeout=3500)
            except Exception:
                pass
            await asyncio.sleep(0.4)
            return True
        except Exception as exc:
            logger.debug("Key press '%s' failed: %s", key, exc)
            return False

    async def go_back(self) -> bool:
        """Navigate back in browser history."""
        self._require_page()
        try:
            await self._page.go_back(wait_until="domcontentloaded", timeout=6000)
            return True
        except Exception as exc:
            logger.debug("go_back failed: %s", exc)
            return False

    async def hover(self, target: str) -> bool:
        """Hover over an element by element_id or text."""
        self._require_page()
        if not target:
            return False
        t = target.strip()
        try:
            if re.match(r"^elem_\d+$", t):
                loc = self._page.locator(f"[data-agent-id='{t}']")
                if await loc.count() > 0:
                    await loc.first.hover(timeout=3000)
                    return True
            loc = self._page.get_by_text(re.compile(re.escape(t), re.I))
            if await loc.count() > 0:
                await loc.first.hover(timeout=3000)
                return True
        except Exception as exc:
            logger.debug("Hover failed on '%s': %s", target, exc)
        return False

    async def submit_form(self) -> None:
        """Trigger form submission via Enter key."""
        self._require_page()
        await self._page.keyboard.press("Enter")
        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass

    async def download_file(
        self,
        link_text: str,
        timeout_ms: int = 15000,
        task_id: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        """
        Click a download link or button, isolate saved artifacts inside per-task downloads folder,
        sanitize filenames against traversal, deduplicate collisions, and verify nonzero size.
        """
        self._require_page()
        try:
            async with self._page.expect_download(timeout=timeout_ms) as download_info:
                clicked = await self.click_element(link_text)
                if not clicked:
                    lnk = self._page.get_by_text(re.compile(re.escape(link_text), re.I))
                    if await lnk.count() > 0:
                        await lnk.first.click()

            download = await download_info.value
            raw_name = (download.suggested_filename or "downloaded_file.pdf").replace("\\", "/")
            base_name = os.path.basename(raw_name)
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", base_name).lstrip(".")
            if not safe_name or ".." in base_name:
                safe_name = "downloaded_file.pdf"
            safe_name = safe_name[:120]

            root_dir = Path(getattr(settings, "DOWNLOADS_DIRECTORY", "downloads")).resolve()
            if not task_id or not re.match(r"^[A-Za-z0-9_-]{1,64}$", str(task_id)):
                raise BrowserServiceError("A valid task_id is required for isolated file downloads.")
            safe_task = str(task_id)
            downloads_dir = (root_dir / safe_task).resolve()

            if downloads_dir.parent != root_dir or downloads_dir.is_symlink():
                raise BrowserServiceError("Unsafe download directory blocked.")

            downloads_dir.mkdir(parents=True, exist_ok=True)
            candidate = (downloads_dir / safe_name).resolve()
            # Collision handling for duplicate filenames within same task folder
            if candidate.exists():
                stem = Path(safe_name).stem
                suffix = Path(safe_name).suffix
                counter = 1
                while candidate.exists() and counter < 1000:
                    candidate = (downloads_dir / f"{stem}_{counter}{suffix}").resolve()
                    counter += 1

            if candidate.parent != downloads_dir or candidate.is_symlink():
                raise BrowserServiceError("Download path traversal detected and blocked.")

            # Save strictly into the canonical per-task directory; never register Playwright temp paths
            try:
                await download.save_as(str(candidate))
            except Exception as save_err:
                logger.error("Failed to save download into task directory '%s': %s", downloads_dir, save_err)
                try:
                    if candidate.exists():
                        candidate.unlink()
                except Exception:
                    pass
                return None

            resolved_candidate = candidate.resolve()
            if resolved_candidate.parent != downloads_dir or resolved_candidate.is_symlink():
                logger.error("Post-save symlink or path escape rejected for '%s'", link_text)
                return None
            final_path = str(resolved_candidate)

            if not final_path or not os.path.isfile(final_path):
                logger.error("Download failed: saved file missing for '%s'", link_text)
                return None

            size = os.path.getsize(final_path)
            if size <= 0:
                logger.error("Download verification rejected 0-byte empty file: %s", final_path)
                return None

            saved_name = Path(final_path).name
            logger.info("File downloaded successfully: %s (%d bytes)", saved_name, size)
            return {
                "filename": saved_name,
                "path": final_path,
                "size_bytes": size,
            }
        except Exception as exc:
            logger.error("Download failed for '%s': %s", link_text, exc)
            return None

    async def verify_element_present(self, text_or_label: str) -> bool:
        """Check if expected text or element is actually VISIBLE on the current page."""
        self._require_page()
        try:
            loc = self._page.get_by_text(re.compile(re.escape(text_or_label), re.I))
            count = await loc.count()
            for i in range(min(count, 20)):
                try:
                    if await loc.nth(i).is_visible():
                        return True
                except Exception:
                    continue
            return False
        except Exception:
            return False

    async def _screenshot_masks(self) -> list[Any]:
        """Return locators for password/sensitive fields so screenshots never reveal secrets."""
        try:
            loc = self._page.locator('input[type="password"], [data-sensitive="true"]')
            if await loc.count() > 0:
                return [loc]
        except Exception:
            pass
        return []

    async def take_screenshot(self, name: Optional[str] = None) -> Optional[str]:
        """Capture page screenshot and save to logs directory for debugging/audit."""
        self._require_page()
        try:
            log_dir = Path(settings.LOG_DIRECTORY)
            log_dir.mkdir(parents=True, exist_ok=True)
            raw_name = str(name or int(asyncio.get_event_loop().time()))
            safe_name_part = re.sub(r"[^A-Za-z0-9_-]", "_", raw_name)[:80] or "capture"
            filename = f"screenshot_{safe_name_part}.png"
            dest = (log_dir / filename).resolve()
            if log_dir.resolve() not in dest.parents:
                return None
            masks = await self._screenshot_masks()
            await self._page.screenshot(
                path=str(dest),
                full_page=False,
                timeout=8000,
                animations="disabled",
                mask=masks if masks else None,
            )
            # Prune oldest screenshots for the same run prefix to cap disk usage
            try:
                parts = safe_name_part.split("_")
                prefix = "_".join(parts[:2]) if len(parts) >= 2 and parts[0] in {"jv", "cp", "run"} else parts[0]
                if len(prefix) >= 4:
                    max_shots = max(3, int(getattr(settings, "MAX_SCREENSHOTS_PER_RUN", 20)))
                    existing = sorted(
                        log_dir.glob(f"screenshot_{prefix}_*.png"),
                        key=lambda p: p.stat().st_mtime,
                        reverse=True,
                    )
                    for stale in existing[max_shots:]:
                        try:
                            stale.unlink()
                        except Exception:
                            pass
            except Exception:
                pass
            return str(dest)
        except Exception as exc:
            logger.warning("Screenshot capture failed: %s", exc)
            return None

    async def take_screenshot_bytes(self) -> Optional[bytes]:
        """Capture page screenshot directly as PNG bytes for live API view."""
        if not self._page:
            return None
        try:
            masks = await self._screenshot_masks()
            return await self._page.screenshot(
                type="png",
                full_page=False,
                timeout=8000,
                animations="disabled",
                mask=masks if masks else None,
            )
        except Exception as exc:
            logger.debug("Screenshot capture bytes failed: %s", exc)
            return None

    async def compute_visual_signature(self) -> Optional[str]:
        """Return a short hash of current viewport screenshot bytes to detect visual DOM changes cheaply."""
        png_bytes = await self.take_screenshot_bytes()
        if not png_bytes:
            return None
        return hashlib.sha256(png_bytes).hexdigest()[:16]
