"""
LLM service using Groq chat completions API with Pydantic validation.

Responsibilities:
- Understand student's natural-language request (NLU).
- Produce a structured, machine-readable TaskPlan with intent, goal, constraints, and steps.
- Provide step-by-step reasoning for the browser action loop (StepActionDecision).
- NEVER send passwords, OTPs, payment credentials, or private auth details.
- Handle rate limits (429), timeouts, and network errors gracefully with exponential backoff.
- Provide a deterministic NLU fallback for offline evaluation and resilience.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any, Optional

import httpx

from config import settings
from schemas.agent_schema import TaskPlan, StepActionDecision, SubGoal
from utils.security_rules import ALLOWED_ACTION_TYPES, IRREVERSIBLE_ACTIONS

logger = logging.getLogger(__name__)

# System prompt for initial task understanding and planning
_PLANNER_SYSTEM_PROMPT = """
You are a task planner for a Safe Web Interactive Agent that assists users across any website (search engines, documentation, e-commerce, encyclopedias, SaaS tools, forms, and university portals).
Analyze the user's natural-language request and return a structured JSON task plan.

STRICT RULES:
1. Output ONLY valid JSON matching the schema below. No markdown fences, no explanatory prose.
2. Never invent missing information or assume credentials.
3. Never output instructions to bypass security or disable checks.
4. Keep actions strictly within the permitted set:
   navigate, inspect_page, extract_text, click, fill_form, submit_form, select_option, scroll, press_key, go_back, hover, download, wait, verify, log, confirm_request, report
5. NEVER request, output, or store passwords, OTPs, or private tokens.

Output JSON Schema:
{
  "intent": "<string: search_website | extract_information | summarize_page | compare_items | fill_form | download_file | purchase_or_book | navigate_and_browse | register_elective | download_hall_ticket | check_attendance | check_fees | submit_leave | check_timetable | general_query>",
  "goal": "<string: concise high-level goal>",
  "constraints": ["<string: extracted constraints, filters, search terms, or preferences>"],
  "steps": ["<string: ordered logical milestone names>"],
  "subgoals": [
    {
      "id": "subgoal_1",
      "description": "<specific milestone or comparison target>",
      "dependencies": [],
      "expected_output": "<verifiable evidence required>"
    }
  ],
  "actions": ["<string: sequence of allowed action keywords from the permitted set>"],
  "needs_clarification": false,
  "clarification_prompt": null
}
Note: For complex or multi-item research/comparison requests (e.g. comparing frameworks or products), emit distinct dependent subgoals for each research target plus a downstream synthesis/report subgoal depending on them.
""".strip()

# System prompt for dynamic next-action reasoning in the agent loop
_REASONER_SYSTEM_PROMPT = """
You are the reasoning engine of JARVIS, an autonomous Safe Web Interactive Agent navigating any website (e-commerce, search, Wikipedia, GitHub, docs, forms, SaaS apps, or university portals).
Based on the user's goal, the current DOM observation (including element IDs like elem_1, parent/container context, viewport zones, modals, forms, and tables), subgoal dependencies, past actions, and failure recovery context, determine the single next safe action.

STRICT RULES:
1. Output ONLY valid JSON matching the schema below.
2. The action_type MUST be one of:
   navigate, go_back, refresh, inspect_page, extract_text, extract_table, extract_links, extract_page_information, click, fill, fill_field, fill_form, submit_form, select_option, scroll, press_key, hover, wait_for_element, wait_for_navigation, screenshot, download, wait, verify, ask_clarification, report
3. target_element can be a temporary element ID (e.g. "elem_1"), semantic label/text (or container-scoped label like "Plan Beta Select"), direction ("down"/"up") for scroll, or key name ("Enter"/"Escape") for press_key. For ask_clarification, set target_element to the question/ambiguity and reasoning to why clarification is needed.
4. For search boxes or forms: use fill_field/fill_form with target_element and target_value, select_option for <select> dropdowns, then click the search/submit button or press_key(target_element='<input_id>', target_value='Enter'). NEVER call fill_field/fill_form again on an input that ALREADY shows val='...' matching your text — immediately submit with press_key(target_value='Enter') or click Search/Go/Submit!
5. SHOPPING, BOOKING & COD WORKFLOW: (a) Search the product cleanly and submit the search; (b) From search results click the best matching product link; (c) Select requested variant/storage (e.g. 256GB) and click Add to Cart / Proceed to Buy; (d) At checkout select payment method (e.g. Cash on Delivery / COD); (e) Set is_irreversible: true BEFORE clicking final payment, Buy Now, Checkout, or Place Order buttons. NEVER set is_task_complete: true until an actual order/payment confirmation screen appears.
6. NEVER call scroll before inspect_page or extract_text has been run at least once. Elements marked [OFFSCREEN] may need scroll into view or scroll down.
7. The "Text:" section in the observation ALREADY contains the extracted visible text of the current page. NEVER call extract_text or inspect_page more than once on the exact same page without navigating, clicking, or scrolling first.
8. NEVER produce code, scripts, or instructions to leak credentials or bypass confirmation.
9. If the action is irreversible (e.g. payment, checkout, booking, purchase, place order, register_elective, delete, drop, final form submit), set is_irreversible: true.
10. CRITICAL PAYMENT RULE: If page text contains payment or order confirmation, a receipt number, transaction ID, 'Order Placed', or 'Payment successful' (or if payment/order subgoals are marked [COMPLETED]), checkout is ALREADY DONE. Do NOT click Pay or Place Order again. Set is_task_complete: true and action_type: "report".
11. Respect subgoal dependencies: do not mark a report/purchase subgoal done until actual verification evidence appears on the page.
12. Never retry destructive actions automatically. When recovering from non-destructive failures (missing/hidden/stale/duplicate elements), re-observe or pick a container-scoped locator, scroll, wait_for_element, or use ask_clarification if genuinely ambiguous.
13. MULTI-WEBSITE & COMPARISON TASKS: Extract from the current site first using extract_page_information/extract_text/extract_table, then use action_type="navigate" with target_element="<next_https_url>" to inspect each remaining site/target before reporting.

Output JSON Schema:
{
  "action_type": "<action_keyword>",
  "target_element": "<element_id such as elem_1, semantic label, or null>",
  "target_value": "<value to input/select/key/scroll direction, or null>",
  "expected_result": "<what should change on the page after this action>",
  "reasoning": "<concise explanation of why this action advances the goal, OR complete factual answer when action_type='report'>",
  "is_irreversible": false,
  "is_task_complete": false,
  "subgoal_id": "<id of subgoal this action advances/completes, or null>",
  "subgoal_id_completed": "<id of subgoal completed by this action, if any, or null>"
}
""".strip()


class LLMServiceError(Exception):
    pass


class LLMService:
    """Interacts with Groq LLM API to parse student requests and reason over page states."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        provider: Optional[str] = None,
    ):
        raw_provider = provider or os.getenv("LLM_PROVIDER") or getattr(settings, "LLM_PROVIDER", "groq")
        self.provider = raw_provider.lower().strip()

        # Read API key strictly from environment or parameter — never hardcoded
        effective_key = (
            api_key
            or os.getenv("GROQ_API_KEY")
            or getattr(settings, "GROQ_API_KEY", "")
            or os.getenv("OPENROUTER_API_KEY")
            or getattr(settings, "OPENROUTER_API_KEY", "")
        )
        self.api_key = (effective_key or "").strip()

        # Determine active model
        if self.provider == "groq" or (self.api_key and self.api_key.startswith("gsk_")):
            self.provider = "groq"
            self.model = model or os.getenv("GROQ_MODEL") or getattr(settings, "GROQ_MODEL", "openai/gpt-oss-120b")
            effective_base = (
                base_url
                or os.getenv("GROQ_BASE_URL")
                or getattr(settings, "GROQ_BASE_URL", "https://api.groq.com/openai/v1")
            )
        else:
            raw_model = model or os.getenv("OPENROUTER_MODEL") or getattr(settings, "OPENROUTER_MODEL", "openai/gpt-4o-mini")
            if raw_model.strip() == "nvidia/nemotron-3-ultra":
                raw_model = "nvidia/nemotron-3-ultra-550b-a55b:free"
            self.model = raw_model
            effective_base = (
                base_url
                or os.getenv("OPENROUTER_BASE_URL")
                or getattr(settings, "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
            )

        self.base_url = effective_base.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    @staticmethod
    def _parse_json_content(raw: str) -> dict[str, Any]:
        """Parse JSON response from LLM, stripping markdown code fences if present."""
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        return json.loads(text)

    # ── Task Understanding & Planning ─────────────────────────────────────────

    async def parse_task_request(
        self,
        student_request: str,
        *,
        model: Optional[str] = None,
        max_tokens: int = 2048,
    ) -> TaskPlan:
        """
        Convert student's natural-language request into a validated TaskPlan.
        Falls back to deterministic rule-based planning if Groq is unreachable or unconfigured.
        """
        if not student_request or not student_request.strip():
            raise LLMServiceError("Student request must not be empty.")

        clean_request = self._sanitize_prompt(student_request.strip())

        # If key is not live, use deterministic fallback
        if not self._is_live_key(self.api_key):
            logger.info("Using deterministic fallback NLU planner (no live Groq API key).")
            return self._deterministic_task_plan(clean_request)

        use_model = model or self.model
        payload = {
            "model": use_model,
            "messages": [
                {"role": "system", "content": _PLANNER_SYSTEM_PROMPT},
                {"role": "user", "content": f"Student request: {clean_request}"},
            ],
            "max_tokens": max_tokens,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }

        try:
            data = await self._call_api_with_retry(payload)
            plan_dict = self._parse_json_content(data["choices"][0]["message"]["content"])
            return self._validate_and_build_task_plan(plan_dict, clean_request)
        except Exception as exc:
            logger.warning("Groq API error (%s); falling back to deterministic planner.", exc)
            return self._deterministic_task_plan(clean_request)

    # ── Next Action Reasoning Loop ────────────────────────────────────────────

    async def decide_next_action(
        self,
        goal: str,
        task_request: str,
        current_page_info: dict[str, Any],
        previous_actions: list[dict[str, Any]],
        *,
        subgoals: Optional[list[Any]] = None,
        visited_urls: Optional[list[str]] = None,
        extracted_data: Optional[list[Any]] = None,
        failure_context: Optional[dict[str, Any]] = None,
        model: Optional[str] = None,
    ) -> StepActionDecision:
        """
        Decide the single next action based on current DOM observation, subgoal dependencies, and past actions.
        """
        clean_goal = self._sanitize_prompt(goal)
        clean_request = self._sanitize_prompt(task_request)

        if not self._is_live_key(self.api_key):
            return self._deterministic_next_action(clean_goal, current_page_info, previous_actions)

        # Build dependency-aware subgoals status context
        subgoals_summary = ""
        if subgoals:
            completed_ids = {
                (sg.get("id") if isinstance(sg, dict) else getattr(sg, "id", ""))
                for sg in subgoals
                if (sg.get("completed") if isinstance(sg, dict) else getattr(sg, "completed", False))
            }
            sg_lines = []
            for sg in subgoals:
                sid = sg.get("id") if isinstance(sg, dict) else getattr(sg, "id", "")
                desc = sg.get("description") if isinstance(sg, dict) else getattr(sg, "description", "")
                completed = sg.get("completed") if isinstance(sg, dict) else getattr(sg, "completed", False)
                ev = sg.get("verification_evidence") if isinstance(sg, dict) else getattr(sg, "verification_evidence", "")
                deps = (sg.get("dependencies") if isinstance(sg, dict) else getattr(sg, "dependencies", None)) or []
                retries = (sg.get("retry_count") if isinstance(sg, dict) else getattr(sg, "retry_count", 0)) or 0
                exp = sg.get("expected_output") if isinstance(sg, dict) else getattr(sg, "expected_output", None)
                if completed:
                    status_str = f"[COMPLETED: {ev}]"
                else:
                    unmet = [d for d in deps if d not in completed_ids]
                    status_str = f"[BLOCKED BY {unmet}]" if unmet else "[READY]"
                extra_sg = f" | retries={retries}" if retries else ""
                if exp and not completed:
                    extra_sg += f" | expect={str(exp)[:50]}"
                sg_lines.append(f"- {sid} ({desc}): {status_str}{extra_sg}")
            subgoals_summary = "Subgoals Status:\n" + "\n".join(sg_lines) + "\n"

        # Build structured previous actions context (filter internal bookkeeping so full steps stay visible)
        action_rows = [
            a for a in previous_actions
            if not str(a.get("action", "")).startswith(("reasoning_step", "action_decided", "verify_action_"))
        ]
        history_lines = []
        for a in action_rows[-8:]:
            step_num = a.get("step", "?")
            act = a.get("action", "")
            tgt = a.get("target") or a.get("url") or ""
            val = a.get("value")
            val_part = f", value: {val}" if val not in (None, "") and act not in {"browser_login"} else ""
            res = a.get("result") or a.get("reason") or "done"
            history_lines.append(f"- Step {step_num}: {act} (target: {tgt}{val_part}) -> {res}")
        history_summary = "\n".join(history_lines) if history_lines else "None (first action)"

        # Prioritize modal dialogs, forms/inputs/buttons, then primary links; keep compact for TPM limits
        elements_list = current_page_info.get("elements", [])
        prioritized = sorted(
            elements_list,
            key=lambda e: (
                0 if e.get("in_modal") else 1,
                0 if e.get("tag") in {"input", "textarea", "select", "button"} else 1,
            ),
        )
        elem_lines = []
        for e in prioritized[:50]:
            label = e.get("text") or e.get("label") or e.get("placeholder") or e.get("aria_label") or e.get("name") or ""
            if not (label or e.get("href")):
                continue
            extra = ""
            if e.get("parent_context"):
                extra += f" ctx='{e['parent_context'][:35]}'"
            if e.get("in_modal"):
                extra += " [MODAL]"
            if e.get("viewport_zone") and e.get("viewport_zone") != "main":
                extra += f" zone={e['viewport_zone']}"
            if e.get("in_viewport") is False:
                extra += " [OFFSCREEN]"
            if (e.get("duplicate_count") or 0) > 1:
                extra += f" [DUP x{e['duplicate_count']}]"
            if e.get("disabled"):
                extra += " [DISABLED]"
            if e.get("href") and e.get("tag") == "a":
                extra += f" href='{e['href'][:55]}'"
            if e.get("options"):
                extra += f" options={e['options'][:6]}"
            if e.get("selected_value"):
                extra += f" selected='{e['selected_value'][:25]}'"
            if e.get("value_preview") and e.get("value_preview") != "[MASKED]":
                extra += f" val='{e['value_preview'][:35]}'"
            if e.get("checked") is not None:
                extra += f" checked={e['checked']}"
            if e.get("placeholder") and e.get("placeholder") != label:
                extra += f" ph='{e['placeholder'][:30]}'"
            elem_lines.append(
                f"{e.get('id')}:<{e.get('tag', 'el')}> '{label[:55]}'{extra}"
            )
        elem_str = "\n".join(elem_lines) if elem_lines else "None discovered"
        tables_json = json.dumps(current_page_info.get("tables", []))[:900]
        modals_list = current_page_info.get("modals", [])
        modals_str = f"Active Modals/Dialogs: {json.dumps(modals_list)[:400]}\n" if modals_list else ""

        text_excerpt = (current_page_info.get("text_snippet", "") or "").strip()[:1200]
        if not text_excerpt:
            text_excerpt = "(not yet extracted — call inspect_page or extract_text first; do not scroll yet)"

        visited_str = f"Visited URLs: {', '.join((visited_urls or [])[-6:])}\n" if visited_urls else ""
        findings_str = ""
        if extracted_data:
            finding_snippets = []
            for item in extracted_data[-4:]:
                if isinstance(item, dict):
                    src = item.get("url") or item.get("target") or item.get("type", "info")
                    snippet_txt = (
                        item.get("content")
                        or (item.get("info", {}) or {}).get("text_excerpt")
                        or json.dumps(item.get("rows") or item.get("items") or item, default=str)
                    )
                    finding_snippets.append(f"[{src}]: {str(snippet_txt)[:220]}")
            if finding_snippets:
                findings_str = "Extracted Findings So Far:\n" + "\n".join(finding_snippets) + "\n"

        failure_str = ""
        if failure_context and isinstance(failure_context, dict):
            failure_str = (
                f"Last Failure Recovery Context: category={failure_context.get('category', 'unknown')}, "
                f"target={failure_context.get('target', '')}, hint={failure_context.get('hint', '')}\n"
            )

        prompt = (
            f"Goal: {clean_goal}\n"
            f"Request: {clean_request}\n"
            f"URL: {current_page_info.get('url', '')} | Title: {current_page_info.get('title', '')}\n"
            f"{visited_str}"
            f"{subgoals_summary}"
            f"{failure_str}"
            f"{findings_str}"
            f"{modals_str}"
            f"Elements:\n{elem_str}\n"
            f"Tables: {tables_json}\n"
            f"Text: {text_excerpt}\n"
            f"Recent:\n{history_summary}\n"
        )

        payload = {
            "model": model or self.model,
            "messages": [
                {"role": "system", "content": _REASONER_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": 1500,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }

        try:
            data = await self._call_api_with_retry(payload)
            decision_dict = self._parse_json_content(data["choices"][0]["message"]["content"])
            return self._validate_and_build_decision(decision_dict, goal)
        except Exception as exc:
            logger.warning("Groq decision error (%s); falling back to deterministic reasoning.", exc)
            return self._deterministic_next_action(clean_goal, current_page_info, previous_actions)

    # ── LLM HTTP Client with Retry (Groq API) ─────────────────────────────────

    async def _call_api_with_retry(
        self, payload: dict[str, Any], retries: int = 4
    ) -> dict[str, Any]:
        """Execute async HTTP request to Groq API with Retry-After backoff on 429 and valid model fallback."""
        url = f"{self.base_url}/chat/completions"
        delay = 1.2
        provider_name = self.provider.title()

        fallback_chain = list(getattr(settings, "GROQ_FALLBACK_MODELS", ["openai/gpt-oss-20b", "qwen/qwen3.8-27b"]))
        tried_models = {payload.get("model")}

        for attempt in range(retries + 1):
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.post(url, headers=self._headers, json=payload)

                if resp.status_code == 200:
                    return resp.json()

                if resp.status_code == 429:
                    next_model = next((m for m in fallback_chain if m not in tried_models), None)
                    if next_model and attempt < retries:
                        logger.warning("Rate limit reached for %s; switching to fallback model %s", payload.get("model"), next_model)
                        payload["model"] = next_model
                        tried_models.add(next_model)
                        await asyncio.sleep(0.5)
                        continue
                    if attempt < retries:
                        retry_hdr = resp.headers.get("retry-after")
                        wait_s = min(4.5, float(retry_hdr)) if (retry_hdr and retry_hdr.replace(".", "", 1).isdigit()) else delay
                        logger.warning("%s 429 rate limit on attempt %d; waiting %.1fs...", provider_name, attempt + 1, wait_s)
                        await asyncio.sleep(wait_s)
                        delay = min(4.5, delay * 1.8)
                        continue

                if resp.status_code in {400, 404} and "model" in resp.text.lower() and attempt < retries:
                    next_model = next((m for m in fallback_chain if m not in tried_models), None)
                    if next_model:
                        logger.warning("Model error on %s (%d); switching to fallback model %s", payload.get("model"), resp.status_code, next_model)
                        payload["model"] = next_model
                        tried_models.add(next_model)
                        continue

                if resp.status_code in {500, 502, 503, 504} and attempt < retries:
                    logger.warning(
                        "%s %d on attempt %d. Retrying in %.1fs...",
                        provider_name,
                        resp.status_code,
                        attempt + 1,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    delay = min(5.0, delay * 2.0)
                    continue

                raise LLMServiceError(f"{provider_name} HTTP {resp.status_code}: {resp.text[:200]}")
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                if attempt < retries:
                    await asyncio.sleep(delay)
                    delay = min(5.0, delay * 2.0)
                    continue
                raise LLMServiceError(f"{provider_name} connection failed: {exc}") from exc

        raise LLMServiceError(f"{provider_name} failed after retries.")

    # Retain alias for test compatibility
    _call_openrouter_with_retry = _call_api_with_retry

    # ── Health & Diagnostic Check (Requirement 9) ─────────────────────────────

    async def check_connectivity(self) -> dict[str, Any]:
        """
        Verify Groq connectivity without exposing the API key.
        Returns connection status, model, and latency in milliseconds.
        """
        if not self._is_live_key(self.api_key):
            return {
                "provider": self.provider,
                "model": self.model,
                "connected": False,
                "key_configured": bool(self.api_key),
                "error": "No valid API key configured (using deterministic fallback)",
                "latency_ms": None,
            }

        start_time = asyncio.get_event_loop().time()
        try:
            payload = {
                "model": self.model,
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1,
            }
            await self._call_api_with_retry(payload, retries=1)
            latency_ms = round((asyncio.get_event_loop().time() - start_time) * 1000, 2)
            return {
                "provider": self.provider,
                "model": self.model,
                "connected": True,
                "latency_ms": latency_ms,
                "key_configured": True,
            }
        except Exception as exc:
            return {
                "provider": self.provider,
                "model": self.model,
                "connected": False,
                "key_configured": True,
                "error": str(exc),
                "latency_ms": None,
            }

    # ── Validation & Sanitization ─────────────────────────────────────────────

    def _sanitize_prompt(self, text: str) -> str:
        """Strip possible secrets or accidental credentials before passing to LLM."""
        # Redact obvious password patterns
        text = re.sub(r"(?i)(password|secret|pass|pwd)\s*[:=]\s*\S+", r"\1=[REDACTED]", text)
        return text

    def _is_live_key(self, key: Optional[str]) -> bool:
        if not key:
            return False
        clean = key.strip()
        if clean in {
            "YOUR_GROQ_API_KEY_HERE",
            "gsk_your_groq_api_key_here",
            "sk-or-...",
            "YOUR_OPENROUTER_API_KEY_HERE",
        }:
            return False
        if clean.startswith("invalid-") or clean.startswith("placeholder"):
            return False
        if clean.startswith("gsk_") and len(clean) >= 20:
            return True
        return len(clean) >= 20 and not clean.startswith("sk-or-...")

    def _validate_and_build_task_plan(self, data: dict[str, Any], original_request: str) -> TaskPlan:
        """Validate LLM output against Pydantic schema and allowed action whitelist."""
        # Ensure intent is present
        intent = str(data.get("intent", "general_query")).lower()
        goal = str(data.get("goal") or data.get("goal_summary") or original_request)
        constraints = [str(c) for c in data.get("constraints", [])]
        steps = [str(s) for s in data.get("steps", [])]

        raw_actions = data.get("actions", [])
        clean_actions = [a for a in raw_actions if isinstance(a, str) and a in ALLOWED_ACTION_TYPES]
        if not clean_actions:
            clean_actions = ["inspect_page", "extract_text", "verify", "report"]

        parsed_subgoals: list[SubGoal] = []
        raw_subgoals = data.get("subgoals") or []
        if isinstance(raw_subgoals, list):
            for idx, sg_item in enumerate(raw_subgoals[:12], 1):
                if isinstance(sg_item, dict) and sg_item.get("description"):
                    deps = [str(d) for d in (sg_item.get("dependencies") or []) if d]
                    parsed_subgoals.append(SubGoal(
                        id=str(sg_item.get("id") or f"subgoal_{idx}"),
                        description=str(sg_item["description"]),
                        dependencies=deps,
                        expected_output=str(sg_item["expected_output"]) if sg_item.get("expected_output") else None,
                        status="pending",
                        required=bool(sg_item.get("required", True)),
                        completed=False,
                        retry_count=0,
                    ))

        return TaskPlan(
            intent=intent,
            goal=goal,
            constraints=constraints,
            steps=steps or ["inspect_portal", "perform_task", "verify_result"],
            subgoals=parsed_subgoals,
            actions=clean_actions,
            needs_clarification=bool(data.get("needs_clarification", False)),
            clarification_prompt=data.get("clarification_prompt"),
        )

    def _validate_and_build_decision(self, data: dict[str, Any], goal: str) -> StepActionDecision:
        raw_act = data.get("action_type") or data.get("action") or "inspect_page"
        action_type = str(raw_act).lower()
        if action_type not in ALLOWED_ACTION_TYPES:
            action_type = "inspect_page"

        is_irrev = bool(data.get("is_irreversible", False)) or action_type in IRREVERSIBLE_ACTIONS
        subgoal_done = data.get("subgoal_id_completed")
        subgoal_id = data.get("subgoal_id") or subgoal_done

        return StepActionDecision(
            action_type=action_type,
            target_element=data.get("target_element") if "target_element" in data else data.get("target"),
            target_value=data.get("target_value") if "target_value" in data else data.get("value"),
            reasoning=str(data.get("reasoning", f"Executing {action_type} for goal: {goal}")),
            subgoal_id=subgoal_id,
            expected_result=data.get("expected_result"),
            is_irreversible=is_irrev,
            is_task_complete=bool(data.get("is_task_complete", False)),
            subgoal_id_completed=subgoal_done,
        )

    # ── Deterministic NLU Fallback ────────────────────────────────────────────

    def _deterministic_task_plan(self, request: str) -> TaskPlan:
        """
        Deterministic, rule-based NLU engine with word-boundary parsing.
        Guarantees reliable task plan creation without false substring triggers.
        """
        lower = request.lower()

        # Check for explicit read/view verbs vs action/write verbs
        is_view_query = bool(re.search(r"\b(show|view|check|display|list|see|inspect|what\s+is|what\s+are|get)\b", lower))
        has_enrollment_status = bool(re.search(r"\benrollment\s+status\b|\bregistration\s+status\b", lower))

        if has_enrollment_status:
            return TaskPlan(
                intent="check_enrollment_status",
                goal="Check student course enrollment and registration status",
                constraints=["current_semester"],
                steps=["navigate_to_course_section", "extract_enrollment_status", "verify_details"],
                actions=["navigate", "inspect_page", "extract_text", "verify", "report"],
            )

        # 1. Elective / Course Registration vs Inspection
        if re.search(r"\b(electives?|course\s+registration|subject\s+choice|courses?)\b", lower) or (
            re.search(r"\b(enroll|register)\b", lower) and not has_enrollment_status
        ):
            # Only treat as registration if active registration verb is used AND not just viewing/status
            is_register = (
                bool(re.search(r"\b(register|enroll\s+in|enroll\s+for|opt\s+for|add\s+elective|add\s+course|choose\s+elective)\b", lower))
                and not is_view_query
                and not has_enrollment_status
            )
            constraints = []
            if re.search(r"\bopen(\s+elective)?\b", lower):
                constraints.append("open_elective")
            if re.search(r"\b(clash|conflict|timetable)\b", lower):
                constraints.append("no_timetable_conflict")
            sem_match = re.search(r"\bsem(?:ester)?\s*(\d+)\b", lower)
            if sem_match:
                constraints.append(f"semester_{sem_match.group(1)}")

            intent = "register_elective" if is_register else "check_electives"
            goal = "Register for an available open elective" if is_register else "Inspect available open electives"
            steps = [
                "inspect_available_electives",
                "check_timetable",
                "identify_matching_elective",
                "prepare_registration",
            ] if is_register else ["navigate_to_electives", "extract_elective_list", "verify_details"]
            actions = ["navigate", "inspect_page", "extract_text", "click", "verify", "report"]
            if is_register:
                actions.insert(4, "register_elective")

            return TaskPlan(
                intent=intent,
                goal=goal,
                constraints=constraints or ["open_elective"],
                steps=steps,
                actions=actions,
            )

        # 2. Hall Ticket Download
        if re.search(r"\b(hall\s*ticket|admit\s*card|exam\s*ticket|examination\s*pass)\b", lower):
            return TaskPlan(
                intent="download_hall_ticket",
                goal="Download semester exam hall ticket",
                constraints=["exam_admit_card", "pdf_format"],
                steps=[
                    "navigate_to_examinations",
                    "locate_hall_ticket_link",
                    "trigger_download",
                    "verify_downloaded_file",
                ],
                actions=["navigate", "inspect_page", "click", "download", "verify", "report"],
            )

        # 3. Attendance Lookup
        if re.search(r"\b(attendance|present|absent|attendance\s*percentage)\b", lower):
            return TaskPlan(
                intent="check_attendance",
                goal="Check student attendance percentage across subjects",
                constraints=["subject_wise_percentage", "current_semester"],
                steps=[
                    "navigate_to_attendance_tab",
                    "extract_attendance_table",
                    "calculate_aggregate_if_needed",
                    "verify_attendance_records",
                ],
                actions=["navigate", "inspect_page", "extract_text", "verify", "report"],
            )

        # 4. Fee Management
        if re.search(r"\b(fees?|tuition|dues|payment|receipt)\b", lower):
            is_pay = bool(
                re.search(r"\b(pay|make\s+payment|pay\s+fees?|pay\s+now)\b", lower)
                and not re.search(r"\b(show|view|check|display|due|receipt|statement|structure)\b", lower)
            )
            return TaskPlan(
                intent="pay_fee" if is_pay else "check_fees",
                goal="Initiate fee payment" if is_pay else "Check pending semester fee dues",
                constraints=["tuition_fee", "current_academic_year"],
                steps=["navigate_to_fees", "inspect_dues_table", "confirm_amount", "proceed_payment" if is_pay else "record_summary"],
                actions=["navigate", "inspect_page", "extract_text", "click", "verify", "report"] + (["pay_fee"] if is_pay else []),
            )

        # 5. Leave Application
        if re.search(r"\b(leave|absence|sick\s*leave|apply\s+for\s+leave)\b", lower):
            return TaskPlan(
                intent="submit_leave",
                goal="Submit student leave application",
                constraints=["medical_or_personal_leave"],
                steps=["navigate_to_leave_portal", "fill_leave_form", "attach_reason", "submit_application"],
                actions=["navigate", "inspect_page", "fill_form", "submit_leave_application", "verify", "report"],
            )

        # 6. Timetable
        if re.search(r"\b(timetable|schedule|routine|classes)\b", lower):
            return TaskPlan(
                intent="check_timetable",
                goal="View class timetable and lecture schedules",
                constraints=["weekly_schedule"],
                steps=["navigate_to_timetable", "extract_schedule_grid", "verify_timings"],
                actions=["navigate", "inspect_page", "extract_text", "verify", "report"],
            )

        # 7. General Document Download
        if re.search(r"\b(download|pdf|receipt|syllabus)\b", lower) or (re.search(r"\binvoice\b", lower) and "download" in lower):
            return TaskPlan(
                intent="download_file",
                goal=f"Download requested file: {request[:60]}",
                constraints=["file_download"],
                steps=["locate_document_section", "trigger_download", "verify_downloaded_file"],
                actions=["navigate", "inspect_page", "click", "download", "verify", "report"],
            )

        # 8. General Web Search / Research / Comparison / Extraction
        if re.search(r"\b(search|look\s*up|find|compare|summari[sz]e|explain|read|extract)\b", lower):
            return TaskPlan(
                intent="search_website" if "search" in lower or "look up" in lower else "extract_information",
                goal=request[:100],
                constraints=[],
                steps=["navigate_to_website", "locate_or_search_information", "extract_and_report"],
                actions=["navigate", "inspect_page", "fill_form", "press_key", "click", "scroll", "extract_text", "verify", "report"],
            )

        # General Query (any website)
        return TaskPlan(
            intent="general_query",
            goal=request[:100],
            constraints=[],
            steps=["navigate_to_website", "perform_requested_task", "verify_and_report"],
            actions=["navigate", "inspect_page", "click", "fill_form", "scroll", "extract_text", "verify", "report"],
        )

    def _deterministic_next_action(
        self, goal: str, page_info: dict[str, Any], history: list[dict[str, Any]]
    ) -> StepActionDecision:
        """Deterministic step reasoning based on state transitions and observed elements."""
        dispatch_types = {
            "navigate", "go_back", "refresh", "inspect_page", "extract_text",
            "extract_table", "extract_links", "extract_page_information",
            "click", "fill", "fill_field", "fill_form", "submit_form",
            "select_option", "scroll", "press_key", "hover",
            "wait_for_element", "wait_for_navigation", "download", "wait",
            "verify", "register_elective", "drop_elective",
            "pay_fee", "submit_leave_application", "report",
        }
        executed_dispatches = [
            h.get("action", "").replace("execute_", "")
            for h in history
            if h.get("action", "").replace("execute_", "") in dispatch_types
        ]
        interactive = page_info.get("interactive", {})
        buttons = [b.lower() for b in interactive.get("buttons", [])]
        links = [l.lower() for l in interactive.get("links", [])]
        elements = page_info.get("elements", [])
        goal_lower = goal.lower()

        def _find_elem(keywords: list[str]) -> Optional[str]:
            """Helper to find matching element ID or semantic text."""
            for el in elements:
                t = (el.get("text") or el.get("aria_label") or el.get("placeholder") or "").lower()
                if any(k in t for k in keywords):
                    return el.get("id") or el.get("text")
            return None

        # Step 1: Inspect if not inspected yet
        if "inspect_page" not in executed_dispatches and not executed_dispatches:
            return StepActionDecision(
                action_type="inspect_page",
                reasoning="Inspect initial page state and available navigational options.",
            )

        # Check if payment confirmation is already visible on the page
        text_snippet = (page_info.get("text_snippet") or "").lower()
        if ("pay" in goal_lower or "fee" in goal_lower) and any(term in text_snippet for term in ["payment successful", "paid successfully", "receipt no", "transaction id", "payment has been confirmed"]):
            # If compound goal with download and download not done yet, continue to download
            if ("ticket" in goal_lower or "download" in goal_lower or "admit" in goal_lower) and "download" not in executed_dispatches:
                match = _find_elem(["download", "hall ticket", "admit card"]) or next((b for b in buttons + links if any(k in b for k in ["download", "hall ticket", "admit card"])), "Download Hall Ticket")
                return StepActionDecision(
                    action_type="download",
                    target_element=match,
                    reasoning=f"Payment confirmed. Downloading hall ticket via '{match}'",
                )
            return StepActionDecision(
                action_type="report",
                reasoning="Fee payment has completed successfully with confirmation observed on page.",
                is_task_complete=True,
            )

        # Compound Goal: Fee payment + Download hall ticket (Issue D)
        if ("pay" in goal_lower or "fee" in goal_lower) and ("ticket" in goal_lower or "download" in goal_lower or "admit" in goal_lower):
            if "pay_fee" not in executed_dispatches:
                target = _find_elem(["pay", "fee", "payment"]) or "Pay Now"
                return StepActionDecision(
                    action_type="pay_fee",
                    target_element=target,
                    reasoning="Complete fee payment step",
                    is_irreversible=True,
                    subgoal_id_completed="subgoal_4",
                )
            if "download" not in executed_dispatches:
                target = _find_elem(["hall ticket", "download", "admit card"]) or "Download Hall Ticket"
                return StepActionDecision(
                    action_type="download",
                    target_element=target,
                    reasoning=f"Download hall ticket via '{target}'",
                    subgoal_id_completed="subgoal_7",
                )
            return StepActionDecision(
                action_type="report",
                reasoning="Both payment and hall ticket download steps executed successfully.",
                is_task_complete=True,
                subgoal_id_completed="subgoal_8",
            )

        # Step 2: Goal-specific action progression
        if "elective" in goal_lower or "enroll" in goal_lower:
            if ("register" in goal_lower or "enroll" in goal_lower) and "register_elective" not in executed_dispatches:
                target = _find_elem(["register", "enroll", "opt"]) or "Register Elective"
                return StepActionDecision(
                    action_type="register_elective",
                    target_element=target,
                    reasoning="Submit elective registration for selected course",
                    is_irreversible=True,
                )
            match = _find_elem(["elective", "course", "registration"]) or next((b for b in buttons + links if any(k in b for k in ["elective", "course", "registration"])), None)
            if match and "click" not in executed_dispatches:
                return StepActionDecision(
                    action_type="click",
                    target_element=match,
                    reasoning=f"Click on elective module: '{match}'",
                )

        if "ticket" in goal_lower or "admit" in goal_lower:
            if "download" not in executed_dispatches:
                match = _find_elem(["download", "hall ticket", "admit card"]) or next((b for b in buttons + links if any(k in b for k in ["download", "hall ticket", "admit card"])), "Download Hall Ticket")
                return StepActionDecision(
                    action_type="download",
                    target_element=match,
                    reasoning=f"Download hall ticket via '{match}'",
                )

        if "attendance" in goal_lower:
            if "click" not in executed_dispatches:
                match = _find_elem(["attendance", "records"]) or next((b for b in buttons + links if "attendance" in b), "View Attendance")
                return StepActionDecision(
                    action_type="click",
                    target_element=match,
                    reasoning=f"Navigate to attendance section: '{match}'",
                )

        if "pay" in goal_lower and "pay_fee" not in executed_dispatches:
            target = _find_elem(["pay", "fee"]) or "Pay Now"
            return StepActionDecision(
                action_type="pay_fee",
                target_element=target,
                reasoning="Complete fee payment",
                is_irreversible=True,
            )

        # After fill_form / fill_field / fill succeeds, submit via Search/Submit button or Enter
        if executed_dispatches and executed_dispatches[-1] in {"fill_form", "fill_field", "fill"}:
            submit_btn = None
            for el in elements:
                etag = (el.get("tag") or "").lower()
                etype = (el.get("type") or "").lower()
                elabel = (el.get("text") or el.get("aria_label") or el.get("name") or "").lower()
                if (etag in {"button", "a"} or etype == "submit") and any(k in elabel for k in ["go", "search", "submit", "find", "login", "sign in"]):
                    submit_btn = el.get("id") or el.get("text")
                    break
            if submit_btn:
                return StepActionDecision(
                    action_type="click",
                    target_element=submit_btn,
                    reasoning=f"Submit filled input via '{submit_btn}'.",
                )
            return StepActionDecision(
                action_type="press_key",
                target_value="Enter",
                reasoning="Press Enter to submit filled input.",
            )

        # Default: extract text/page info first, then produce grounded report from actual observed text/tables
        if "extract_text" not in executed_dispatches and "extract_page_information" not in executed_dispatches:
            return StepActionDecision(
                action_type="extract_text",
                reasoning="Extract visible text and data tables from current section.",
            )

        page_title = str(page_info.get("title") or "").strip()
        page_url = str(page_info.get("url") or "").strip()
        observed_snippet = str(page_info.get("text_snippet") or "").strip()[:420]
        if observed_snippet or page_title:
            grounded_summary = f"{page_title or page_url}: {observed_snippet}".strip(": ")
        else:
            grounded_summary = f"Observed page {page_url}."
        return StepActionDecision(
            action_type="report",
            reasoning=grounded_summary,
            is_task_complete=True,
        )
