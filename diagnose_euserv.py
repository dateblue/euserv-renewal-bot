#!/usr/bin/env python3
"""
Read-only EUserv diagnostic.
Logs in using the existing RenewalBot login flow, fetches the contract list page,
and records its structure. It NEVER submits an extension/renewal request.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from bs4 import BeautifulSoup

import Euserv_Renewal as renewal

REPORT = Path("euserv_diagnostic.txt")
HTML_OUT = Path("euserv_page_sanitized.html")
TARGET_CONTRACT = "441110"


def redact_text(value: str) -> str:
    value = value or ""
    value = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[EMAIL REDACTED]", value, flags=re.I)
    value = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[IP REDACTED]", value)
    return value


def sanitize_html(html: str, session_id: str | None, username: str | None) -> str:
    if session_id:
        html = html.replace(session_id, "[SESSION REDACTED]")
    if username:
        html = html.replace(username, "[EMAIL REDACTED]")

    soup = BeautifulSoup(html, "html.parser")

    # Hidden form values and sensitive attributes are not needed to inspect DOM structure.
    for tag in soup.find_all("input"):
        if tag.has_attr("value"):
            tag["value"] = "[REDACTED]"

    for tag in soup.find_all(True):
        for attr in list(tag.attrs):
            attr_name = str(attr).lower()
            if any(word in attr_name for word in ("token", "password", "secret", "session", "sess_id", "auth", "pin", "apikey")):
                tag.attrs[attr] = "[REDACTED]"
            elif isinstance(tag.attrs[attr], str):
                tag.attrs[attr] = redact_text(tag.attrs[attr])

    # Remove scripts: they are not required for selector inspection and can contain transient data.
    for tag in soup.find_all(["script"]):
        tag.decompose()

    # Redact emails and IPv4 addresses in visible text as well.
    for node in list(soup.find_all(string=True)):
        node.replace_with(redact_text(str(node)))

    return str(soup)


def main() -> int:
    bot = renewal.RenewalBot()
    lines: list[str] = []

    def log(message: str) -> None:
        safe = redact_text(message)
        print(safe)
        lines.append(safe)

    try:
        ok, missing = bot.validate_config()
        if not ok:
            log("CONFIG ERROR: missing required secrets: " + ", ".join(missing))
            return 2

        log("=== EUserv READ-ONLY DIAGNOSTIC ===")
        log("Safety: this script only logs in and performs GET requests; it does NOT call _renew().")
        bot._perform_login()
        log("LOGIN: successful")

        url = f"{renewal.EUSERV_BASE_URL}?sess_id={bot.sess_id}"
        response = bot.session.get(
            url,
            headers={"user-agent": renewal.USER_AGENT},
            timeout=renewal.HTTP_TIMEOUT_SECONDS,
            allow_redirects=True,
        )
        response.raise_for_status()

        log(f"HTTP status: {response.status_code}")
        log(f"Final URL path: {urlsplit(response.url).path}")
        log(f"Response bytes: {len(response.content)}")

        soup = BeautifulSoup(response.text, "html.parser")
        title = soup.title.get_text(" ", strip=True) if soup.title else "(no title)"
        log(f"Page title: {redact_text(title)}")
        log(f"Contains login-success marker: {renewal.RenewalBot._is_login_success(response.text)}")
        log(f"Contains target contract number {TARGET_CONTRACT}: {TARGET_CONTRACT in response.text}")

        selectors = [
            "#kc2_order_customer_orders_tab_content_1",
            "#kc2_order_customer_orders_tab_content_2",
            ".kc2_order_table",
            ".kc2_content_table",
            ".td-z1-sp1-kc",
            ".kc2_order_action_container",
            "table",
            "tr",
        ]
        log("--- Selector counts ---")
        for selector in selectors:
            log(f"{selector}: {len(soup.select(selector))}")

        log("--- Elements with order/kc2/contract in id or class ---")
        found = 0
        for tag in soup.find_all(True):
            classes = tag.get("class", [])
            if isinstance(classes, str):
                classes = [classes]
            ident = " ".join([str(tag.get("id", "")), " ".join(classes)])
            if re.search(r"order|kc2|contract", ident, re.I):
                text = redact_text(tag.get_text(" ", strip=True))
                if len(text) > 240:
                    text = text[:240] + "..."
                log(f"<{tag.name}> id={tag.get('id')} class={classes} text={text}")
                found += 1
                if found >= 80:
                    log("Stopped element listing at 80 entries.")
                    break
        if found == 0:
            log("No elements with order/kc2/contract in id/class were found.")

        log("--- Contract number context ---")
        visible_text = soup.get_text(" ", strip=True)
        pos = visible_text.find(TARGET_CONTRACT)
        if pos >= 0:
            log(redact_text(visible_text[max(0, pos - 250):pos + 500]))
        else:
            log("Target contract number not found in visible page text.")

        HTML_OUT.write_text(
            sanitize_html(response.text, bot.sess_id, renewal.EUSERV_USERNAME),
            encoding="utf-8",
        )
        log(f"Sanitized HTML saved: {HTML_OUT.name}")
        log(f"Diagnostic report saved: {REPORT.name}")
        return 0

    except Exception as exc:
        log(f"DIAGNOSTIC ERROR: {type(exc).__name__}: {exc}")
        return 1
    finally:
        try:
            bot._cleanup()
        except Exception:
            pass
        REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
