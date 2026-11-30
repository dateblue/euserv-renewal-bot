#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
EUserv read-only diagnostic.

- Uses the existing RenewalBot login / CAPTCHA / 2FA / Gmail-PIN flow.
- Reads the contract list and the exact "extend contract" page link.
- Performs GET requests only.
- NEVER calls RenewalBot._renew() and NEVER submits a renewal form.
- Writes a text report and sanitized HTML artifacts for inspection.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit, parse_qsl, urlencode

from bs4 import BeautifulSoup

import Euserv_Renewal as renewal


CONTRACT_ID = "441110"
REPORT_PATH = Path("euserv_diagnostic.txt")
LIST_HTML_PATH = Path("euserv_page_sanitized.html")
DETAIL_HTML_PATH = Path("euserv_contract_detail_sanitized.html")
EXTEND_HTML_PATH = Path("euserv_extend_page_sanitized.html")


def redact_text(value: str) -> str:
    """Remove common personal identifiers from text included in reports."""
    value = value or ""
    value = re.sub(
        r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",
        "[EMAIL REDACTED]",
        value,
        flags=re.I,
    )
    value = re.sub(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "[IP REDACTED]",
        value,
    )
    return value


def sanitize_html(
    html: str,
    session_id: str | None,
    username: str | None,
) -> str:
    """Sanitize HTML before uploading it as a GitHub Actions artifact."""
    if session_id:
        html = html.replace(session_id, "[SESSION REDACTED]")
    if username:
        html = html.replace(username, "[EMAIL REDACTED]")

    soup = BeautifulSoup(html, "html.parser")

    # Remove scripts and inline event handlers.
    for tag in soup.find_all("script"):
        tag.decompose()

    for tag in soup.find_all(True):
        for attr in list(tag.attrs):
            attr_lower = str(attr).lower()

            if attr_lower.startswith("on"):
                del tag.attrs[attr]
                continue

            if any(
                key in attr_lower
                for key in (
                    "token",
                    "password",
                    "secret",
                    "session",
                    "sess_id",
                    "auth",
                    "pin",
                    "apikey",
                )
            ):
                tag.attrs[attr] = "[REDACTED]"
                continue

            raw_value = tag.attrs.get(attr)
            if isinstance(raw_value, list):
                tag.attrs[attr] = [redact_text(str(x)) for x in raw_value]
            elif isinstance(raw_value, str):
                tag.attrs[attr] = redact_text(raw_value)

    # Hide values in all form inputs and textareas.
    for tag in soup.find_all(["input", "textarea"]):
        if tag.name == "input" and tag.has_attr("value"):
            tag["value"] = "[FORM VALUE REDACTED]"
        elif tag.name == "textarea":
            tag.clear()
            tag.append("[FORM CONTENT REDACTED]")

    # Redact visible text too.
    for node in list(soup.find_all(string=True)):
        node.replace_with(redact_text(str(node)))

    return str(soup)


def safe_url_description(url: str) -> str:
    """Report URL path and parameter names, never session/token values."""
    parts = urlsplit(url)
    keys = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True)]
    return f"path={parts.path}; query_keys={','.join(keys) or '(none)'}"


def save_page(
    path: Path,
    html: str,
    session_id: str | None,
    username: str | None,
) -> None:
    path.write_text(
        sanitize_html(html, session_id, username),
        encoding="utf-8",
    )


def main() -> int:
    bot = renewal.RenewalBot()
    report_lines: list[str] = []
    exit_code = 0

    def log(message: str) -> None:
        message = redact_text(message)
        print(message)
        report_lines.append(message)

    try:
        config_ok, missing = bot.validate_config()
        if not config_ok:
            log("CONFIG ERROR: missing required secrets: " + ", ".join(missing))
            return 2

        log("=== EUSERV READ-ONLY DIAGNOSTIC V2 ===")
        log("Safety: GET requests only. No renewal form is submitted.")
        log("Target contract: " + CONTRACT_ID)

        # Reuse the existing, tested login flow, including CAPTCHA / 2FA / email PIN.
        bot._perform_login()
        log("LOGIN: successful")

        # 1) Read the normal contract list page.
        list_url = f"{renewal.EUSERV_BASE_URL}?sess_id={bot.sess_id}"
        list_response = bot.session.get(
            list_url,
            headers={"user-agent": renewal.USER_AGENT},
            timeout=renewal.HTTP_TIMEOUT_SECONDS,
            allow_redirects=True,
        )
        list_response.raise_for_status()

        log("--- CONTRACT LIST PAGE ---")
        log(f"HTTP status: {list_response.status_code}")
        log(f"Final URL: {safe_url_description(list_response.url)}")
        log(f"Response bytes: {len(list_response.content)}")

        list_soup = BeautifulSoup(list_response.text, "html.parser")
        title = (
            list_soup.title.get_text(" ", strip=True)
            if list_soup.title
            else "(no title)"
        )
        log("Page title: " + title)
        log(
            "Login success marker present: "
            + str(renewal.RenewalBot._is_login_success(list_response.text))
        )
        log(
            "Contract ID present in HTML: "
            + str(CONTRACT_ID in list_response.text)
        )

        selectors = [
            "#kc2_order_customer_orders_container",
            "#kc2_order_customer_orders_tab_content_0",
            "#kc2_order_customer_orders_tab_content_1",
            "#kc2_order_customer_orders_tab_content_2",
            ".kc2_order_table",
            ".kc2_content_table",
            ".td-z1-sp1-kc",
            ".kc2_order_action_container",
            ".kc2_order_upcoming_todo_row",
        ]
        log("Selector counts:")
        for selector in selectors:
            log(f"  {selector}: {len(list_soup.select(selector))}")

        # Parse the target contract row and report its visible state/action text.
        target_row = None
        for row in list_soup.select("tr"):
            if CONTRACT_ID in row.get_text(" ", strip=True):
                target_row = row
                break

        extension_href = None
        if target_row:
            log("Target contract row: FOUND")
            log("Target row text: " + target_row.get_text(" ", strip=True)[:1200])
            action = target_row.select_one(".kc2_order_action_container")
            if action:
                log("Target row action text: " + action.get_text(" ", strip=True))
            else:
                log("Target row action container: NOT FOUND")
        else:
            log("Target contract row: NOT FOUND")

        # EUserv also displays a manual extension link in the event/todo panel.
        # Follow that GET link only; do not submit any form.
        for anchor in list_soup.find_all("a", href=True):
            label = anchor.get_text(" ", strip=True).lower()
            href = str(anchor.get("href", ""))
            if (
                "extend contract" in label
                and CONTRACT_ID in href
                and "show_contract_details" in href
            ):
                extension_href = urljoin(renewal.EUSERV_ORIGIN, href)
                break

        # Save the initial page.
        save_page(
            LIST_HTML_PATH,
            list_response.text,
            bot.sess_id,
            renewal.EUSERV_USERNAME,
        )
        log(f"Saved sanitized list HTML: {LIST_HTML_PATH.name}")

        # 2) Request the contract detail view using the same parameters used by
        #    the portal's own "show contract details" navigation. This is GET only.
        detail_params = {
            "sess_id": bot.sess_id,
            "ord_no": CONTRACT_ID,
            "subaction": "choose_order",
            "choose_order_subaction": "show_contract_details",
        }
        detail_response = bot.session.get(
            renewal.EUSERV_BASE_URL,
            params=detail_params,
            headers={"user-agent": renewal.USER_AGENT},
            timeout=renewal.HTTP_TIMEOUT_SECONDS,
            allow_redirects=True,
        )
        detail_response.raise_for_status()

        detail_soup = BeautifulSoup(detail_response.text, "html.parser")
        detail_text = detail_soup.get_text(" ", strip=True)

        log("--- CONTRACT DETAILS PAGE (READ ONLY) ---")
        log(f"HTTP status: {detail_response.status_code}")
        log(f"Final URL: {safe_url_description(detail_response.url)}")
        log(f"Response bytes: {len(detail_response.content)}")
        log(
            "Contract ID present in detail HTML: "
            + str(CONTRACT_ID in detail_response.text)
        )
        log("Detail page title: " + (
            detail_soup.title.get_text(" ", strip=True)
            if detail_soup.title else "(no title)"
        ))

        # Report useful date/status/payment snippets without dumping the whole page.
        patterns = [
            r".{0,100}(?:contract period|end of contract|valid until|deactivated|extend|extension).{0,220}",
            r".{0,100}(?:payment|balance|invoice|not yet processed|order).{0,220}",
        ]
        for pattern in patterns:
            matches = re.findall(pattern, detail_text, flags=re.I)
            for match in matches[:12]:
                log("Detail text: " + match)

        save_page(
            DETAIL_HTML_PATH,
            detail_response.text,
            bot.sess_id,
            renewal.EUSERV_USERNAME,
        )
        log(f"Saved sanitized details HTML: {DETAIL_HTML_PATH.name}")

        # 3) Follow the portal's explicit "extend contract" link as a GET only.
        #    This opens the confirmation/details page but does NOT press its
        #    Extend button or submit any POST request.
        if extension_href:
            log("--- EXTENSION CONFIRMATION PAGE (GET ONLY; NO SUBMISSION) ---")
            log("Found portal link: " + safe_url_description(extension_href))
            extension_response = bot.session.get(
                extension_href,
                headers={"user-agent": renewal.USER_AGENT},
                timeout=renewal.HTTP_TIMEOUT_SECONDS,
                allow_redirects=True,
            )
            extension_response.raise_for_status()

            extension_soup = BeautifulSoup(
                extension_response.text, "html.parser"
            )
            extension_text = extension_soup.get_text(" ", strip=True)

            log(f"HTTP status: {extension_response.status_code}")
            log(f"Final URL: {safe_url_description(extension_response.url)}")
            log(f"Response bytes: {len(extension_response.content)}")
            log(
                "Contract ID present: "
                + str(CONTRACT_ID in extension_response.text)
            )

            for pattern in patterns:
                matches = re.findall(pattern, extension_text, flags=re.I)
                for match in matches[:12]:
                    log("Extension page text: " + match)

            save_page(
                EXTEND_HTML_PATH,
                extension_response.text,
                bot.sess_id,
                renewal.EUSERV_USERNAME,
            )
            log(f"Saved sanitized extension HTML: {EXTEND_HTML_PATH.name}")
        else:
            log(
                "Portal extension link for contract "
                + CONTRACT_ID
                + " was not found on the list page."
            )
            log("No extension action was attempted.")

        log("--- SAFETY SUMMARY ---")
        log("No POST request was made by this diagnostic script.")
        log("No Extend button was clicked.")
        log("No renewal was submitted.")
        log("Diagnostic completed.")

    except Exception as exc:
        exit_code = 1
        log(f"DIAGNOSTIC ERROR: {type(exc).__name__}: {exc}")

    finally:
        try:
            bot._cleanup()
        except Exception:
            pass

        REPORT_PATH.write_text(
            "\n".join(report_lines) + "\n",
            encoding="utf-8",
        )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
