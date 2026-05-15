#!/usr/bin/env python3

import argparse
import base64
import html
import sys
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError


SAFE_HOSTS = {"labs.hackxpert.com", "www.foundit.in", "localhost", "127.0.0.1"}

BLOCKED_RESOURCE_TYPES = {
    "image",
    "media",
    "font",
    "stylesheet",
}

BLOCKED_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".otf",
)


def parse_cookie_string(raw: str):
    cookies = []
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookies.append({
            "name": name,
            "value": value.strip(),
        })
    return cookies


def build_playwright_cookies(url: str, raw_cookie_string: str):
    if not raw_cookie_string:
        return []

    domain = urlparse(url).hostname
    if not domain:
        return []

    cookies = parse_cookie_string(raw_cookie_string)
    for cookie in cookies:
        cookie["domain"] = domain
        cookie["path"] = "/"
    return cookies


def normalize_url(url: str) -> str:
    url = url.strip()
    if url.startswith("view-source:"):
        return url[len("view-source:"):].strip()
    return url


def decode_base64_text(value: str) -> str:
    try:
        return base64.b64decode(value).decode("utf-8", errors="ignore")
    except Exception as e:
        raise ValueError(f"invalid base64 input: {e}")


def decode_base64_url(value: str) -> str:
    return normalize_url(decode_base64_text(value))


def ensure_safe_target(url: str, allow_non_lab: bool = False) -> None:
    if allow_non_lab:
        return
    host = urlparse(url).hostname
    if host not in SAFE_HOSTS:
        raise ValueError(f"refusing non-lab target: {host}")


def should_block_request(route) -> bool:
    try:
        req = route.request
        rtype = req.resource_type
        url_l = req.url.lower()
        if rtype in BLOCKED_RESOURCE_TYPES:
            return True
        return url_l.endswith(BLOCKED_EXTENSIONS)
    except Exception:
        return False


def run_interactions(page, fast_mode: bool = True) -> None:
    actions = [
        lambda: page.mouse.move(300, 250),
        lambda: page.mouse.click(300, 250),
        lambda: page.keyboard.press("Tab"),
        lambda: page.keyboard.press("Enter"),
        lambda: page.keyboard.press("Space"),
        lambda: page.keyboard.press("ArrowDown"),
        lambda: page.locator("body").click(timeout=400),
        lambda: page.locator("body").hover(timeout=400),
    ]

    if not fast_mode:
        actions.extend([
            lambda: page.mouse.dblclick(300, 250),
            lambda: page.mouse.wheel(0, 100000),
            lambda: page.keyboard.press("ArrowUp"),
            lambda: page.locator("body").dblclick(timeout=400),
        ])

    for action in actions:
        try:
            action()
            page.wait_for_timeout(120 if fast_mode else 220)
        except Exception:
            pass

    try:
        page.evaluate(
            """
            () => {
                const events = [
                    "mouseover","mouseenter","mousemove","mousedown","mouseup","click",
                    "pointerdown","pointerup","pointermove",
                    "focus","blur","keydown","keyup","input","change","submit","scroll"
                ];

                const targets = Array.from(document.querySelectorAll("*")).slice(0, 120);
                if (document.body) targets.unshift(document.body);
                if (document.documentElement) targets.unshift(document.documentElement);

                for (const target of targets) {
                    if (!target) continue;

                    try { if (target.focus) target.focus(); } catch (_) {}
                    try { if (target.click) target.click(); } catch (_) {}

                    for (const type of events) {
                        try {
                            target.dispatchEvent(new Event(type, { bubbles: true, cancelable: true }));
                        } catch (_) {}

                        try {
                            target.dispatchEvent(new MouseEvent(type, {
                                bubbles: true,
                                cancelable: true,
                                clientX: 100,
                                clientY: 100,
                                button: 0
                            }));
                        } catch (_) {}

                        try {
                            target.dispatchEvent(new KeyboardEvent(type, {
                                bubbles: true,
                                cancelable: true,
                                key: "Enter"
                            }));
                        } catch (_) {}
                    }
                }

                try { window.scrollTo(0, document.body ? document.body.scrollHeight : 100000); } catch (_) {}

                const scrollTargets = document.querySelectorAll('[onscroll], textarea, div, section, article');
                for (const el of scrollTargets) {
                    try { el.scrollTop = 100000; } catch (_) {}
                    try { el.dispatchEvent(new Event('scroll', { bubbles: true, cancelable: true })); } catch (_) {}
                }
            }
            """
        )
        page.wait_for_timeout(250 if fast_mode else 500)
    except Exception:
        pass


def build_post_form_html(action_url: str, body: str) -> str:
    params = parse_qs(body, keep_blank_values=True)
    html_parts = [
        "<!doctype html><html><body>",
        f'<form id="f" method="POST" action="{html.escape(action_url, quote=True)}">'
    ]

    for key, values in params.items():
        escaped_key = html.escape(key, quote=True)
        for value in values:
            escaped_value = html.escape(value, quote=True)
            html_parts.append(
                f'<input type="hidden" name="{escaped_key}" value="{escaped_value}">'
            )

    html_parts.append("</form>")
    html_parts.append("<script>document.getElementById('f').submit();</script>")
    html_parts.append("</body></html>")
    return "".join(html_parts)


def check_trigger(
    method: str,
    url: str,
    body: str,
    timeout_ms: int,
    headed: bool,
    fast_mode: bool,
    cookies_raw: str,
) -> int:
    result = {
        "triggered": False,
        "dialog_type": None,
        "dialog_message": None,
        "reason": None,
    }

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=not headed,
            args=[
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--no-sandbox",
            ],
        )

        context = browser.new_context(ignore_https_errors=True)
        context.set_default_timeout(timeout_ms)

        cookies = build_playwright_cookies(url, cookies_raw)
        if cookies:
            context.add_cookies(cookies)

        def route_handler(route):
            if should_block_request(route):
                try:
                    route.abort()
                except Exception:
                    pass
            else:
                try:
                    route.continue_()
                except Exception:
                    pass

        context.route("**/*", route_handler)
        page = context.new_page()

        def on_dialog(dialog):
            result["triggered"] = True
            result["dialog_type"] = dialog.type
            result["dialog_message"] = dialog.message
            try:
                dialog.accept()
            except Exception:
                pass

        page.on("dialog", on_dialog)

        try:
            if method == "POST":
                page.goto("about:blank", wait_until="domcontentloaded", timeout=timeout_ms)
                page.set_content(
                    build_post_form_html(url, body),
                    wait_until="load",
                    timeout=timeout_ms,
                )
            else:
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)

            page.wait_for_timeout(500 if fast_mode else 1000)

            if not result["triggered"]:
                run_interactions(page, fast_mode=fast_mode)

            if not result["triggered"]:
                page.wait_for_timeout(500 if fast_mode else 1000)

        except PlaywrightTimeoutError:
            result["reason"] = "timeout"
        except Exception as e:
            result["reason"] = f"error: {e}"
        finally:
            try:
                page.close()
            except Exception:
                pass
            try:
                context.close()
            except Exception:
                pass
            browser.close()

    if result["triggered"]:
        print("[TRIGGERED] yes")
        print(f"[TYPE] {result['dialog_type']}")
        print(f"[MESSAGE] {result['dialog_message']}")
        return 0

    print("[TRIGGERED] no")
    if result["reason"]:
        print(f"[REASON] {result['reason']}")
    return 1


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", help="direct URL")
    ap.add_argument("-b", "--b64", help="base64 encoded URL")
    ap.add_argument("--method", choices=["GET", "POST"], default="GET")
    ap.add_argument("--body", default="", help="POST body")
    ap.add_argument("--body-b64", default="", help="base64 encoded POST body")
    ap.add_argument("--cookies", default="", help='cookie string like: "session=abc; token=xyz"')
    ap.add_argument("--timeout", type=int, default=8000, help="timeout in ms")
    ap.add_argument("--headed", action="store_true", help="show browser")
    ap.add_argument("--allow-non-lab", action="store_true", help="disable host restriction")
    ap.add_argument("--full-interactions", action="store_true", help="use heavier interaction mode")
    args = ap.parse_args()

    if bool(args.url) == bool(args.b64):
        ap.error("provide exactly one of -u or -b")

    if args.body and args.body_b64:
        ap.error("provide only one of --body or --body-b64")

    return args


def main():
    args = parse_args()
    url = decode_base64_url(args.b64) if args.b64 else normalize_url(args.url)
    body = decode_base64_text(args.body_b64) if args.body_b64 else args.body

    ensure_safe_target(url, allow_non_lab=args.allow_non_lab)

    sys.exit(
        check_trigger(
            method=args.method,
            url=url,
            body=body,
            timeout_ms=args.timeout,
            headed=args.headed,
            fast_mode=not args.full_interactions,
            cookies_raw=args.cookies,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        sys.exit(130)
    except Exception as e:
        print(f"[!] error: {e}")
        sys.exit(1)
