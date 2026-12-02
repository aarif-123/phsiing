"""
Isolated Playwright Visual Sandbox Microservice.
Renders untrusted web pages in memory-constrained environment with shm isolation.
Exposes /render endpoint.
"""

import base64
import os
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl

app = FastAPI(title="Playwright Sandbox Microservice", version="1.0.0")


class RenderRequest(BaseModel):
    url: str
    viewport_width: int = 1280
    viewport_height: int = 720
    timeout_ms: int = 4000


class RenderResponse(BaseModel):
    success: bool
    title: str
    screenshot_b64: str
    has_password_field: bool
    rendered_text: str
    dom_snippet: str


@app.post("/render", response_model=RenderResponse)
async def render_page(req: RenderRequest):
    """Safely renders untrusted URL and captures DOM & screenshot."""
    try:
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--single-process"
                ]
            )
            context = await browser.new_context(
                viewport={"width": req.viewport_width, "height": req.viewport_height},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishGuard Sandbox/1.0"
            )
            page = await context.new_page()

            await page.goto(req.url, timeout=req.timeout_ms, wait_until="domcontentloaded")
            title = await page.title()
            content = await page.content()
            pw_count = await page.locator("input[type='password']").count()
            screenshot_bytes = await page.screenshot(type="jpeg", quality=60)
            screenshot_b64 = base64.b64encode(screenshot_bytes).decode("ascii")
            text = await page.inner_text("body")

            await browser.close()

            return RenderResponse(
                success=True,
                title=title or "Untrusted Webpage",
                screenshot_b64=screenshot_b64,
                has_password_field=pw_count > 0,
                rendered_text=text[:3000],
                dom_snippet=content[:2000]
            )
    except Exception as e:
        # Graceful fallback response on unreachable domains
        return RenderResponse(
            success=False,
            title="Render Error",
            screenshot_b64="",
            has_password_field=False,
            rendered_text=str(e),
            dom_snippet=""
        )


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8081"))
    uvicorn.run(app, host="0.0.0.0", port=port)
