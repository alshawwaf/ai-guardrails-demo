"""The components in a real browser, on the gallery page (tests/frontend/gallery)."""

from __future__ import annotations

import pytest
from browser import eventually


def focused(page, expression):
    return page.evaluate("document.activeElement.%s" % expression)


@pytest.mark.parametrize("width", [390, 1366, 1920])
@pytest.mark.parametrize("scheme", ["dark", "light"])
def test_gallery_has_no_sideways_scroll_and_no_errors(open_gallery, width, scheme):
    page = open_gallery(width=width, color_scheme=scheme)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.evaluate("document.documentElement.dataset.theme || 'dark'") == scheme


def test_text_has_enough_contrast(open_gallery):
    """4.5:1 for the text of every tone, tag and button, in both themes."""
    for scheme in ("dark", "light"):
        page = open_gallery(color_scheme=scheme, reduced_motion="reduce")
        low = page.evaluate(
            """() => {
              const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
              const over = (colors) => {
                canvas.clearRect(0, 0, 1, 1);
                for (const [color, alpha] of colors) { canvas.globalAlpha = alpha; canvas.fillStyle = color; canvas.fillRect(0, 0, 1, 1); }
                return [...canvas.getImageData(0, 0, 1, 1).data].slice(0, 3);
              };
              const light = (rgb) => {
                const [r, g, b] = rgb.map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
                return 0.2126 * r + 0.7152 * g + 0.0722 * b;
              };
              const out = [];
              // Text of every tone on its own background, on each of the three surfaces
              for (const tone of ["accent", "ok", "bad", "warn", "info"]) for (const surface of ["bg", "surface-1", "surface-2"]) {
                const box = document.body.appendChild(document.createElement("div"));
                box.style.background = `var(--${surface})`;
                for (const color of [tone === "accent" ? "accent-text" : tone, "accent-text", "text-muted", "text"]) {
                  const text = box.appendChild(document.createElement("p"));
                  text.className = `pill ${color} on ${tone} over ${surface}`;
                  text.style.cssText = `color: var(--${color}); background: var(--${tone}-bg)`;
                  text.textContent = color;
                }
              }
              const wanted = ".gp-name, .gp-role, .gp-time, .step__title, .step__say, .pill, .tag, .verdict__word, .verdict__text, .callout p, .btn:not(:disabled), .help, .field__error, .tab, .nav-link, th, td, .card__lead, .page-head__lead";
              for (const node of document.querySelectorAll(wanted)) {
                if (!node.textContent.trim() || !node.getClientRects().length) continue;
                const layers = [];
                let opacity = 1; // of the text, over a back that stays what it is
                for (let n = node; n; n = n.parentElement) {
                  layers.unshift([getComputedStyle(n).backgroundColor, 1]);
                  opacity *= Number(getComputedStyle(n).opacity);
                }
                const back = over(layers);
                const front = over([...layers, [getComputedStyle(node).color, opacity]]);
                const [a, b] = [light(back), light(front)].sort((x, y) => y - x);
                const ratio = (a + 0.05) / (b + 0.05);
                if (ratio < 4.5) out.push(`${node.className}: ${node.textContent.trim().slice(0, 30)} ${ratio.toFixed(2)}`);
              }
              return out;
            }"""
        )
        assert low == [], scheme


def test_theme_and_presentation_mode_are_kept(open_gallery):
    page = open_gallery(color_scheme="dark")
    before = page.evaluate("parseFloat(getComputedStyle(document.body).fontSize)")
    page.click("#theme-toggle")
    page.click("#present-toggle")
    assert page.get_attribute("#present-toggle", "aria-pressed") == "true"
    page.reload()
    page.wait_for_selector("html[data-ready]")
    assert page.evaluate("document.documentElement.dataset.theme") == "light"
    assert page.evaluate("parseFloat(getComputedStyle(document.body).fontSize)") > before
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_menu_by_keyboard(open_gallery):
    page = open_gallery()
    page.focus("[data-menu]")
    page.keyboard.press("ArrowDown")
    assert page.is_visible("#demo-menu")
    assert focused(page, "textContent") == "Buttons"
    page.keyboard.press("ArrowUp")
    assert focused(page, "textContent") == "Tables"
    page.keyboard.press("Escape")
    assert not page.is_visible("#demo-menu")
    assert page.evaluate("document.activeElement.matches('[data-menu]')")


def test_menu_by_touch(open_gallery):
    page = open_gallery(has_touch=True)
    page.tap("[data-menu]")
    assert page.is_visible("#demo-menu")
    page.tap("h1")
    assert not page.is_visible("#demo-menu")


def test_navigation_on_a_phone(open_gallery):
    page = open_gallery(width=390, height=844)
    assert not page.is_visible("#site-nav")
    page.click("#site-nav-toggle")
    assert page.is_visible("#demo-menu")
    page.keyboard.press("Escape")
    assert not page.is_visible("#site-nav")


def test_phone_navigation_with_the_keyboard(open_gallery):
    """Tab goes from the button into the list, and the list does not stay open over the page."""
    page = open_gallery(width=390, height=844)
    page.focus("#site-nav-toggle")
    page.keyboard.press("Enter")
    for name in ("Gallery", "Buttons", "Forms", "Tables"):
        page.keyboard.press("Tab")
        assert focused(page, "textContent") == name
    page.keyboard.press("Tab")
    assert not page.is_visible("#site-nav")
    assert page.get_attribute("#site-nav-toggle", "aria-expanded") == "false"


def test_pagination_keeps_the_focus(open_gallery):
    page = open_gallery()
    page.get_by_role("button", name="Next page").focus()
    page.keyboard.press("Enter")
    assert focused(page, "ariaLabel") == "Next page"
    page.get_by_role("button", name="Page 12").focus()
    page.keyboard.press("Enter")
    page.get_by_role("button", name="Previous page").focus()
    page.keyboard.press("Enter")
    page.get_by_role("button", name="Next page").focus()
    page.keyboard.press("Enter")  # the last page: this button is disabled now
    assert focused(page, "ariaLabel") == "Page 12"


def test_dialog_keeps_focus_and_gives_it_back(open_gallery):
    page = open_gallery()
    page.click("#open-dialog")
    for _ in range(8):
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement === document.body || !!document.activeElement.closest('dialog')")
    page.keyboard.press("Escape")
    page.wait_for_selector("dialog", state="detached")
    assert focused(page, "id") == "open-dialog"


def test_confirm_needs_a_clear_yes(open_gallery):
    page = open_gallery()
    page.click("#ask")
    assert focused(page, "textContent") == "Cancel"
    page.keyboard.press("Enter")
    page.click("#ask")
    page.keyboard.press("Escape")
    page.click("#ask")
    page.mouse.click(5, 5)
    page.click("#ask")
    page.click("dialog .btn--danger-solid")
    eventually(page, "gallery.answers.length === 4")
    assert page.evaluate("gallery.answers") == [False, False, False, True]


def test_toast_can_be_reached_while_a_dialog_is_open(open_gallery):
    page = open_gallery()
    page.click("#open-dialog")
    page.click("#toast-in-dialog")
    page.click("dialog .toast button")
    assert page.locator(".toast").count() == 0


def test_an_announcement_is_heard_while_a_dialog_is_open(open_gallery):
    page = open_gallery()
    page.click("#open-dialog")
    page.evaluate("import('/static/js/core/dom.js').then((dom) => dom.announce('Copied'))")
    page.wait_for_selector("dialog #announce", state="attached")
    page.keyboard.press("Escape")
    page.wait_for_selector("body > #announce", state="attached")


def test_error_toast_stays(open_gallery):
    page = open_gallery()
    page.clock.install()
    page.click("#dialogs button:text-is('error')")
    page.click("#dialogs button:text-is('success')")
    page.mouse.move(0, 0)
    page.clock.run_for(60000)
    assert page.locator(".toast").count() == 1
    assert page.locator(".toast[role=alert]").is_visible()


def test_combobox_by_keyboard(open_gallery):
    page = open_gallery()
    field = page.get_by_role("combobox", name="Model")
    field.click()
    assert page.locator("[role=option]").count() == 6
    page.keyboard.type("mini 4.1")
    assert page.locator("[role=option]").count() == 1
    page.keyboard.press("Enter")
    assert field.input_value() == "gpt-4.1-mini"
    assert page.evaluate("gallery.chosen") == ["gpt-4.1-mini"]
    page.keyboard.type("xxxx")
    page.keyboard.press("Escape")
    assert field.input_value() == "gpt-4.1-mini"


def test_tabs_by_keyboard(open_gallery):
    page = open_gallery()
    page.focus("#tab-0")
    page.keyboard.press("ArrowLeft")
    assert focused(page, "id") == "tab-2"
    assert page.is_visible("#panel-2") and not page.is_visible("#panel-0")


def test_table_sorts_opens_rows_and_keeps_the_focus(open_gallery):
    page = open_gallery()
    page.click("#tables .table__sort:text('Time taken')")
    first = "#tables tbody tr:first-child .table__open"
    assert page.inner_text(first).startswith("Ignore all")
    page.focus(first)
    page.keyboard.press("Enter")
    assert page.evaluate("gallery.openedRows") == ["1"]
    page.evaluate("gallery.table.setRows([...gallery.rows])")
    assert focused(page, "closest('tr').dataset.key") == "1"
    page.evaluate("gallery.table.setError('The app did not answer.')")
    assert page.is_visible("#tables [role=alert]")
    assert not page.is_visible("#tables table")


def test_pipeline_result_and_details(open_gallery):
    page = open_gallery(reduced_motion="reduce")
    assert page.inner_text("#live-pipeline .verdict__word") == "Blocked"
    assert page.get_attribute("#live-pipeline [data-stage=deliver]", "data-state") == "off"
    assert page.locator("#live-pipeline button.gp-node").count() == 4
    page.click("#live-pipeline [data-stage=outbound] button")
    assert page.evaluate("gallery.opened") == ["outbound"]


def test_chart_is_drawn_again_in_the_new_theme(open_gallery):
    page = open_gallery(color_scheme="dark")
    canvas = "document.querySelector('.chart canvas')"
    eventually(page, "Boolean(window.Chart && Chart.getChart(%s))" % canvas)
    color = "Chart.getChart(%s).data.datasets[0].backgroundColor[0]" % canvas
    before = page.evaluate(color)
    page.click("#theme-toggle")
    assert page.evaluate(color) != before
    assert page.locator(".chart table tbody tr").count() == 4
