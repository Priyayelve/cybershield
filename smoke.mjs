import { chromium } from "playwright-core";
import assert from "node:assert/strict";
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  for (const width of [1440, 390, 320]) {
    const page = await browser.newPage({
      viewport: { width, height: 900 },
      acceptDownloads: true,
    });
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(
      "http://127.0.0.1:" + (process.env.SMOKE_PORT || "5050") + "/",
    );
    await page.waitForSelector("tbody tr");
    await page.waitForSelector(".graph .recharts-area");
    await page.screenshot({ path: ".check/" + width + ".png", fullPage: true });
    const click = (name) =>
      page.getByRole("button", { name, exact: true }).first().click();
    const nav = async (name) => {
      if (width < 1081) await click("Menu");
      await page.locator("nav").getByText(name, { exact: true }).click();
    };
    async function check() {
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
    }
    await check();
    await page.locator("tbody button").first().click();
    await page.locator(".dialog").getByText("Recommended response").waitFor();
    assert.equal(await page.getByText("Create incident").count(), 0);
    await click("Close");
    await click("Start sandbox");
    await click("Create sandbox");
    await page.waitForSelector("text=Simulate event");
    await page.locator("tbody button").first().click();
    await click("Create incident");
    await page.locator("select[name=status]").selectOption("Resolved");
    await page.fill("textarea", "Fictional review complete");
    await click("Save changes");
    await page.waitForSelector(".dialog", { state: "hidden" });
    await nav("Incidents");
    await page.locator("tbody tr").first().getByText("Resolved").waitFor();
    for (const name of [
      "Security alerts",
      "Threat intelligence",
      "File integrity",
      "Investigation assistant",
      "Audit history",
      "Security logs",
      "Reports",
    ]) {
      await nav(name);
      await check();
    }
    const file = page.waitForEvent("download");
    await click("Export CSV");
    assert.equal((await file).suggestedFilename(), "alerts.csv");
    assert.equal(await (await file).failure(), null);
    assert.deepEqual(errors, []);
    console.log("passed", width);
    await page.close();
  }
} finally {
  await browser.close();
}
