const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const base = 'http://127.0.0.1:7799';

  const shots = [
    ['welcome', '/#/'],
    ['dashboard', '/#/dashboard'],
    ['config', '/#/config'],
  ];
  for (const [name, url] of shots) {
    await page.goto(base + url, { waitUntil: 'networkidle' }).catch(() => {});
    await page.waitForTimeout(1800);
    await page.screenshot({ path: `scripts/shots/${name}.png` });
    console.log('shot:', name);
  }
  await browser.close();
})();
