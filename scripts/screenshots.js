// Renders the demo pages written by TestScreenshots into the README
// screenshots. Usage: node scripts/screenshots.js <page dir> <output dir>
// (scripts/screenshots.sh does both steps). Needs Playwright with Chromium.
const path = require('path');
let chromium, devices;
try {
  ({ chromium, devices } = require('playwright'));
} catch (e) {
  console.error('Playwright is missing: npm install --no-save playwright && npx playwright install chromium');
  process.exit(1);
}

const [pages, out] = process.argv.slice(2).map((p) => path.resolve(p));
if (!pages || !out) {
  console.error('usage: node scripts/screenshots.js <page dir> <output dir>');
  process.exit(2);
}

// page: HTML file written by TestScreenshots; height: clip in CSS pixels
// (0 = full page); dark: dark colour scheme; phone: emulated device.
const shots = [
  { file: 'dashboard', page: 'dashboard' },
  { file: 'dashboard-dark', page: 'dashboard', dark: true },
  { file: 'security', page: 'security' },
  { file: 'device-overview', page: 'device-overview', height: 1180 },
  { file: 'device-disks', page: 'device-disks', height: 1100 },
  { file: 'device-updates', page: 'device-updates', height: 900 },
  { file: 'device-firmware', page: 'device-firmware' },
  { file: 'device-policies', page: 'device-policies' },
  { file: 'policies', page: 'policies' },
  { file: 'software', page: 'software' },
  { file: 'channels', page: 'channels' },
  { file: 'alerts', page: 'alerts', height: 1000 },
  { file: 'alert-rules', page: 'alert-rules', height: 900 },
  { file: 'install', page: 'install', height: 1320 },
  { file: 'areas', page: 'areas' },
  { file: 'phone', page: 'device-overview', dark: true, phone: 'iPhone 13', height: 844 },
];

(async () => {
  const browser = await chromium.launch();
  for (const s of shots) {
    const opts = s.phone
      ? { ...devices[s.phone] }
      : { viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 };
    opts.colorScheme = s.dark ? 'dark' : 'light';
    const ctx = await browser.newContext(opts);
    // The install hint is meant for real phones, not for screenshots.
    await ctx.addInitScript(() => { try { localStorage.setItem('installHintDismissed', '1'); } catch (e) {} });
    const page = await ctx.newPage();
    await page.goto('file://' + path.join(pages, s.page + '.html'));
    const width = page.viewportSize().width;
    const full = await page.evaluate(() => document.documentElement.scrollHeight);
    const height = s.height ? Math.min(s.height, full) : 0;
    await page.screenshot({
      path: path.join(out, s.file + '.png'),
      fullPage: true, // also needed for clips taller than the window
      clip: height ? { x: 0, y: 0, width, height } : undefined,
    });
    console.log(s.file + '.png');
    await ctx.close();
  }
  await browser.close();
})();
