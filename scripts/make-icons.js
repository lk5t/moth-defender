// Renders the Moth Defender brand mark into build/icon.png (app/installer) and build/tray.png.
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
global.window = {};
require('../src/renderer/icons.js');
const logo = window.MOTH_LOGO('ic');
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const shot = async (html, size, out) => {
    await page.setViewportSize({ width: size, height: size });
    await page.setContent(`<html><body style="margin:0;background:transparent">${html}</body></html>`);
    await page.screenshot({ path: out, omitBackground: true });
  };
  await shot(`<div style="width:512px;height:512px;border-radius:112px;background:radial-gradient(circle at 50% 35%,#2a1d18 0%,#121520 60%,#0a0c12 100%);display:grid;place-items:center;box-shadow:inset 0 0 0 6px rgba(255,140,60,.18)"><div style="width:400px;height:400px;filter:drop-shadow(0 18px 40px rgba(255,110,40,.55))">${logo}</div></div>`, 512, path.join(__dirname, '..', 'build', 'icon.png'));
  await shot(`<div style="width:64px;height:64px">${logo}</div>`, 64, path.join(__dirname, '..', 'build', 'tray.png'));
  await browser.close();
  console.log('icons written');
})();
