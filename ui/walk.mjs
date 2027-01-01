// Opens every page of a running PC Check in the real Microsoft Edge and fails on any error.
// Usage: node walk.mjs <file holding the address>
import {readFileSync} from 'node:fs';
import {chromium} from 'playwright-core';

const errors = [];
const browser = await chromium.launch({channel: 'msedge'});
const page = await browser.newPage({viewport: {width: 1165, height: 820}});
page.on('pageerror', e => errors.push(String(e)));
page.on('console', m => m.type() === 'error' && errors.push(m.text()));
await page.goto(readFileSync(process.argv[2], 'utf8').trim());
const go = async (name, text) => {
  await page.getByRole('navigation').getByText(name, {exact: true}).first().click({timeout: 15000});
  await page.getByText(text).first().waitFor({timeout: 300000});
  console.log('ok', name);
};
try {
  await page.getByText('Free up space').waitFor({timeout: 120000});
  await go('Overview', 'Free up space');
  await go('Security', "What this can't tell you");
  console.log((await page.locator('[role=main]').innerText()).slice(0, 1500));
  await page.getByRole('button', {name: 'Check again', exact: true}).click();
  await page.getByText('This takes under a minute.').waitFor({state: 'hidden', timeout: 120000});
  await go('Speed', "What's using your PC");
  await go('Clean up', 'Caches and temporary files');
  await go('Find files', 'Search by name');
} catch (e) {
  errors.push(String(e).split('\n')[0]);
}
await browser.close();
if (errors.length) {
  console.log('ERRORS\n' + errors.join('\n'));
  process.exit(1);
}
