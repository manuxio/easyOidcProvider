/**
 * Page branding: BRAND_* validation, file loading, and what the rendered pages carry.
 * Brand names here are invented, like every other fixture of this suite.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { ConfigError, loadConfig } from '../src/config.js';
import { loadBranding, MAX_BRANDING_FILE_BYTES, setBranding } from '../src/views/branding.js';
import { renderErrorPage } from '../src/views/error.js';
import { renderLoginPage } from '../src/views/login.js';

const BASE_ENV = {
  ISSUER_URL: 'http://127.0.0.1:3000',
  DEV_STUB_USERS: '[{"username":"mario.rossi","password":"x","active":true}]',
  DATA_DIR: '',
  CLIENTS_JSON: '[{"client_id":"desktop-app","redirect_uris":["http://127.0.0.1/callback"]}]',
};

function problemsFor(env: Record<string, string>): string[] {
  try {
    loadConfig({ ...BASE_ENV, ...env });
    return [];
  } catch (error) {
    expect(error).toBeInstanceOf(ConfigError);
    return (error as ConfigError).problems;
  }
}

const dir = mkdtempSync(join(tmpdir(), 'auth-branding-'));
const PNG = join(dir, 'logo.png');
writeFileSync(PNG, Buffer.from('89504e470d0a1a0a', 'hex'));

afterEach(() => setBranding({}));

describe('BRAND_* configuration', () => {
  it('is empty when nothing is set', () => {
    expect(loadConfig(BASE_ENV).branding).toEqual({});
  });

  it('keeps only what is set', () => {
    const config = loadConfig({ ...BASE_ENV, BRAND_NAME: 'Acme Recuperi', BRAND_ACCENT_COLOR: '#AA5500', BRAND_FOOTER_TEXT: '' });
    expect(config.branding).toEqual({ name: 'Acme Recuperi', accentColor: '#AA5500' });
  });

  it('refuses a colour that is not #rrggbb: the value lands inside <style>', () => {
    expect(problemsFor({ BRAND_ACCENT_COLOR: 'red; } body { display:none' })).toEqual([
      expect.stringContaining('BRAND_ACCENT_COLOR'),
    ]);
    expect(problemsFor({ BRAND_ACCENT_TEXT_COLOR: '#fff' })).toEqual([
      expect.stringContaining('BRAND_ACCENT_TEXT_COLOR'),
    ]);
  });
});

describe('loadBranding', () => {
  it('inlines the images as data URIs', () => {
    const branding = loadBranding({ logoFile: PNG, iconFile: PNG });
    expect(branding.logo).toBe('data:image/png;base64,iVBORw0KGgo=');
    expect(branding.icon).toBe(branding.logo);
  });

  it('names the parameter of a missing file, an unknown type, an oversized file', () => {
    expect(() => loadBranding({ logoFile: join(dir, 'missing.png') })).toThrow(/BRAND_LOGO_FILE/);
    const gif = join(dir, 'logo.gif');
    writeFileSync(gif, 'GIF89a');
    expect(() => loadBranding({ iconFile: gif })).toThrow(/BRAND_ICON_FILE .*unsupported/);
    const big = join(dir, 'big.png');
    writeFileSync(big, Buffer.alloc(MAX_BRANDING_FILE_BYTES + 1));
    expect(() => loadBranding({ logoDarkFile: big })).toThrow(/BRAND_LOGO_DARK_FILE .*limit/);
  });
});

describe('rendered pages', () => {
  it('stay neutral without branding', () => {
    const html = renderLoginPage({ action: '/interaction/x/login' });
    expect(html).not.toContain('class="brand"');
    expect(html).not.toContain('rel="icon"');
  });

  it('carry logo, dark logo, icon, accent, footer and the name, escaped', () => {
    setBranding(loadBranding({
      name: 'Acme <Recuperi>',
      logoFile: PNG,
      logoDarkFile: PNG,
      iconFile: PNG,
      accentColor: '#AA5500',
      accentTextColor: '#111111',
      footerText: 'Acme S.p.A. & partner',
    }));
    for (const html of [renderLoginPage({ action: '/interaction/x/login' }), renderErrorPage({ error: 'invalid_request' })]) {
      expect(html).toContain('<img src="data:image/png;base64,');
      expect(html).toContain('alt="Acme &lt;Recuperi&gt;"');
      expect(html).toContain('media="(prefers-color-scheme: dark)"');
      expect(html).toContain('<link rel="icon" href="data:image/png;base64,');
      expect(html).toContain('button { background: #AA5500; color: #111111; }');
      expect(html).toContain('<footer class="brand">Acme S.p.A. &amp; partner</footer>');
      expect(html).toMatch(/<title>[^<]* · Acme &lt;Recuperi&gt;<\/title>/);
    }
  });
});
