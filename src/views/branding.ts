/**
 * Branding of the rendered pages: BrandingConfig (paths) turned into what the
 * layout needs (data URIs), once at start-up.
 *
 * The images are inlined rather than served from a route on purpose: the login
 * page must keep working inside a hidden Electron BrowserWindow and behind
 * proxies that only forward the OIDC paths, so the page loads nothing else.
 */
import { readFileSync, statSync } from 'node:fs';
import { extname } from 'node:path';

import type { BrandingConfig } from '../config.js';

/** Ceiling per file: every page carries the images inline, base64 (+33 %). */
export const MAX_BRANDING_FILE_BYTES = 256 * 1024;

const MIME_BY_EXTENSION: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
};

export interface Branding {
  name?: string;
  logo?: string;
  logoDark?: string;
  icon?: string;
  accentColor?: string;
  accentTextColor?: string;
  footerText?: string;
}

function toDataUri(parameter: string, file: string): string {
  const mime = MIME_BY_EXTENSION[extname(file).toLowerCase()];
  if (mime === undefined) {
    throw new Error(
      `${parameter} ${file}: unsupported image type (allowed: ${Object.keys(MIME_BY_EXTENSION).join(', ')})`,
    );
  }
  let size: number;
  try {
    size = statSync(file).size;
  } catch (error) {
    throw new Error(`${parameter} ${file} could not be read: ${String(error)}`);
  }
  if (size > MAX_BRANDING_FILE_BYTES) {
    throw new Error(
      `${parameter} ${file} is ${size} bytes, above the ${MAX_BRANDING_FILE_BYTES}-byte limit: use a web-sized image`,
    );
  }
  return `data:${mime};base64,${readFileSync(file).toString('base64')}`;
}

/** Reads the configured files. Throws, naming the parameter, on a bad file. */
export function loadBranding(config: BrandingConfig): Branding {
  const branding: Branding = {};
  if (config.name !== undefined) branding.name = config.name;
  if (config.logoFile !== undefined) branding.logo = toDataUri('BRAND_LOGO_FILE', config.logoFile);
  if (config.logoDarkFile !== undefined) {
    branding.logoDark = toDataUri('BRAND_LOGO_DARK_FILE', config.logoDarkFile);
  }
  if (config.iconFile !== undefined) branding.icon = toDataUri('BRAND_ICON_FILE', config.iconFile);
  if (config.accentColor !== undefined) branding.accentColor = config.accentColor;
  if (config.accentTextColor !== undefined) branding.accentTextColor = config.accentTextColor;
  if (config.footerText !== undefined) branding.footerText = config.footerText;
  return branding;
}

let current: Branding = {};

/**
 * Installed by createAuthServer. Process-wide like the page templates it feeds:
 * one process serves one installation, so there is one look per process.
 */
export function setBranding(branding: Branding): void {
  current = branding;
}

export function getBranding(): Branding {
  return current;
}
