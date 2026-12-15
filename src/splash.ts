import heroAlpine from './assets/hero-alpine.jpg';
import logoDark from './assets/frameleaf-logo-dark.svg';
import { platformFromUserAgent } from './ui-state';
import './splash.css';

const platform = platformFromUserAgent(navigator.userAgent);
document.documentElement.classList.add(`platform-${platform}`);

const version = (import.meta.env.VITE_APP_VERSION as string | undefined) ?? '';
const root = document.getElementById('splash');

if (root) {
  const card = document.createElement('div');
  card.className = 'splash-card';

  const bg = document.createElement('img');
  bg.className = 'splash-bg';
  bg.src = heroAlpine;
  bg.alt = '';
  bg.decoding = 'async';

  const scrim = document.createElement('div');
  scrim.className = 'splash-scrim';

  const lockup = document.createElement('div');
  lockup.className = 'splash-lockup';

  const brandRow = document.createElement('div');
  brandRow.className = 'splash-brand-row';

  const logo = document.createElement('img');
  logo.className = 'splash-logo';
  logo.src = logoDark;
  logo.alt = 'Frameleaf';

  const badge = document.createElement('span');
  badge.className = 'splash-badge';
  badge.textContent = 'Desktop';

  brandRow.append(logo, badge);

  const tagline = document.createElement('p');
  tagline.className = 'splash-tagline';
  tagline.textContent = 'Your photos, with help from your computer.';

  lockup.append(brandRow, tagline);

  const meta = document.createElement('div');
  meta.className = 'splash-meta';

  if (version) {
    const ver = document.createElement('span');
    ver.className = 'splash-version';
    ver.textContent = `Version ${version}`;
    meta.append(ver);
  }

  const spec = document.createElement('div');
  spec.className = 'splash-spec';

  card.append(bg, scrim, lockup, meta, spec);
  root.replaceChildren(card);
}
