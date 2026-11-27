'use strict';
// Moth Defender icon set (stroke icons, 24x24 grid) + brand mark.
window.ICONS = {
  home: '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20h5v-6h4v6h5V9.5"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/>',
  shieldCheck: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m8.8 12.2 2.3 2.3 4.4-4.6"/>',
  shieldAlert: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="M12 8.5v4"/><path d="M12 15.8h.01"/>',
  shieldOff: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m9 9 6 6M15 9l-6 6"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12 18.4 5.6"/><circle cx="12" cy="12" r="1"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  hdd: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 14h18"/><path d="M7 17h.01M10.5 17h.01"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  folderSearch: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2v2"/><path d="M11 20H5a2 2 0 0 1-2-2V7"/><circle cx="17" cy="16" r="3"/><path d="m21 20-1.8-1.8"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx=".8"/><path d="M9 2.5V6M15 2.5V6M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5"/>',
  box: '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="m3 8 9 5 9-5M12 13v8"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2.2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><path d="M12 14.5v2.5"/>',
  rocket: '<path d="M5 15c-1.5 1.3-2 4-2 6 2 0 4.7-.5 6-2"/><path d="M9 15 6.5 12.5c1.4-4.6 5.4-9 13-10 -.9 7.6-5.4 11.6-10 13z"/><circle cx="15" cy="9" r="1.6"/>',
  activity: '<path d="M3 12h4l3 8 4-16 3 8h4"/>',
  bell: '<path d="M6 9a6 6 0 1 1 12 0c0 5.5 2 7 2 7H4s2-1.5 2-7"/><path d="M10 20a2.2 2.2 0 0 0 4 0"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.6 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.6-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14.6-4.5L4 8"/><path d="M4 3.5V8h4.5"/><path d="M4 13a8 8 0 0 0 14.6 4.5L20 16"/><path d="M20 20.5V16h-4.5"/>',
  download: '<path d="M12 3.5v12"/><path d="m7 10.5 5 5 5-5"/><path d="M4.5 20.5h15"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  alert: '<path d="M10.3 4.2 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z"/><path d="M12 9.5v4"/><path d="M12 17h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.6h.01"/>',
  bug: '<rect x="7.5" y="7" width="9" height="13" rx="4.5"/><path d="M9 7a3 3 0 0 1 6 0"/><path d="M3.5 13h4M16.5 13h4M4.5 8.5l3 1.8M19.5 8.5l-3 1.8M4.5 18.5l3-1.8M19.5 18.5l-3-1.8M12 11v9"/>',
  play: '<path d="M7 4.5v15l12-7.5z"/>',
  pause: '<path d="M8 5v14M16 5v14"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  trash: '<path d="M4 7h16"/><path d="M9.5 7V4.5h5V7"/><path d="M6.5 7 7.5 20h9l1-13"/>',
  undo: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="m5.7 5.7 12.6 12.6"/>',
  eye: '<path d="M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7-9.5-7-9.5-7z"/><circle cx="12" cy="12" r="3"/>',
  chevron: '<path d="m9 5 7 7-7 7"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
  calendar: '<rect x="3.5" y="5" width="17" height="15.5" rx="2.5"/><path d="M3.5 10h17M8 3v4M16 3v4"/>',
  power: '<path d="M12 3v9"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  brain: '<path d="M9.5 4.5a3 3 0 0 0-5 2.5 3 3 0 0 0-1 5 3 3 0 0 0 2 4.5 3 3 0 0 0 4.5 2.5 2 2 0 0 0 2-2V6a2 2 0 0 0-2.5-1.5z"/><path d="M14.5 4.5a3 3 0 0 1 5 2.5 3 3 0 0 1 1 5 3 3 0 0 1-2 4.5 3 3 0 0 1-4.5 2.5 2 2 0 0 1-2-2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  code: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
  wrench: '<path d="M14.7 6.3a4 4 0 0 0 5 5L21 13l-8 8a2.8 2.8 0 0 1-4-4l8-8z"/><path d="M14.7 6.3 17 4a4 4 0 0 0-5.3 5.3"/>',
  archive: '<rect x="3" y="4" width="18" height="4.5" rx="1.2"/><path d="M5 8.5V19a1.5 1.5 0 0 0 1.5 1.5h11A1.5 1.5 0 0 0 19 19V8.5"/><path d="M10 12.5h4"/>',
  history: '<path d="M3.5 12a8.5 8.5 0 1 0 2.5-6L3.5 8.5"/><path d="M3.5 3.5v5h5"/><path d="M12 8v4.5l3 1.5"/>',
};

window.icon = (name, cls = '') => `<svg class="i ${cls}" viewBox="0 0 24 24">${window.ICONS[name] || ''}</svg>`;

window.MOTH_LOGO = (id = 'm') => `<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="${id}w" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffcf6e"/><stop offset=".5" stop-color="#ff7a2f"/><stop offset="1" stop-color="#e8382a"/></linearGradient>
    <linearGradient id="${id}r" x1="1" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffcf6e"/><stop offset=".5" stop-color="#ff7a2f"/><stop offset="1" stop-color="#e8382a"/></linearGradient>
    <linearGradient id="${id}l" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#d9532a"/><stop offset="1" stop-color="#8f2417"/></linearGradient>
    <linearGradient id="${id}b" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff6ea"/><stop offset="1" stop-color="#ffd9b0"/></linearGradient>
  </defs>
  <path d="M29.5 25.5 3 15.5c-1.4-.5-2.3 1-1.5 2.2L13 35.5c1 1.6 3 2.2 4.8 1.6L29.5 33z" fill="url(#${id}w)"/>
  <path d="M34.5 25.5 61 15.5c1.4-.5 2.3 1 1.5 2.2L51 35.5c-1 1.6-3 2.2-4.8 1.6L34.5 33z" fill="url(#${id}r)"/>
  <path d="M29.8 33.5 17.5 39c-2 .9-2.6 3.4-1.2 5.1l4.6 5.6c1.6 2 4.8 1.5 5.7-.9L30.5 37z" fill="url(#${id}l)"/>
  <path d="M34.2 33.5 46.5 39c2 .9 2.6 3.4 1.2 5.1l-4.6 5.6c-1.6 2-4.8 1.5-5.7-.9L33.5 37z" fill="url(#${id}l)"/>
  <path d="M8 18.5 26 26M56 18.5 38 26" stroke="#7a1f12" stroke-width="1" opacity=".45"/>
  <circle cx="18.5" cy="26" r="3.3" fill="#2a120b" opacity=".6"/><circle cx="45.5" cy="26" r="3.3" fill="#2a120b" opacity=".6"/>
  <circle cx="18.5" cy="26" r="1.4" fill="#ffe7c2"/><circle cx="45.5" cy="26" r="1.4" fill="#ffe7c2"/>
  <ellipse cx="32" cy="35" rx="4.2" ry="14" fill="url(#${id}b)"/>
  <path d="M28.4 33.5h7.2M28.2 37.5h7.6M28.8 41.5h6.4M30 45.5h4" stroke="#e8a878" stroke-width="1.1" stroke-linecap="round"/>
  <circle cx="32" cy="21.5" r="3.6" fill="url(#${id}b)"/>
  <path d="M30.6 19c-2-4.5-5-7.8-9.5-9.5M33.4 19c2-4.5 5-7.8 9.5-9.5" stroke="#fff4e6" stroke-width="1.6" fill="none" stroke-linecap="round"/>
  <path d="M28.6 15.2l-2.6.6M27 13.3l-2.7.2M25.2 11.7l-2.5-.3M35.4 15.2l2.6.6M37 13.3l2.7.2M38.8 11.7l2.5-.3" stroke="#fff4e6" stroke-width="1.1" stroke-linecap="round"/>
</svg>`;
