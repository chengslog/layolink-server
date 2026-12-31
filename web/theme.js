'use strict';
// Generated from tokens/tokens.json by scripts/build_web.py.
window.LayoDSPalette = [
  {
    "id": "mono",
    "name": "极简墨黑",
    "caption": "默认 · 纯净中性锌灰",
    "light": [
      "#f6f6f7",
      "#ffffff",
      "#111827",
      "#e4e4e7"
    ],
    "dark": [
      "#09090b",
      "#121215",
      "#f4f4f5",
      "#27272a"
    ]
  },
  {
    "id": "cobalt",
    "name": "经典工程蓝",
    "caption": "冷石板 + 工程蓝",
    "light": [
      "#f5f7fa",
      "#ffffff",
      "#2563eb",
      "#e2e8f0"
    ],
    "dark": [
      "#0b1120",
      "#111827",
      "#2563eb",
      "#233044"
    ]
  },
  {
    "id": "nordic",
    "name": "北欧钢蓝",
    "caption": "低饱和深钢蓝",
    "light": [
      "#f3f5f8",
      "#ffffff",
      "#1e3a5f",
      "#dce3ec"
    ],
    "dark": [
      "#0b1018",
      "#121926",
      "#2b5c94",
      "#243247"
    ]
  },
  {
    "id": "forest",
    "name": "森系墨绿",
    "caption": "护眼松针鼠尾草",
    "light": [
      "#f4f6f4",
      "#ffffff",
      "#165b33",
      "#dce5de"
    ],
    "dark": [
      "#0a100d",
      "#111a15",
      "#1d7042",
      "#22332a"
    ]
  },
  {
    "id": "plum",
    "name": "暮紫黑曜",
    "caption": "冷调雾紫暗曜",
    "light": [
      "#f6f5fa",
      "#ffffff",
      "#5b21b6",
      "#e2deee"
    ],
    "dark": [
      "#0d0b14",
      "#151221",
      "#6d28d9",
      "#2a2340"
    ]
  },
  {
    "id": "editorial",
    "name": "复古纸墨",
    "caption": "温润纸张暖炭墨",
    "light": [
      "#f4f1ea",
      "#fdfcf9",
      "#292524",
      "#e2dbd0"
    ],
    "dark": [
      "#141210",
      "#1d1a17",
      "#ede7dc",
      "#322c26"
    ]
  },
  {
    "id": "crimson",
    "name": "深绯暗红",
    "caption": "酒绯主色 + 朱红危险",
    "light": [
      "#f7f5f6",
      "#ffffff",
      "#9f1239",
      "#e6dde1"
    ],
    "dark": [
      "#120c0f",
      "#1b1216",
      "#be123c",
      "#34222a"
    ]
  },
  {
    "id": "titanium",
    "name": "钛金香槟",
    "caption": "古铜金 / 黑曜香槟",
    "light": [
      "#f5f4f0",
      "#ffffff",
      "#714f14",
      "#e3dfd5"
    ],
    "dark": [
      "#0f0e0c",
      "#181612",
      "#e8d5a8",
      "#2e2a22"
    ]
  }
];

/* Load palette.js first. Call restore() synchronously before styles, mount() after markup. */
'use strict';
window.LayoDSTheme = (() => {
  const root = document.documentElement;
  const palette = window.LayoDSPalette;
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)');
  const validTheme = value => ['light', 'dark', 'auto'].includes(value);
  const validAccent = value => palette.some(item => item.id === value);
  const mode = () => root.dataset.theme === 'auto'
    ? (prefersDark.matches ? 'dark' : 'light') : root.dataset.theme;
  let key, adapter;
  let pending = {};

  // Only project the two allowlisted values. Never copy arbitrary JSON into the DOM.
  function decode(raw) {
    if (typeof raw !== 'string') return {};
    let data;
    try { data = JSON.parse(raw); } catch { return {}; }
    if (!data || typeof data !== 'object' || Array.isArray(data)) return {};
    const result = {};
    if (validTheme(data.theme)) result.theme = data.theme;
    if (validAccent(data.accent)) result.accent = data.accent;
    return result;
  }

  // Access to the property itself can throw. Only call inside a guarded operation.
  const store = () => adapter === undefined ? window.localStorage : adapter;

  function restore({ product = root.dataset.layodsProduct, storage } = {}) {
    key = storage !== false && typeof product === 'string' && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(product)
      ? 'layods:appearance:' + product : null;
    adapter = storage;
    pending = {};
    if (!validTheme(root.dataset.theme)) root.dataset.theme = 'light';
    if (!validAccent(root.dataset.accent)) root.dataset.accent = 'mono';
    root.dataset.themeSave = 'managed';
    if (!key) return;
    try {
      const saved = decode(store().getItem(key));
      Object.assign(root.dataset, saved);
      root.dataset.themeSave = Object.keys(saved).length ? 'restored' : 'default';
    } catch {
      root.dataset.themeSave = 'unavailable';
    }
  }

  function persist(changes) {
    if (!key) return;
    Object.assign(pending, changes);
    try {
      const storage = store();
      const raw = storage.getItem(key);
      // A different tab may have changed the other axis. Retry any local choices
      // that previously failed, without replacing a newer, untouched preference.
      const next = {
        theme: validTheme(root.dataset.theme) ? root.dataset.theme : 'light',
        accent: validAccent(root.dataset.accent) ? root.dataset.accent : 'mono',
        ...decode(raw), ...pending
      };
      Object.assign(root.dataset, next);
      const text = JSON.stringify(next);
      if (raw !== text) {
        const result = storage.setItem(key, text);
        if (result === false || storage.getItem(key) !== text) throw new Error('Preference not retained');
      }
      pending = {};
      root.dataset.themeSave = 'saved';
    } catch {
      // Keep the applied selection even if access is denied or quota is exhausted.
      root.dataset.themeSave = 'unavailable';
    }
  }

  // Embedded panels (.ds-panel-toolbar) and explicit inline disclosures expand in flow.
  function inlineDisclosure(trigger, panel, onClose) {
    const scroller = trigger.closest('.ds-panel-toolbar')?.closest('.ds-panel-scroll');
    let previousScroll = 0;

    function close(returnFocus = false) {
      if (panel.hidden) return;
      panel.hidden = true;
      trigger.setAttribute('aria-expanded', 'false');
      if (scroller && returnFocus) scroller.scrollTop = previousScroll;
      if (onClose) onClose();
      if (returnFocus) trigger.focus();
    }

    trigger.addEventListener('click', () => {
      if (!panel.hidden) return close(true);
      previousScroll = scroller ? scroller.scrollTop : window.scrollY;
      trigger.setAttribute('aria-expanded', 'true');
      panel.hidden = false;
      if (scroller) scroller.scrollTop = 0;
    });
    document.addEventListener('click', event => {
      if (!trigger.contains(event.target) && !panel.contains(event.target)) close();
    }, true);
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && !event.isComposing && !event.defaultPrevented && !panel.hidden) {
        event.preventDefault();
        close(true);
      }
    });
    return { close, panel, position() {} };
  }

  // Full-page theme trigger opens a non-modal position:fixed compact popover with zero layout shift.
  function popoverDisclosure(trigger, panel, onClose) {
    const header = trigger.closest('.ds-topbar-wrap');
    const viewport = window.visualViewport;
    panel.classList.add('ds-theme-popover');
    const resize = typeof ResizeObserver === 'function' ? new ResizeObserver(() => position()) : null;
    let listeners = null;

    function cssPx(style, name, fallback) {
      const value = parseFloat(style.getPropertyValue('--ds-' + name));
      return Number.isFinite(value) ? value : fallback;
    }

    function position() {
      if (panel.hidden) return;
      const rect = trigger.getBoundingClientRect();
      const vx = viewport ? viewport.offsetLeft : 0;
      const vy = viewport ? viewport.offsetTop : 0;
      const vw = Math.min(document.documentElement.clientWidth, viewport ? viewport.width : window.innerWidth);
      const vh = viewport ? viewport.height : window.innerHeight;
      const style = getComputedStyle(panel);
      const edge = cssPx(style, 'popup-edge', 8);
      const gap = cssPx(style, 'popup-gap', 6);
      const preferred = cssPx(style, 'theme-popover-width', 320);
      const maxH = cssPx(style, 'theme-popover-max-h', 460);
      const leftBound = vx + edge;
      const topBound = vy + edge;
      const rightBound = vx + vw - edge;
      const bottomBound = vy + vh - edge;

      if (!rect.width || !rect.height || rect.bottom <= topBound || rect.top >= bottomBound ||
          rect.left >= rightBound || rect.right <= leftBound) {
        close(false);
        return;
      }

      const width = Math.min(preferred, Math.max(0, rightBound - leftBound));
      panel.style.width = width + 'px';
      panel.style.maxHeight = '';
      const borderY = panel.offsetHeight - panel.clientHeight;
      const natural = Math.min(maxH, panel.scrollHeight + borderY);
      const below = bottomBound - rect.bottom - gap;
      const above = rect.top - topBound - gap;
      const flip = below < natural && above > below;
      const allowedH = Math.max(0, Math.min(maxH, flip ? above : below));
      panel.style.maxHeight = allowedH + 'px';

      // offsetHeight stays unscaled during the entrance animation.
      const height = panel.offsetHeight;
      const start = Math.max(leftBound, Math.min(rightBound - width, rect.right - width));
      const top = flip
        ? Math.max(topBound, rect.top - gap - height)
        : Math.max(topBound, Math.min(bottomBound - height, rect.bottom + gap));
      panel.style.left = Math.round(start * 10) / 10 + 'px';
      panel.style.top = Math.round(top * 10) / 10 + 'px';

      const side = flip ? 'above' : 'below';
      const triggerCenter = rect.left + rect.width / 2;
      const align = Math.abs((start + width) - rect.right) <= 4 || triggerCenter >= start + width * 0.55
        ? 'right'
        : (Math.abs(start - rect.left) <= 4 || triggerCenter <= start + width * 0.45 ? 'left' : 'center');
      panel.dataset.side = side;
      panel.dataset.align = align;
      panel.style.transformOrigin = (flip ? 'bottom ' : 'top ') + align;
    }

    function open() {
      if (!panel.hidden) return position();
      trigger.setAttribute('aria-expanded', 'true');
      panel.hidden = false;
      panel.scrollTop = 0;
      if (header) header.classList.add('is-popover-open');
      listeners = new AbortController();
      const { signal } = listeners;
      document.addEventListener('scroll', event => {
        if (!panel.contains(event.target)) position();
      }, { capture: true, signal });
      window.addEventListener('resize', position, { signal });
      viewport?.addEventListener('resize', position, { signal });
      viewport?.addEventListener('scroll', position, { signal });
      resize?.observe(trigger);
      resize?.observe(document.documentElement);
      position();
    }

    function close(returnFocus = false) {
      if (panel.hidden) return;
      listeners?.abort();
      listeners = null;
      resize?.disconnect();
      panel.hidden = true;
      trigger.setAttribute('aria-expanded', 'false');
      if (header) header.classList.remove('is-popover-open');
      if (onClose) onClose();
      if (returnFocus) trigger.focus({ preventScroll: true });
    }

    trigger.addEventListener('click', () => {
      if (panel.hidden) open();
      else close(true);
    });
    document.addEventListener('click', event => {
      if (!panel.hidden && !trigger.contains(event.target) && !panel.contains(event.target)) close(false);
    }, true);
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && !event.isComposing && !event.defaultPrevented && !panel.hidden) {
        event.preventDefault();
        close(true);
      }
    });
    return { close, panel, position };
  }

  function disclosure(trigger, onClose) {
    const panel = document.getElementById(trigger.getAttribute('aria-controls'));
    const isInline = Boolean(trigger.closest('.ds-panel-toolbar') || trigger.classList.contains('ds-inline-trigger'));
    return isInline ? inlineDisclosure(trigger, panel, onClose) : popoverDisclosure(trigger, panel, onClose);
  }

  function mount(bar) {
    if (key === undefined) restore();
    const trigger = bar.querySelector('.ds-theme-trigger');
    const compact = bar.classList.contains('ds-panel-toolbar');
    const { close, panel, position } = disclosure(trigger);
    let choiceContainer = panel;
    const hasOuterLabel = Boolean(bar.querySelector('[data-theme-label]'));

    if (!compact) {
      // Build compact popover interior (3-state mode segmented + 2x4 accent grid + footer status).
      if (!panel.querySelector('.ds-theme-modes')) {
        const modes = document.createElement('div');
        modes.className = 'ds-segmented ds-theme-modes ds-theme-popover-modes';
        modes.setAttribute('role', 'group');
        modes.setAttribute('aria-label', '明暗模式');
        for (const [value, text] of [['light', '浅色'], ['dark', '深色'], ['auto', '跟随系统']]) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'control subtle btn-sm ds-btn ds-btn-subtle ds-btn-sm';
          btn.dataset.setTheme = value;
          btn.textContent = text;
          modes.append(btn);
        }
        panel.append(modes);
      }
      let grid = panel.querySelector('.ds-theme-grid');
      if (!grid) {
        grid = document.createElement('div');
        grid.className = 'ds-theme-grid';
        grid.setAttribute('role', 'group');
        grid.setAttribute('aria-label', '主题色');
        panel.append(grid);
      }
      choiceContainer = grid;
      if (!panel.querySelector('.ds-theme-popover-foot')) {
        const foot = document.createElement('div');
        foot.className = 'ds-theme-popover-foot';
        const status = document.createElement('small');
        status.setAttribute('role', 'status');
        if (hasOuterLabel) status.setAttribute('data-theme-status', '');
        else status.setAttribute('data-theme-label', '');
        foot.append(status);
        panel.append(foot);
      }
    }

    const label = bar.querySelector('[data-theme-label]') || panel.querySelector('[data-theme-status]');
    if (label) {
      if (!label.id) label.id = trigger.getAttribute('aria-controls') + '-status';
      trigger.setAttribute('aria-describedby', label.id);
    }

    const choices = palette.map(theme => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ds-theme-option ds-choice-card';
      button.dataset.accentChoice = theme.id;
      const dot = document.createElement('span');
      dot.className = 'ds-swatch-dot';
      dot.setAttribute('aria-hidden', 'true');
      const check = document.createElement('span');
      check.className = 'ds-choice-check';
      check.setAttribute('aria-hidden', 'true');
      check.textContent = '✓';
      button.append(dot, theme.name, check);
      button.addEventListener('click', () => {
        set(undefined, theme.id);
        if ((!compact && (hasOuterLabel || root.dataset.themeSave !== 'unavailable')) ||
            (compact && root.dataset.themeSave !== 'unavailable')) {
          close(true);
        }
      });
      choiceContainer.append(button);
      return { button, dot, theme };
    });

    function sync() {
      const current = palette.find(t => t.id === root.dataset.accent) || palette[0];
      const value = [current.name, mode() === 'dark' ? '深色' : '浅色'];
      if (root.dataset.theme === 'auto') value.push('跟随系统');
      if (root.dataset.themeSave === 'unavailable') value.push('仅本页生效');
      const statusText = value.join(' · ');
      bar.querySelectorAll('[data-theme-label], [data-theme-status]').forEach(el => {
        el.textContent = statusText;
      });
      if (compact) trigger.title = '主题设置 · ' + statusText;
      for (const { button, dot, theme } of choices) {
        button.setAttribute('aria-pressed', String(theme.id === current.id));
        dot.style.background = theme[mode()][2];
      }
      document.querySelectorAll('[data-set-theme]').forEach(button => {
        button.setAttribute('aria-pressed', String(button.dataset.setTheme === root.dataset.theme));
      });
      if (!compact && !panel.hidden) position();
    }

    function notify(source) {
      sync();
      const { theme, accent, themeSave } = root.dataset;
      bar.dispatchEvent(new CustomEvent('layods:themechange', {
        bubbles: true, detail: { theme, accent, source, persistence: themeSave }
      }));
    }

    function set(theme, accent) {
      if ((theme === undefined && accent === undefined) ||
          (theme !== undefined && !validTheme(theme)) ||
          (accent !== undefined && !validAccent(accent))) return false;
      const changes = {};
      if (theme !== undefined) changes.theme = theme;
      if (accent !== undefined) changes.accent = accent;
      Object.assign(root.dataset, changes);
      persist(changes);
      notify('selection');
      return true;
    }

    document.querySelectorAll('[data-set-theme]').forEach(button => {
      if (button.dataset.layodsBound === 'true') return;
      button.dataset.layodsBound = 'true';
      button.addEventListener('click', () => set(button.dataset.setTheme));
    });
    prefersDark.addEventListener('change', () => {
      if (root.dataset.theme === 'auto') notify('system');
    });
    window.addEventListener('storage', event => {
      if (!key || event.key !== key || adapter !== undefined) return;
      try {
        const storage = store();
        if (event.storageArea !== storage) return;
        const saved = decode(storage.getItem(key));
        if (!Object.keys(saved).length) return;
        Object.assign(root.dataset, saved, pending);
        if (!Object.keys(pending).length) root.dataset.themeSave = 'restored';
      } catch {
        root.dataset.themeSave = 'unavailable';
      }
      notify('storage');
    });
    sync();
    return { set, sync, mode, close, position };
  }

  return { restore, disclosure, mount };
})();

LayoDSTheme.restore();
