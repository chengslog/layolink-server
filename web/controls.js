/* LayoDS Web · anchored menu, single-value Select and local page navigation. */
'use strict';
window.LayoDSControls = (() => {
  const focus = el => el.focus({ preventScroll: true });
  const px = (style, key) => parseFloat(style.getPropertyValue('--ds-' + key));
  let active;

  // Popup coordinates are local to the panel (outside its scroller) or the viewport.
  function anchored(anchor, box, { end = false, onClose, onLayout } = {}) {
    const panel = anchor.closest('.ds-panel');
    const scroller = panel?.querySelector('.ds-panel-scroll');
    // A native modal puts the document behind it in an inert layer.
    const scope = panel || anchor.closest('dialog[open]') || document.body;
    const viewport = window.visualViewport;
    box.hidden = true;
    box.classList.add('ds-popup');
    scope.append(box);
    anchor.setAttribute('aria-expanded', 'false');
    anchor.setAttribute('aria-controls', box.id);
    const resize = new ResizeObserver(position);
    let listeners;

    function position() {
      if (box.hidden) return;
      const rect = anchor.getBoundingClientRect();
      const host = panel?.getBoundingClientRect();
      const x = viewport?.offsetLeft || 0, y = viewport?.offsetTop || 0;
      const style = getComputedStyle(box);
      const edge = px(style, 'popup-edge'), gap = px(style, 'popup-gap');
      const left = Math.max(host?.left ?? x, x) + edge;
      const top = Math.max(host?.top ?? y, y) + edge;
      const right = Math.min(host ? host.left + scroller.clientWidth : Infinity,
        document.documentElement.clientWidth, x + (viewport?.width || innerWidth)) - edge;
      const bottom = Math.min(host?.bottom ?? Infinity, y + (viewport?.height || innerHeight)) - edge;
      if (!rect.width || rect.bottom <= top || rect.top >= bottom || rect.left >= right || rect.right <= left) {
        close();
        return;
      }
      const width = Math.min(right - left, end ? px(style, 'command-width') : rect.width);
      box.style.width = width + 'px';
      const below = bottom - rect.bottom - gap, above = rect.top - top - gap;
      const limit = px(style, 'select-list-max');
      const natural = Math.min(limit, box.scrollHeight + box.offsetHeight - box.clientHeight);
      const flip = below < natural && above > below;
      box.dataset.side = flip ? 'above' : 'below';
      box.style.maxHeight = Math.max(0, Math.min(limit, flip ? above : below)) + 'px';
      const start = Math.max(left, Math.min(right - width, end ? rect.right - width : rect.left));
      const offset = flip ? rect.top - gap - box.getBoundingClientRect().height : rect.bottom + gap;
      box.style.left = start - (host?.left || 0) + 'px';
      box.style.top = offset - (host?.top || 0) + 'px';
      onLayout?.();
    }

    function outside(event) {
      if (!anchor.contains(event.target) && !box.contains(event.target)) close();
    }

    function open() {
      if (!box.hidden) return position();
      active?.close();
      active = api;
      box.hidden = false;
      anchor.setAttribute('aria-expanded', 'true');
      listeners = new AbortController();
      const { signal } = listeners;
      document.addEventListener('click', outside, { capture: true, signal });
      document.addEventListener('focusin', outside, { signal });
      document.addEventListener('scroll', event => {
        if (!box.contains(event.target)) position();
      }, { capture: true, signal });
      window.addEventListener('resize', position, { signal });
      viewport?.addEventListener('resize', position, { signal });
      viewport?.addEventListener('scroll', position, { signal });
      resize.observe(anchor);
      if (panel) resize.observe(panel);
      position();
    }

    function close(returnFocus = false) {
      if (box.hidden) return;
      listeners.abort();
      resize.disconnect();
      box.hidden = true;
      anchor.setAttribute('aria-expanded', 'false');
      active = null;
      onClose?.();
      if (returnFocus) focus(anchor);
    }
    const api = { open, close, position };
    return api;
  }

  // Scroll the list, never the host. Account for wrapped labels and group headings.
  function reveal(list, item) {
    if (!item || list.hidden) return;
    const bounds = list.getBoundingClientRect(), rect = item.getBoundingClientRect();
    const top = bounds.top + 4, bottom = bounds.bottom - 4;
    if (rect.top < top || rect.height > bottom - top) list.scrollTop += rect.top - top;
    else if (rect.bottom > bottom) list.scrollTop += rect.bottom - bottom;
  }

  function menu(button, dispatch, { beforeOpen } = {}) {
    const list = document.getElementById(button.getAttribute('aria-controls'));
    button.setAttribute('aria-haspopup', 'menu');
    const items = () => [...list.querySelectorAll('[role=menuitem]:not(:disabled):not([hidden])')];
    const popup = anchored(button, list, {
      end: true, onLayout() {
        if (list.contains(document.activeElement)) reveal(list, document.activeElement);
      }
    });
    function move(to) {
      const all = items();
      if (!all.length) return;
      const item = all[(to + all.length) % all.length];
      focus(item);
      reveal(list, item);
    }
    function open(start) {
      beforeOpen?.();
      popup.open();
      move(start);
    }
    button.addEventListener('click', () => list.hidden ? open(0) : popup.close(true));
    button.addEventListener('keydown', e => {
      if (e.isComposing || !['ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      open(e.key === 'ArrowDown' ? 0 : -1);
    });
    list.addEventListener('keydown', e => {
      if (e.isComposing) return;
      if (e.key === 'Tab') return popup.close(true);
      const index = items().indexOf(document.activeElement);
      const positions = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: -1 };
      if (e.key === 'Escape' || Object.hasOwn(positions, e.key)) {
        e.preventDefault();
        e.stopPropagation();
        if (e.key === 'Escape') popup.close(true);
        else move(positions[e.key]);
      }
    });
    list.addEventListener('click', e => {
      const item = e.target.closest('[role=menuitem]');
      if (!item || item.disabled) return;
      popup.close(true);
      dispatch(item.dataset.command);
    });
    return { close: popup.close };
  }

  function pages(panel, home) {
    const scroll = panel.querySelector('.ds-panel-scroll');
    let current = home, origin, offset;
    function open(view, source) {
      if (current !== home) return;
      origin = source;
      offset = scroll.scrollTop;
      home.hidden = true;
      current = view;
      view.hidden = false;
      scroll.scrollTop = 0;
      focus(view.querySelector('h2'));
    }
    function back() {
      if (current === home) return;
      current.hidden = true;
      current = home;
      home.hidden = false;
      scroll.scrollTop = offset;
      focus(origin);
      const r = origin.getBoundingClientRect(), area = scroll.getBoundingClientRect();
      if (r.top >= area.bottom || r.bottom <= area.top) origin.scrollIntoView({ block: 'nearest' });
    }
    panel.addEventListener('keydown', e => {
      if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing || current === home) return;
      e.preventDefault();
      e.stopPropagation();
      current.querySelector('[data-back]').click();
    });
    return { open, back };
  }

  const normalize = value => value.normalize('NFKC').trim().toLowerCase();

  function select(field, { searchable = false, prompt = '搜索选项' } = {}) {
    const labels = [...field.labels];
    if (!field.id || field.multiple || !labels.length || field.hidden) {
      throw new Error('Select requires a visible single select with a unique id and label.');
    }
    const listeners = new AbortController();
    const listen = (el, type, fn) => el.addEventListener(type, fn, { signal: listeners.signal });
    const root = document.createElement('div');
    root.className = 'ds-picker';
    const input = document.createElement(searchable ? 'input' : 'button');
    input.type = searchable ? 'text' : 'button';
    input.id = field.id + '-control';
    input.className = 'ds-select ds-picker-control';
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-haspopup', 'listbox');
    if (searchable) {
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.setAttribute('aria-autocomplete', 'list');
    }
    const summary = document.createElement('small');
    summary.id = field.id + '-detail';
    summary.className = 'ds-picker-detail';
    const live = document.createElement('span');
    live.setAttribute('role', 'status');
    live.className = 'ds-sr-only';
    const line = document.createElement('div');
    line.className = 'ds-picker-line';
    line.append(input);
    // A text input is one line. Overlay its selected value as wrapping text
    // until editing begins, keeping the actual combobox value for assistive tech.
    const value = document.createElement('span');
    if (searchable) {
      value.className = 'ds-picker-value';
      value.setAttribute('aria-hidden', 'true');
      line.append(value);
    }
    root.append(line, summary, live);
    field.after(root);
    field.hidden = true;
    const names = labels.map((label, i) => {
      label.id ||= field.id + '-label-' + i;
      label.htmlFor = input.id;
      return label.id;
    }).join(' ');
    input.setAttribute('aria-labelledby', names);
    const list = document.createElement('div');
    list.id = field.id + '-list';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-labelledby', names);
    list.className = 'ds-picker-list';
    let options = [], highlighted;
    const popup = anchored(input, list, {
      onClose: restore, onLayout: () => reveal(list, highlighted)
    });

    function restore() {
      const selected = field.selectedOptions[0];
      const label = selected?.label || '请选择';
      if (searchable) {
        input.placeholder = field.value ? '' : label;
        input.value = field.value ? label : '';
        value.textContent = input.value;
      } else input.textContent = label;
      input.disabled = field.matches(':disabled');
      input.setAttribute('aria-describedby', [field.getAttribute('aria-describedby'), summary.id].filter(Boolean).join(' '));
      input.dataset.empty = String(!field.value);
      if (field.hasAttribute('aria-invalid')) input.setAttribute('aria-invalid', field.getAttribute('aria-invalid'));
      else input.removeAttribute('aria-invalid');
      const detail = selected?.dataset.detail || '';
      summary.textContent = detail;
      summary.hidden = !detail;
      input.title = [label, detail].filter(Boolean).join(' · ');
      input.removeAttribute('aria-activedescendant');
      live.textContent = '';
      highlighted = null;
    }

    function highlight(item) {
      highlighted?.classList.remove('is-highlighted');
      highlighted = item;
      if (!item) return input.removeAttribute('aria-activedescendant');
      item.classList.add('is-highlighted');
      input.setAttribute('aria-activedescendant', item.id);
      reveal(list, item);
    }

    function render(filter) {
      list.replaceChildren();
      options = [];
      let total = 0, count = 0;
      let parent, group;
      const query = normalize(filter);
      for (const option of field.options) {
        if (!option.value || option.hidden || (option.parentElement !== field && option.parentElement.hidden)) continue;
        total++;
        const groupName = option.parentElement.label || '';
        const detail = option.dataset.detail || '';
        if (!normalize([option.label, detail, groupName].join(' ')).includes(query)) continue;
        count++;
        if (option.parentElement !== parent) {
          parent = option.parentElement;
          group = list;
          if (groupName) {
            group = document.createElement('div');
            group.setAttribute('role', 'group');
            group.setAttribute('aria-label', groupName);
            const title = document.createElement('div');
            title.className = 'ds-picker-group';
            title.setAttribute('aria-hidden', 'true');
            title.textContent = groupName;
            group.append(title);
            list.append(group);
          }
        }
        const item = document.createElement('div');
        item.className = 'ds-picker-option';
        item.id = list.id + '-' + option.index;
        item.dataset.value = option.value;
        item.setAttribute('role', 'option');
        item.setAttribute('aria-selected', String(option.selected));
        const disabled = option.matches(':disabled');
        item.setAttribute('aria-disabled', String(disabled));
        const body = document.createElement('span');
        body.textContent = option.label;
        if (detail) {
          const secondary = document.createElement('small');
          secondary.textContent = detail;
          body.append(secondary);
        }
        const mark = document.createElement('span');
        mark.textContent = disabled ? '不可选' : (option.selected ? '✓' : '');
        mark.setAttribute('aria-hidden', 'true');
        item.append(body, mark);
        group.append(item);
        if (!disabled) options.push(item);
      }
      if (!count) {
        const empty = document.createElement('div');
        empty.className = 'ds-picker-empty';
        empty.setAttribute('role', 'presentation');
        empty.textContent = total ? '没有匹配项，请更换关键词' : '暂无可选项';
        list.append(empty);
        live.textContent = empty.textContent;
      } else live.textContent = '共 ' + count + ' 项，可选 ' + options.length + ' 项';
      list.scrollTop = 0;
      highlight(options.find(el => el.getAttribute('aria-selected') === 'true') || options[0]);
      popup.open();
    }

    function open(filter = '') {
      if (field.disabled) return;
      if (searchable) {
        input.value = filter;
        input.placeholder = prompt;
      }
      render(filter);
    }

    function choose(item) {
      if (!options.includes(item)) return;
      const option = [...field.options].find(o => o.value === item.dataset.value);
      if (!option || option.matches(':disabled') || field.disabled) return;
      const changed = field.value !== option.value;
      field.value = option.value;
      popup.close(true);
      if (changed) {
        field.dispatchEvent(new Event('input', { bubbles: true }));
        field.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }

    listen(input, 'click', () => {
      if (list.hidden) open();
      else if (!searchable) popup.close(true);
    });
    if (searchable) {
      listen(input, 'beforeinput', () => { if (list.hidden) input.value = ''; });
      listen(input, 'input', e => { if (!e.isComposing) open(input.value); });
      listen(input, 'compositionend', () => open(input.value));
    }
    listen(input, 'keydown', e => {
      if (e.isComposing || e.altKey || e.ctrlKey || e.metaKey) return;
      const key = e.key;
      if (list.hidden) {
        if (['Enter', ' ', 'ArrowDown', 'ArrowUp'].includes(key)) {
          e.preventDefault();
          open();
          if (key === 'ArrowUp' && !field.value) highlight(options.at(-1));
        }
        return;
      }
      if (key === 'Tab') return popup.close();
      if (key === ' ' && searchable) return;
      if (!['Enter', ' ', 'Escape', 'ArrowDown', 'ArrowUp', 'Home', 'End'].includes(key)) return;
      e.preventDefault();
      e.stopPropagation();
      if (key === 'Escape') return popup.close(true);
      if (key === 'Enter' || key === ' ') return choose(highlighted);
      const current = options.indexOf(highlighted);
      const index = { ArrowDown: Math.min(options.length - 1, current + 1), ArrowUp: Math.max(0, current - 1),
                      Home: 0, End: options.length - 1 }[key];
      highlight(options[index]);
    });
    listen(list, 'mousedown', e => e.preventDefault());
    listen(list, 'click', e => choose(e.target.closest('[role=option]')));
    function refresh() {
      popup.close();
      restore();
    }
    listen(field, 'change', refresh);
    // A microtask can still run before the browser's native reset action.
    if (field.form) listen(field.form, 'reset', () => requestAnimationFrame(() => {
      if (!listeners.signal.aborted) refresh();
    }));
    refresh();
    return {
      refresh, close: popup.close,
      destroy() {
        popup.close();
        listeners.abort();
        list.remove();
        root.remove();
        field.hidden = false;
        labels.forEach(label => { label.htmlFor = field.id; });
      }
    };
  }
  return { select, menu, pages };
})();
