// BridgeControll – the motion guard (docs/14 §5.5). Bridge's own code, it works for every design package:
// - the motion setting: Auto follows Windows "Show animations" (prefers-reduced-motion: off → Off, on → Full), an
//   explicit Full/Subtle/Off always counts; <html data-motion> always holds the effective value;
// - window or tab not visible → <html data-paused> (bridge-lock pauses every CSS animation) and the animations this
//   guard controls pause too; visible again → everything goes on where it stood;
// - at most LIMIT CSS animations run at once (24, on weak PCs 12; <html data-weak>): above it a finite one jumps to
//   its end (the content is there, only without motion), an endless one (decoration) pauses and goes on as soon as
//   there is room, the oldest waiting one first. Bridge's loaders and transitions are never counted or stopped.
'use strict';

(() => {
  const html = document.documentElement;
  const cores = navigator.hardwareConcurrency || 8;
  const memory = navigator.deviceMemory || 8;
  const weak = cores <= 4 || memory <= 4;
  const LIMIT = weak ? 12 : 24;
  // Most animations remembered as waiting (only a page gone wrong has more; the rest simply stays paused).
  const MAX_WAITING = 512;
  // Bridge's loaders say "something is working": never counted, never stopped.
  const LOADERS = '.b-spin, .b-ring, .b-pill__spin, .b-loader-arch, .b-loader-arch *, .b-stones, .b-stones *, .b-bar__run, .b-bar__fill';
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  const SETTINGS = ['auto', 'full', 'subtle', 'off'];
  let setting = SETTINGS.includes(html.dataset.motion) ? html.dataset.motion : 'auto';
  const waiting = [];
  let hiddenHeld = [];
  let scheduled = false;

  if (weak) html.dataset.weak = '';

  function effective() {
    if (setting === 'auto') return reduce.matches ? 'off' : 'full';
    return setting;
  }

  function applySetting() { html.dataset.motion = effective(); }

  function counted(animation) {
    if (typeof CSSAnimation !== 'function' || !(animation instanceof CSSAnimation)) return false;
    const target = animation.effect && animation.effect.target;
    if (!target || !target.isConnected) return false;
    return !(target.closest && target.closest(LOADERS));
  }

  function endless(animation) {
    const timing = animation.effect.getComputedTiming();
    return timing.iterations === Infinity || timing.endTime === Infinity;
  }

  function running() {
    return document.getAnimations().filter((animation) => animation.playState === 'running' && counted(animation));
  }

  // Keeps the page at LIMIT running animations: the newest ones beyond it stop, waiting ones go on when there is room.
  function enforce() {
    scheduled = false;
    if (document.hidden || typeof document.getAnimations !== 'function') return;
    const list = running();
    if (list.length > LIMIT) {
      // Newest first (a pending one has no start time yet: it is the newest).
      list.sort((a, b) => (b.startTime === null ? Infinity : b.startTime) - (a.startTime === null ? Infinity : a.startTime));
      for (const animation of list.slice(0, list.length - LIMIT)) {
        try {
          if (endless(animation)) {
            animation.pause();
            if (waiting.length < MAX_WAITING) waiting.push(animation);
          } else {
            animation.finish();
          }
        } catch (_) { /* an animation that ended meanwhile */ }
      }
      return;
    }
    let room = LIMIT - list.length;
    while (room > 0 && waiting.length) {
      const animation = waiting.shift();
      const target = animation.effect && animation.effect.target;
      if (!target || !target.isConnected || animation.playState !== 'paused') continue;
      animation.play();
      room -= 1;
    }
  }

  function schedule() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(enforce);
  }

  function onVisibility() {
    if (document.hidden) {
      html.dataset.paused = '';
      // Animations this guard has played are controlled by script now: pause them by script as well.
      hiddenHeld = typeof document.getAnimations === 'function'
        ? document.getAnimations().filter((animation) => animation.playState === 'running') : [];
      hiddenHeld.forEach((animation) => { try { animation.pause(); } catch (_) { /* gone */ } });
    } else {
      delete html.dataset.paused;
      hiddenHeld.forEach((animation) => { try { if (animation.playState === 'paused') animation.play(); } catch (_) { /* gone */ } });
      hiddenHeld = [];
      schedule();
    }
  }

  applySetting();
  if (document.hidden) onVisibility();
  reduce.addEventListener('change', applySetting);
  document.addEventListener('visibilitychange', onVisibility);
  document.addEventListener('animationstart', schedule, true);
  document.addEventListener('animationend', schedule, true);
  document.addEventListener('animationcancel', schedule, true);
  // Elements that vanish do not send events to the document: look once a second (only while visible, cheap).
  window.setInterval(() => { if (!document.hidden && waiting.length) schedule(); }, 1000);

  Object.defineProperty(window, 'BridgeMotion', {
    value: Object.freeze({
      // The motion setting (auto, full, subtle, off) - the effective value goes to <html data-motion>.
      set(value) {
        if (!SETTINGS.includes(value)) return;
        setting = value;
        applySetting();
      },
      setting: () => setting,
      effective,
      weak,
      limit: LIMIT,
      // Events of the animation blocks at once (docs/14 §5.6a, stage 3).
      events: weak ? 3 : 6,
    }),
    writable: false,
    configurable: false,
  });
})();
