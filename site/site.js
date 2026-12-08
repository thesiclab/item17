'use strict';

const lines = [...document.querySelectorAll('#transcript code > span')];
const flow = document.querySelector('#request-flow');
const chain = document.querySelector('.chain');
const panels = [flow, chain].filter(Boolean);
const requestControls = document.querySelector('#request-controls');
const forge = document.querySelector('#forge');
const controls = document.querySelector('#motion-controls');
const pause = document.querySelector('#pause');
const reduce = matchMedia('(prefers-reduced-motion: reduce)');
const replayDuration = 5400;
let elapsed = replayDuration;
let previous = null;
let frame = 0;
let paused = false;

function render() {
  const progress = Math.min(1, elapsed / replayDuration);
  for (const [index, line] of lines.entries()) {
    line.toggleAttribute('data-pending', progress < index / (lines.length - 1));
  }
}

function tick(now) {
  frame = 0;
  if (previous !== null) elapsed += now - previous;
  previous = now;
  render();
  if (elapsed < replayDuration) frame = requestAnimationFrame(tick);
}

function stopTick() {
  cancelAnimationFrame(frame);
  frame = 0;
  previous = null;
}

function trace(figure) {
  if (reduce.matches) return;
  figure.dataset.tracing = '';
  for (const packet of figure.querySelectorAll('.packet, .chain-packet')) {
    for (const animation of packet.getAnimations()) animation.currentTime = 0;
  }
}

function replay() {
  if (reduce.matches) return;
  stopTick();
  elapsed = 0;
  render();
  if (!paused) frame = requestAnimationFrame(tick);
}

const enter = new IntersectionObserver(entries => {
  for (const { target, isIntersecting } of entries) {
    if (!isIntersecting) continue;
    enter.unobserve(target);
    trace(target);
  }
}, { threshold: 0.25 });

function setMotionPreference() {
  if (controls) controls.hidden = reduce.matches;
  for (const panel of panels) {
    if (reduce.matches) {
      enter.unobserve(panel);
      delete panel.dataset.tracing;
    } else {
      enter.observe(panel);
    }
  }
  if (reduce.matches) {
    stopTick();
    elapsed = replayDuration;
    render();
  }
}

pause?.addEventListener('click', () => {
  paused = !paused;
  document.documentElement.toggleAttribute('data-paused', paused);
  pause.textContent = paused ? 'Resume motion' : 'Pause motion';
  if (paused) stopTick();
  else if (elapsed < replayDuration && !frame) frame = requestAnimationFrame(tick);
});

document.querySelector('#replay')?.addEventListener('click', replay);

if (requestControls) {
  const states = [...requestControls.querySelectorAll('button')];
  for (const button of states) {
    button.addEventListener('click', () => {
      flow.dataset.state = button.dataset.state;
      for (const state of states) state.setAttribute('aria-pressed', String(state === button));
      enter.unobserve(flow);
      trace(flow);
    });
  }
  requestControls.hidden = false;
}

if (forge) {
  forge.addEventListener('click', () => {
    const forged = chain.toggleAttribute('data-forged');
    forge.setAttribute('aria-pressed', String(forged));
    enter.unobserve(chain);
    trace(chain);
  });
  forge.hidden = false;
}

if (panels.length || controls) {
  reduce.addEventListener('change', setMotionPreference);
  setMotionPreference();
}

if (navigator.clipboard?.writeText) {
  const status = document.querySelector('#copy-status');
  for (const button of document.querySelectorAll('[data-copy]')) {
    button.hidden = false;
    button.addEventListener('click', async () => {
      const code = document.getElementById(button.dataset.copy);
      status.textContent = '';
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = 'Copied';
        status.textContent = 'Command copied to the clipboard.';
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = 'Selected';
        status.textContent = 'Clipboard unavailable. Use your copy shortcut on the selected command.';
      }
    });
  }
}
