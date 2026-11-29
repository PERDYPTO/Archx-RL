'use strict';
// Tokens stay in the page's promise result and are never rendered, logged,
// stored, or sent to this origin. The authorized browser runner consumes them.
window.archxStage = Object.freeze({
  issue(sitekey, action) {
    return new Promise((resolve, reject) => {
      if (!window.turnstile || typeof sitekey !== 'string' || typeof action !== 'string') {
        reject(new Error('widget unavailable'));
        return;
      }
      let widget;
      let done = false;
      const finish = (token) => {
        if (done) return;
        done = true;
        clearTimeout(deadline);
        if (widget !== undefined) {
          try { window.turnstile.remove(widget); } catch (_) { /* best effort */ }
        }
        if (typeof token === 'string' && token.length > 0 && token.length <= 2048) resolve(token);
        else reject(new Error('widget failed'));
      };
      const deadline = setTimeout(() => finish(null), 45000);
      try {
        widget = window.turnstile.render('#turnstile', {
          sitekey,
          action,
          callback: finish,
          'error-callback': () => finish(null),
          'expired-callback': () => finish(null),
          'timeout-callback': () => finish(null),
        });
        if (done && widget !== undefined) {
          try { window.turnstile.remove(widget); } catch (_) { /* best effort */ }
        }
      } catch (_) {
        finish(null);
      }
    });
  }
});
