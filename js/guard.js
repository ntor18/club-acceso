'use strict';
(function () {
  try {
    var sp = new URLSearchParams(window.location.search);
    var tok = sp.get('u') || sp.get('v') || sp.get('k') || '';
    if (!tok && window.location.hash) {
      var rawH = window.location.hash.slice(1);
      var hp = new URLSearchParams(rawH.indexOf('=') >= 0 ? rawH : 'u=' + rawH);
      tok = hp.get('u') || hp.get('v') || '';
    }
    if (!tok) {
      tok = sessionStorage.getItem('pv_inv_tok') || '';
    }
    if (!tok) {
      window.location.replace('/not-found');
    }
  } catch (_e) {
    window.location.replace('/not-found');
  }
})();
