// Drost Sentry console: renders the bounded view the console server pushes.
// Every value from the server is placed with textContent. Request paths come
// from attackers, so nothing here ever builds markup from data.
'use strict';

(function () {
  var view = { filter: 'all', snap: null, lastAt: 0 };

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function fill(parent, nodes) { parent.replaceChildren.apply(parent, nodes); }

  function clock(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return ''; }
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  function sentence(word) { return word ? word.charAt(0).toUpperCase() + word.slice(1) : ''; }

  function shortRule(rule) { return String(rule || '').replace(/^http\./, ''); }

  // readable shows a request target the way a person reads it: percent
  // escapes decoded where that is possible, control characters made visible.
  // The exact bytes stay in the tooltip. It is only ever set as text.
  function readable(target) {
    var text = String(target);
    try { text = decodeURIComponent(text.replace(/[+]/g, '%20')); } catch (e) { text = String(target); }
    var out = '';
    for (var i = 0; i < text.length; i++) {
      var code = text.charCodeAt(i);
      var hidden = code < 32 || (code >= 127 && code < 160) || code === 8232 || code === 8233;
      out += hidden ? String.fromCharCode(65533) : text.charAt(i);
    }
    return out;
  }

  var classNames = { attempt: 'Attack attempt', reconnaissance: 'Reconnaissance', consequence: 'Consequence', reflection: 'Reflection' };

  var stateNames = {
    requested: 'Requested', denied: 'Refused', authorized: 'Authorized', dispatched: 'Applying', applied: 'In force',
    verified: 'Verified', verification_failed: 'Verification failed', failed: 'Failed', outcome_unknown: 'Outcome unknown',
    expired: 'Expired', revoking: 'Releasing', reverted: 'Released', superseded: 'Superseded'
  };

  function renderLink(snap) {
    var link = snap.link || {};
    var node = $('link');
    node.className = 'link ' + (link.state || 'connecting');
    var text = 'Connecting to Sentry';
    if (link.state === 'live') { text = 'Live'; }
    if (link.state === 'retrying') { text = 'Reconnecting' + (link.detail ? ' (' + link.detail + ')' : ''); }
    $('link-text').textContent = text;
    $('sampled').hidden = !link.sampled;
    $('paths-hidden').hidden = !!link.raw_reads;
    var target = $('target');
    target.hidden = !snap.target;
    target.textContent = snap.target || '';
    $('subtitle').textContent = 'Everything reaching ' + (snap.target || 'this target') + ' through Sentry, as it happens.';
  }

  function renderBanner(snap) {
    var inc = snap.incident;
    var node = $('banner');
    node.hidden = !inc;
    if (!inc) { return; }
    var contained = inc.state === 'contained';
    node.className = 'banner' + (contained ? ' contained' : '');
    $('banner-state').textContent = contained ? 'Contained' : 'Open';
    $('banner-title').textContent = inc.title;
    var detail = sentence(inc.severity) + ' severity, from ' + inc.source + '.';
    if (contained) {
      var seconds = Math.round((inc.contained_after_ms || 0) / 1000);
      detail = 'Contained by ' + (inc.contained_by || 'a control') + ' ' + plural(seconds, 'second', 'seconds') + ' after it opened.';
    }
    $('banner-detail').textContent = detail;
  }

  function renderKPIs(snap) {
    var k = snap.kpi || {};
    $('kpi-rps').textContent = (k.requests_per_second || 0).toFixed(1);
    $('kpi-total').textContent = k.total ? plural(k.total, 'request', 'requests') + ' since the console started' : 'No requests yet';
    $('kpi-stored').textContent = k.stored_p95_ms || 0;
    $('kpi-flagged').textContent = k.flagged || 0;
    $('kpi-incidents').textContent = k.open_incidents ? plural(k.open_incidents, 'active incident', 'active incidents') : 'No active incidents';
    $('kpi-blocked').textContent = k.blocked || 0;
    $('kpi-controls').textContent = k.live_controls ? plural(k.live_controls, 'control', 'controls') + ' in force' : 'No controls in force';
  }

  function renderChart(snap) {
    var buckets = snap.buckets || [];
    var peak = 0;
    buckets.forEach(function (b) { peak = Math.max(peak, b.forwarded + b.flagged + b.blocked); });
    var unit = peak <= 4 ? 16 : 76 / peak;
    fill($('chart'), buckets.map(function (b) {
      var col = el('div', 'col');
      [['blocked', b.blocked], ['flagged', b.flagged], ['forwarded', b.forwarded]].forEach(function (part) {
        if (!part[1]) { return; }
        var bar = el('div', 'bar ' + part[0]);
        bar.style.height = Math.max(2, Math.round(part[1] * unit)) + 'px';
        col.appendChild(bar);
      });
      return col;
    }));
  }

  function outcomeChip(r) {
    if (r.outcome === 'blocked') { return el('span', 'chip blocked', 'Blocked'); }
    if (r.outcome === 'flagged') { return el('span', 'chip flagged', shortRule(r.rule) || 'Flagged'); }
    if (r.simulated) { return el('span', 'chip platform', 'Would block'); }
    if (r.outcome === 'other') { return el('span', 'chip', String(r.detail || 'Not forwarded').replace(/_/g, ' ')); }
    return el('span', 'chip', 'Forwarded');
  }

  function renderRequests(snap) {
    var rows = (snap.requests || []).filter(function (r) {
      return view.filter === 'all' || r.outcome === view.filter;
    });
    var want = Math.max(12, Math.min(26, Math.round((24 + (snap.detections || []).length * 70 + (snap.timeline || []).length * 72) / 36)));
    rows = rows.slice(0, want);
    if (!rows.length) {
      var text = view.filter === 'all' ? 'Waiting for the first request.' : 'No ' + view.filter + ' requests in view.';
      fill($('requests'), [el('div', 'empty', text)]);
      return;
    }
    fill($('requests'), rows.map(function (r) {
      var row = el('div', 'row ' + r.outcome);
      row.appendChild(el('span', 'c-time', clock(r.time)));
      row.appendChild(el('span', 'c-method', r.method));
      var path = r.path ? el('span', 'c-path raw', readable(r.path)) : el('span', 'c-path route', r.route ? 'Route ' + r.route : 'No named route');
      path.title = r.path || path.textContent;
      row.appendChild(path);
      row.appendChild(el('span', 'c-status', r.status || ''));
      row.appendChild(el('span', 'c-source', r.source));
      var cell = el('span', 'c-outcome');
      cell.appendChild(outcomeChip(r));
      row.appendChild(cell);
      return row;
    }));
  }

  function renderDetections(snap) {
    var list = snap.detections || [];
    if (!list.length) {
      fill($('detections'), [el('div', 'empty', 'Nothing flagged. Rules are watching every request.')]);
      return;
    }
    fill($('detections'), list.map(function (d) {
      var item = el('div', 'item');
      var line = el('div', 'line');
      line.appendChild(el('span', 'rule', d.rule));
      var high = d.severity === 'high' || d.severity === 'critical';
      line.appendChild(el('span', 'chip' + (high ? ' high' : ''), sentence(d.severity) + ' severity'));
      item.appendChild(line);
      var facts = el('div', 'facts');
      facts.appendChild(el('span', '', classNames[d.class] || sentence(d.class)));
      facts.appendChild(el('span', '', d.source));
      facts.appendChild(el('span', '', plural(d.count, 'request', 'requests')));
      facts.appendChild(el('span', '', 'first at ' + clock(d.first_seen)));
      item.appendChild(facts);
      return item;
    }));
  }

  function renderTimeline(snap) {
    var list = snap.timeline || [];
    if (!list.length) {
      fill($('timeline'), [el('div', 'empty', 'No agent activity. Agents act when an incident is escalated to them.')]);
      return;
    }
    fill($('timeline'), list.map(function (s) {
      var step = el('div', 'step');
      step.appendChild(el('time', '', clock(s.at)));
      var body = el('div', 'body');
      body.appendChild(el('span', 'chip ' + s.actor, s.label));
      body.appendChild(el('span', '', s.text));
      step.appendChild(body);
      return step;
    }));
  }

  function remaining(iso) {
    var left = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
    if (isNaN(left) || left <= 0) { return 'Due now'; }
    var m = Math.floor(left / 60), s = left % 60;
    return (m < 10 ? '0' : '') + m + ':' + (s < 10 ? '0' : '') + s;
  }

  function fact(label, value, valueClass) {
    var node = el('div', 'fact');
    node.appendChild(el('span', 'k', label));
    if (typeof value === 'string') { value = el('span', 'v' + (valueClass ? ' ' + valueClass : ''), value); }
    node.appendChild(value);
    return node;
  }

  function renderControls(snap) {
    var list = snap.controls || [];
    if (!list.length) {
      fill($('controls'), [el('div', 'empty', 'No controls in force. Every request is forwarded.')]);
      return;
    }
    fill($('controls'), list.map(function (c) {
      var row = el('div', 'control' + (c.live ? '' : ' ended'));
      var what = el('div', 'what');
      what.appendChild(el('strong', '', c.title));
      what.appendChild(el('span', '', c.scope + (c.mode === 'simulate' ? '. Simulation: traffic is still forwarded.' : '')));
      row.appendChild(what);
      row.appendChild(fact('Requested by', c.by, 'by'));
      row.appendChild(fact('State', el('span', 'chip' + (c.verified ? ' good' : ''), stateNames[c.state] || sentence(c.state))));
      row.appendChild(fact(c.live ? 'Expires in' : 'Ended', c.live && c.expires_at ? remaining(c.expires_at) : (c.live ? 'No expiry set' : stateNames[c.state] || ''), 'mono'));
      row.appendChild(fact('Requests blocked', String(c.blocked || 0), 'mono'));
      return row;
    }));
  }

  function render() {
    var snap = view.snap;
    if (!snap) { return; }
    renderLink(snap);
    renderBanner(snap);
    renderKPIs(snap);
    renderChart(snap);
    renderRequests(snap);
    renderDetections(snap);
    renderTimeline(snap);
    renderControls(snap);
  }

  function offline() {
    var node = $('link');
    node.className = 'link retrying';
    $('link-text').textContent = 'Console server unreachable';
  }

  function connect() {
    var source = new EventSource('api/stream');
    source.addEventListener('snapshot', function (event) {
      try { view.snap = JSON.parse(event.data); } catch (e) { return; }
      view.lastAt = Date.now();
      render();
    });
    source.onerror = offline;
    setInterval(function () {
      if (view.lastAt && Date.now() - view.lastAt > 5000) { offline(); }
    }, 2000);
  }

  $('filters').addEventListener('click', function (event) {
    var button = event.target.closest('button[data-filter]');
    if (!button) { return; }
    view.filter = button.getAttribute('data-filter');
    Array.prototype.forEach.call($('filters').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-pressed', String(b === button));
    });
    render();
  });

  connect();
})();
