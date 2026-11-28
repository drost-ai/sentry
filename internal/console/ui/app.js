// Drost Sentry console: shared helpers, the live view and the router.
// Every value from the server is placed with textContent. Request paths come
// from attackers, so nothing here ever builds markup from data.
'use strict';

(function () {
  var C = window.DrostConsole = { snap: null, filter: 'all', lastAt: 0, pages: {}, token: 0, timer: 0, hold: false };

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function fill(parent, nodes) { parent.replaceChildren.apply(parent, nodes); return parent; }

  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      if (arguments[i]) { parent.appendChild(arguments[i]); }
    }
    return parent;
  }

  function two(n) { return (n < 10 ? '0' : '') + n; }

  function clock(iso) {
    var d = new Date(iso);
    if (!iso || isNaN(d.getTime())) { return ''; }
    return two(d.getHours()) + ':' + two(d.getMinutes()) + ':' + two(d.getSeconds());
  }

  var months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  function dateTime(iso) {
    var d = new Date(iso);
    if (!iso || isNaN(d.getTime())) { return ''; }
    var today = new Date();
    var sameDay = d.getFullYear() === today.getFullYear() && d.getMonth() === today.getMonth() && d.getDate() === today.getDate();
    return (sameDay ? '' : months[d.getMonth()] + ' ' + d.getDate() + ', ') + clock(iso);
  }

  function span(ms) {
    var s = Math.round(ms / 1000);
    if (s < 90) { return s + ' s'; }
    if (s < 5400) { return Math.round(s / 60) + ' min'; }
    return (s / 3600).toFixed(1) + ' h';
  }

  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  function sentence(word) { return word ? word.charAt(0).toUpperCase() + word.slice(1) : ''; }

  function words(token) { return String(token || '').replace(/_/g, ' '); }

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

  function severityChip(severity) {
    var high = severity === 'high' || severity === 'critical';
    return el('span', 'chip' + (high ? ' high' : ''), sentence(severity) + ' severity');
  }

  function stateChip(state, verified) {
    var cls = verified ? ' good' : (state === 'denied' || state === 'verification_failed' || state === 'failed' ? ' high' : '');
    return el('span', 'chip' + cls, stateNames[state] || sentence(words(state)));
  }

  function outcomeChip(r) {
    if (r.outcome === 'blocked') { return el('span', 'chip blocked', 'Blocked'); }
    if (r.outcome === 'flagged') { return el('span', 'chip flagged', shortRule(r.rule) || 'Flagged'); }
    if (r.simulated) { return el('span', 'chip platform', 'Would block'); }
    if (r.outcome === 'other') { return el('span', 'chip', words(r.detail || 'Not forwarded')); }
    return el('span', 'chip', 'Forwarded');
  }

  // requestRow is one request as a link to its page.
  function requestRow(r) {
    var row = el('a', 'row ' + r.outcome);
    row.href = '#/evidence/' + r.evidence_id;
    add(row, el('span', 'c-time', clock(r.time)), el('span', 'c-method', r.method));
    var path = r.path ? el('span', 'c-path raw', readable(r.path)) : el('span', 'c-path route', r.route ? 'Route ' + r.route : 'No named route');
    path.title = r.path || path.textContent;
    var cell = el('span', 'c-outcome');
    cell.appendChild(outcomeChip(r));
    return add(row, path, el('span', 'c-status', r.status || ''), el('span', 'c-source', r.source), cell);
  }

  function requestHead() {
    var head = el('div', 'row head');
    return add(head, el('span', 'c-time', 'Time'), el('span', 'c-method', 'Method'), el('span', 'c-path', 'Request'),
      el('span', 'c-status', 'Status'), el('span', 'c-source', 'Source'), el('span', 'c-outcome', 'Outcome'));
  }

  function stepRow(s) {
    var step = el('div', 'step');
    var body = el('div', 'body');
    add(body, el('span', 'chip ' + s.actor, s.label), el('span', '', s.text));
    return add(step, el('time', '', clock(s.at)), body);
  }

  function remaining(iso) {
    var left = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
    if (isNaN(left) || left <= 0) { return 'Due now'; }
    return two(Math.floor(left / 60)) + ':' + two(left % 60);
  }

  function fact(label, value, valueClass) {
    var node = el('div', 'fact');
    node.appendChild(el('span', 'k', label));
    if (typeof value === 'string' || typeof value === 'number') { value = el('span', 'v' + (valueClass ? ' ' + valueClass : ''), value); }
    node.appendChild(value);
    return node;
  }

  function api(path, post) {
    var options = { headers: { 'Accept': 'application/json' }, cache: 'no-store' };
    if (post) {
      options.method = 'POST';
      options.headers['X-Drost-Console'] = '1';
    }
    return fetch(path, options).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (body) {
        if (!res.ok) {
          var failure = new Error(body.error || 'http_' + res.status);
          failure.status = res.status;
          throw failure;
        }
        return body;
      });
    });
  }

  // ---- live view ----------------------------------------------------------

  function renderLink(snap) {
    var link = snap.link || {};
    $('link').className = 'link ' + (link.state || 'connecting');
    var text = 'Connecting to Sentry';
    if (link.state === 'live') { text = 'Live'; }
    if (link.state === 'retrying') { text = 'Reconnecting' + (link.detail ? ' (' + words(link.detail) + ')' : ''); }
    $('link-text').textContent = text;
    $('sampled').hidden = !link.sampled;
    $('paths-hidden').hidden = !!link.raw_reads;
    var target = $('target');
    target.hidden = !snap.target;
    target.textContent = snap.target || '';
    $('subtitle').textContent = 'Everything reaching ' + (snap.target || 'this target') + ' through Sentry, as it happens.';
    var k = snap.kpi || {};
    var incidents = $('nav-incidents'), controls = $('nav-controls');
    incidents.hidden = !k.open_incidents;
    incidents.textContent = k.open_incidents || '';
    controls.hidden = !k.live_controls;
    controls.textContent = k.live_controls || '';
  }

  function renderBanner(snap) {
    var inc = snap.incident;
    var node = $('banner');
    node.hidden = !inc;
    if (!inc) { return; }
    var contained = inc.state === 'contained';
    node.className = 'banner' + (contained ? ' contained' : '');
    node.href = '#/incidents/' + inc.incident_id;
    $('banner-state').textContent = contained ? 'Contained' : 'Open';
    $('banner-title').textContent = inc.title;
    var detail = sentence(inc.severity) + ' severity, from ' + inc.source + '.';
    if (contained) {
      detail = 'Contained by ' + (inc.contained_by || 'a control') + ' ' + span(inc.contained_after_ms || 0) + ' after it opened.';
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

  function bars(target, buckets) {
    var peak = 0;
    buckets.forEach(function (b) { peak = Math.max(peak, b.forwarded + b.flagged + b.blocked); });
    var unit = peak <= 4 ? 16 : 76 / peak;
    fill(target, buckets.map(function (b) {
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

  function renderChart(snap) { bars($('chart'), snap.buckets || []); }

  function rank(name, count, extra, mono) {
    var row = el('div', 'rank');
    add(row, el('span', 'name' + (mono ? ' mono' : ''), name));
    (extra || []).forEach(function (node) { row.appendChild(node); });
    row.firstChild.title = name;
    return add(row, el('span', 'n', count));
  }

  function renderStats(snap) {
    var st = snap.stats;
    if (!st) { return; }
    bars($('hour-chart'), st.minutes || []);
    $('stats-total').textContent = st.total
      ? plural(st.total, 'request', 'requests') + ', ' + st.flagged + ' flagged and ' + st.blocked + ' blocked. Counting since the console started.'
      : 'Counting since the console started.';
    $('stats-sources').textContent = st.distinct_sources ? plural(st.distinct_sources, 'source', 'sources') : '';

    var sources = (st.sources || []).map(function (s) {
      var extra = [];
      if (s.flagged) { extra.push(el('span', 'chip flagged', s.flagged + ' flagged')); }
      if (s.blocked) { extra.push(el('span', 'chip blocked', s.blocked + ' blocked')); }
      return rank(s.name, s.requests, extra, true);
    });
    fill($('top-sources'), sources.length ? sources : [el('div', 'empty', 'No requests yet.')]);

    var seen = 0;
    (st.status || []).forEach(function (s) { seen += s.requests; });
    var mix = (st.status || []).map(function (s) {
      var row = el('div', 'rank');
      var meter = el('div', 'meter');
      var bar = el('div', 'fill' + (s.name === '4xx' ? ' warn' : (s.name === '5xx' ? ' bad' : '')));
      bar.style.width = (seen ? Math.max(2, Math.round(s.requests / seen * 100)) : 0) + '%';
      meter.appendChild(bar);
      return add(row, el('span', 'label', s.name === 'none' ? 'none' : s.name), meter, el('span', 'n', s.requests));
    });
    fill($('status-mix'), mix.length ? [el('div', 'sub-head', 'Response status')].concat(mix) : [el('div', 'empty', 'No requests yet.')]);
    var routes = (st.routes || []).map(function (r) { return rank(r.name, r.requests, null, false); });
    fill($('top-routes'), routes.length ? [el('div', 'sub-head', 'Routes')].concat(routes) : []);
  }

  function renderRequests(snap) {
    var rows = (snap.requests || []).filter(function (r) {
      return C.filter === 'all' || r.outcome === C.filter;
    });
    var want = Math.max(12, Math.min(26, Math.round((24 + (snap.detections || []).length * 70 + Math.min((snap.timeline || []).length, 12) * 72) / 36)));
    rows = rows.slice(0, want);
    if (!rows.length) {
      var text = C.filter === 'all' ? 'Waiting for the first request.' : 'No ' + C.filter + ' requests in view.';
      fill($('requests'), [el('div', 'empty', text)]);
      return;
    }
    fill($('requests'), rows.map(requestRow));
  }

  function renderDetections(snap) {
    var list = snap.detections || [];
    if (!list.length) {
      fill($('detections'), [el('div', 'empty', 'Nothing flagged. Rules are watching every request.')]);
      return;
    }
    fill($('detections'), list.map(function (d) {
      var item = el('a', 'item');
      item.href = '#/incidents/' + d.incident_id;
      var line = el('div', 'line');
      add(line, el('span', 'rule', d.rule), severityChip(d.severity));
      var facts = el('div', 'facts');
      add(facts, el('span', '', classNames[d.class] || sentence(d.class)), el('span', '', d.source),
        el('span', '', plural(d.count, 'request', 'requests')), el('span', '', 'first at ' + clock(d.first_seen)));
      return add(item, line, facts);
    }));
  }

  function renderTimeline(snap) {
    var list = snap.timeline || [];
    if (!list.length) {
      fill($('timeline'), [el('div', 'empty', 'No agent activity. Agents act when an incident is escalated to them.')]);
      return;
    }
    fill($('timeline'), list.map(stepRow));
  }

  function controlRow(c) {
    var row = el('a', 'control' + (c.live ? '' : ' ended'));
    row.href = '#/controls/' + c.action_id;
    var what = el('div', 'what');
    add(what, el('strong', '', c.title), el('span', '', c.scope + (c.mode === 'simulate' ? '. Simulation: traffic is still forwarded.' : '')));
    return add(row, what, fact('Requested by', c.by, 'by'), fact('State', stateChip(c.state, c.verified)),
      fact(c.live ? 'Expires in' : 'Ended', c.live && c.expires_at ? remaining(c.expires_at) : (c.live ? 'No expiry set' : stateNames[c.state] || ''), 'mono'),
      fact('Requests blocked', String(c.blocked || 0), 'mono'));
  }

  function renderControls(snap) {
    var list = snap.controls || [];
    if (!list.length) {
      fill($('controls'), [el('div', 'empty', 'No controls in force. Every request is forwarded.')]);
      return;
    }
    fill($('controls'), list.slice(0, 6).map(controlRow));
  }

  function render() {
    var snap = C.snap;
    if (!snap) { return; }
    renderLink(snap);
    if ($('page-live').hidden) { return; }
    renderBanner(snap);
    renderKPIs(snap);
    renderChart(snap);
    renderRequests(snap);
    renderDetections(snap);
    renderTimeline(snap);
    renderControls(snap);
    renderStats(snap);
  }

  function offline() {
    $('link').className = 'link retrying';
    $('link-text').textContent = 'Console server unreachable';
  }

  function connect() {
    var source = new EventSource('api/stream');
    source.addEventListener('snapshot', function (event) {
      try { C.snap = JSON.parse(event.data); } catch (e) { return; }
      C.lastAt = Date.now();
      render();
    });
    source.onerror = offline;
    setInterval(function () {
      if (C.lastAt && Date.now() - C.lastAt > 5000) { offline(); }
    }, 2000);
  }

  $('filters').addEventListener('click', function (event) {
    var button = event.target.closest('button[data-filter]');
    if (!button) { return; }
    C.filter = button.getAttribute('data-filter');
    Array.prototype.forEach.call($('filters').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-pressed', String(b === button));
    });
    render();
  });

  // ---- router -------------------------------------------------------------

  function message(title, text) {
    var card = el('section', 'card');
    return add(card, add(el('div', 'card-head'), el('h2', '', title)), el('div', 'empty', text));
  }

  function show(name, id) {
    var page = C.pages[name];
    var token = C.token;
    if (!page) {
      fill($('page-other'), [message('Not found', 'There is no such page.')]);
      return;
    }
    page(id).then(function (nodes) {
      if (token !== C.token) { return; }
      if (!C.hold) { fill($('page-other'), nodes); }
      // A page marked once is not reloaded: loading it again would repeat an audited read.
      if (page.once) { return; }
      C.timer = setTimeout(function () { if (token === C.token) { show(name, id); } }, page.every || 5000);
    }).catch(function (failure) {
      if (token !== C.token) { return; }
      var text = failure.status === 404 ? 'It does not exist, or this console is not allowed to see it.'
        : 'The console could not load this page (' + words(failure.message) + '). It will try again.';
      fill($('page-other'), [message(failure.status === 404 ? 'Not found' : 'Unavailable', text)]);
      if (failure.status !== 404) {
        C.timer = setTimeout(function () { if (token === C.token) { show(name, id); } }, 5000);
      }
    });
  }

  function route() {
    var parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
    var name = parts[0] || 'live';
    var id = parts[1] ? decodeURIComponent(parts[1]) : '';
    C.token++;
    C.hold = false;
    clearTimeout(C.timer);
    Array.prototype.forEach.call(document.querySelectorAll('[data-nav]'), function (link) {
      // An investigation is reached from its incident.
      var current = link.getAttribute('data-nav') === (name === 'investigations' ? 'incidents' : name);
      link.classList.toggle('current', current);
      if (current) { link.setAttribute('aria-current', 'page'); } else { link.removeAttribute('aria-current'); }
    });
    var live = name === 'live';
    $('page-live').hidden = !live;
    $('page-other').hidden = live;
    if (live) {
      render();
      return;
    }
    fill($('page-other'), [el('div', 'empty', 'Loading.')]);
    window.scrollTo(0, 0);
    show(name, id);
  }

  C.$ = $; C.el = el; C.fill = fill; C.add = add; C.clock = clock; C.dateTime = dateTime; C.span = span; C.plural = plural;
  C.sentence = sentence; C.words = words; C.shortRule = shortRule; C.readable = readable; C.classNames = classNames;
  C.stateNames = stateNames; C.severityChip = severityChip; C.stateChip = stateChip; C.outcomeChip = outcomeChip;
  C.requestRow = requestRow; C.requestHead = requestHead; C.stepRow = stepRow; C.remaining = remaining; C.fact = fact;
  C.api = api; C.message = message; C.reload = route;

  C.start = function () {
    window.addEventListener('hashchange', route);
    connect();
    route();
  };
})();
