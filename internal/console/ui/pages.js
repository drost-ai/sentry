// Drost Sentry console: the pages besides the live view. Each page function
// returns a promise of DOM nodes built from one JSON view of the console
// server. As everywhere in the console, data is only ever placed as text.
'use strict';

(function () {
  var C = window.DrostConsole;
  var el = C.el, add = C.add, fact = C.fact;
  var revealed = {};

  function card(title, swatch, right) {
    var section = el('section', 'card');
    var head = el('div', 'card-head ruled');
    if (swatch) { head.appendChild(el('span', 'swatch ' + swatch)); }
    head.appendChild(el('h2', '', title));
    if (right) { add(head, typeof right === 'string' ? el('span', 'head-note', right) : right); }
    section.appendChild(head);
    return section;
  }

  function heading(title, sub, crumb) {
    var wrap = el('div', 'page-head');
    if (crumb) {
      var trail = el('div', 'crumbs');
      var back = el('a', '', crumb[0]);
      back.href = crumb[1];
      add(trail, back, el('span', '', '/'), el('span', 'mono', crumb[2]));
      wrap.appendChild(trail);
    }
    var line = el('div', 'heading');
    line.appendChild(el('h1', '', title));
    for (var i = 3; i < arguments.length; i++) { if (arguments[i]) { line.appendChild(arguments[i]); } }
    wrap.appendChild(line);
    if (sub) { wrap.appendChild(el('p', 'sub', sub)); }
    return wrap;
  }

  function empty(text) { return el('div', 'empty', text); }

  function link(text, href, className) {
    var a = el('a', className || '', text);
    a.href = href;
    return a;
  }

  function grid() {
    var g = el('div', 'facts-grid');
    for (var i = 0; i < arguments.length; i++) { if (arguments[i]) { g.appendChild(arguments[i]); } }
    return g;
  }

  function shortID(id) { return id && id.length > 14 ? id.slice(0, 12) + '...' : (id || ''); }

  function incidentChip(state) {
    var names = { open: 'Open', contained: 'Contained', quiet: 'Quiet', closed: 'Closed' };
    var cls = { open: ' open', contained: ' blocked', quiet: '', closed: '' };
    return el('span', 'chip' + (cls[state] || ''), names[state] || C.sentence(state));
  }

  function note(text) { return el('p', 'note', text); }

  // ---- incidents ----------------------------------------------------------

  function incidentList() {
    return C.api('api/incidents').then(function (page) {
      var list = card('Incidents', 'orange', C.plural(page.incidents.length, 'incident', 'incidents'));
      if (!page.incidents.length) {
        list.appendChild(empty('No incidents. Rules are watching every request.'));
      }
      page.incidents.forEach(function (inc) {
        var row = el('a', 'list-row');
        row.href = '#/incidents/' + inc.incident_id;
        var main = el('div', 'col-main');
        add(main, el('strong', '', inc.title), el('span', 'dim', inc.rules.map(C.shortRule).join(', ')));
        add(row, add(el('span', 'col-state'), incidentChip(inc.state)), main, add(el('span', 'col-sev'), C.severityChip(inc.severity)),
          el('span', 'col-src mono', inc.source), el('span', 'col-num', C.plural(inc.requests, 'request', 'requests')),
          el('span', 'col-time dim', 'last ' + C.dateTime(inc.last_activity_at)));
        list.appendChild(row);
      });
      return [heading('Incidents', 'One incident per source while it stays active. Quiet means no activity for 30 minutes.'), list];
    });
  }

  function stageCell(stage) {
    var cell = el('div', 'stage');
    add(cell, add(el('div', 'label'), el('span', 'swatch ' + stage.kind), el('span', '', stage.label)));
    var value = stage.at ? (stage.kind === 'detected' ? C.clock(stage.at) : '+' + C.span(stage.after_ms)) : 'Not yet';
    add(cell, el('div', 'value' + (stage.at ? '' : ' pending'), value), el('div', 'note', stage.note));
    return cell;
  }

  function controlCard(c) {
    var section = card(c.title, 'teal', C.stateChip(c.state, c.verified));
    var body = el('div', 'card-body');
    body.appendChild(el('p', 'dim', c.scope + (c.mode === 'simulate' ? '. Simulation: traffic is still forwarded.' : '')));
    var when = c.live ? (c.expires_at ? fact('Expires in', C.remaining(c.expires_at), 'mono') : null)
      : (c.ended_at ? fact('Ended', C.dateTime(c.ended_at)) : null);
    body.appendChild(grid(fact('Requested by', c.by, 'by'), fact('Requested', C.dateTime(c.created_at)),
      c.applied_at ? fact('In force since', C.dateTime(c.applied_at)) : null, when,
      c.impact ? fact('Impact preview', c.impact.matched + ' of ' + c.impact.considered + ' requests, ' + C.plural(c.impact.sources, 'source', 'sources')) : null,
      c.verification ? fact('Verification', C.sentence(C.words(c.verification.state)) + (c.verification.probes ? ', ' + c.verification.passed + ' of ' + c.verification.probes + ' probes' : '')) : null,
      fact('Requests blocked', String(c.blocked || 0), 'mono')));
    if (c.denial) { body.appendChild(note('Refused by Sentry: ' + C.words(c.denial.code) + '. ' + c.denial.message)); }
    if (c.reason) {
      add(body, el('p', 'quote', c.reason), note('The reason is the agent\'s own claim. Sentry checks the agent\'s authority and verifies the control separately.'));
    }
    body.appendChild(link('Open control', '#/controls/' + c.action_id, 'more'));
    section.appendChild(body);
    return section;
  }

  function incidentDetail(id) {
    return C.api('api/incidents/' + encodeURIComponent(id)).then(function (d) {
      var inc = d.incident;
      var head = heading(inc.title, '', ['Incidents', '#/incidents', shortID(inc.incident_id)], incidentChip(inc.state), C.severityChip(inc.severity));
      var meta = el('div', 'meta');
      add(meta, fact('Source', inc.source, 'mono'), fact('Target', d.target), fact('Opened', C.dateTime(inc.opened_at)),
        fact('Last activity', C.dateTime(inc.last_activity_at)), fact('Revision', String(inc.revision)),
        d.lifecycle ? fact('Evidence protection', C.sentence(C.words(d.lifecycle.protection))) : null);
      head.appendChild(meta);

      var stages = el('section', 'stages');
      d.stages.forEach(function (s) { stages.appendChild(stageCell(s)); });

      var signals = card('What was detected', 'orange', d.rule_set ? 'Rule set ' + d.rule_set : '');
      d.signals.forEach(function (s) {
        var row = el('div', 'list-row');
        var main = el('div', 'col-main');
        // Match handles are opaque references for policies, not for people.
        var facts = s.facts.filter(function (f) { return f.name.indexOf('handle') < 0; })
          .map(function (f) { return C.words(f.name) + ': ' + f.value; }).join(', ');
        add(main, el('span', 'rule', s.rule), facts ? el('span', 'dim', facts) : null);
        add(row, main, el('span', 'col-src', C.classNames[s.class] || C.sentence(s.class)), el('span', 'col-num', C.plural(s.count, 'request', 'requests')),
          add(el('span', 'col-sev'), C.severityChip(s.severity)));
        signals.appendChild(row);
      });

      var shown = d.evidence.length;
      var evidence = card('Evidence', 'blue', shown + ' of ' + d.evidence_total + ' records. Each is stored before it is cited.');
      if (!shown) { evidence.appendChild(empty('No cited request is readable any more.')); }
      var table = el('div', 'table');
      if (shown) { table.appendChild(C.requestHead()); }
      d.evidence.forEach(function (r) { table.appendChild(C.requestRow(r)); });
      evidence.appendChild(add(el('div', 'scroll'), table));
      if (!d.raw_reads) { evidence.appendChild(note('This console is not reading request lines, so requests show their route only.')); }

      var limits = card('What Sentry cannot tell from this evidence', '');
      var items = el('ul', 'plain');
      d.uncertainties.forEach(function (u) { items.appendChild(el('li', '', u)); });
      if (d.unavailable_planes.length) {
        items.appendChild(el('li', '', 'Not collected here: ' + d.unavailable_planes.map(C.words).join(', ') + '.'));
      }
      if (!items.childNodes.length) { items.appendChild(el('li', '', 'The platform recorded no limits for this incident.')); }
      limits.appendChild(items);

      var left = add(el('div', 'wide stack'), signals, evidence, limits);
      var right = el('div', 'narrow');
      d.assessments.forEach(function (a) {
        var section = card('Agent assessment', 'violet', el('span', 'by', a.agent || 'agent'));
        var body = el('div', 'card-body');
        add(body, add(el('div', 'chips'), el('span', 'chip agent', C.sentence(a.verdict)), el('span', 'chip', C.sentence(a.confidence) + ' confidence')),
          el('p', 'quote', a.summary), el('p', 'dim', 'Cites ' + C.plural(a.citations, 'evidence record', 'evidence records') + ', ' + C.dateTime(a.recorded_at)),
          note('The assessment is the agent\'s own claim. Sentry records it and checks only that the agent may make it.'));
        section.appendChild(body);
        right.appendChild(section);
      });
      if (!d.assessments.length) {
        right.appendChild(add(card('Agent assessment', 'violet'), empty('No agent has assessed this incident.')));
      }
      d.investigations.forEach(function (v) {
        var section = card('Agent investigation', 'violet', el('span', 'by', v.agent));
        var body = el('div', 'card-body');
        add(body, add(el('div', 'chips'), investigationChip(v.outcome)),
          el('p', 'dim', C.dateTime(v.started_at) + ', took ' + C.span(v.duration_ms) + ': ' + C.plural(v.model_calls, 'model call', 'model calls') + ', ' +
            C.plural(v.tool_calls, 'tool call', 'tool calls') + '.'),
          v.note ? el('p', 'quote', v.note) : null,
          link('Open the investigation', '#/investigations/' + v.investigation_id, 'more'));
        section.appendChild(body);
        right.appendChild(section);
      });
      if (!d.investigations.length && d.investigation_records) {
        right.appendChild(add(card('Agent investigation', 'violet'), empty('No agent has recorded an investigation of this incident.')));
      }
      d.controls.forEach(function (c) { right.appendChild(controlCard(c)); });
      if (!d.controls.length) {
        right.appendChild(add(card('Controls', 'teal'), empty('No control was requested for this incident. Its requests are forwarded.')));
      }
      var timeline = card('Response', 'violet');
      if (!d.timeline.length) { timeline.appendChild(empty('Nothing recorded yet.')); }
      d.timeline.forEach(function (s) { timeline.appendChild(C.stepRow(s)); });
      right.appendChild(timeline);

      return [head, stages, add(el('div', 'columns'), left, right)];
    });
  }

  C.pages.incidents = function (id) { return id ? incidentDetail(id) : incidentList(); };

  // ---- investigations -----------------------------------------------------

  function investigationChip(outcome) {
    var names = { assessed: 'Ended in an assessment', no_assessment: 'No assessment', failed: 'Failed' };
    var cls = { assessed: ' agent', no_assessment: ' flagged', failed: ' high' };
    return el('span', 'chip' + (cls[outcome] || ''), names[outcome] || C.sentence(C.words(outcome)));
  }

  var stepNames = { note: 'Note', reasoning: 'Reasoning', message: 'Agent', tool_call: 'Tool call', tool_result: 'Result', assessment: 'Assessment recorded', action: 'Block requested' };

  // A tool's input is JSON the agent wrote. A lone command is shown as the
  // command; anything else as indented JSON, or as it is when it is not JSON.
  function toolInput(text) {
    try {
      var input = JSON.parse(text);
      if (input && typeof input === 'object' && typeof input.command === 'string' && Object.keys(input).length <= 2) { return input.command; }
      return JSON.stringify(input, null, 1);
    } catch (e) {
      return text;
    }
  }

  function traceStep(s) {
    var row = el('div', 'trace-step ' + (stepNames[s.kind] ? s.kind : 'note') + (s.error ? ' failed' : ''));
    var head = el('div', 'trace-head');
    add(head, el('span', 'trace-at mono', '+' + C.span(s.after_ms)), el('span', 'trace-kind', stepNames[s.kind] || C.sentence(C.words(s.kind))),
      s.name ? el('span', 'trace-name mono', s.name) : null, s.error ? el('span', 'chip high', 'Error') : null);
    row.appendChild(head);
    var text = s.kind === 'tool_call' ? toolInput(s.text) : s.text;
    if (text) {
      row.appendChild(el(s.kind === 'tool_call' || s.kind === 'tool_result' ? 'pre' : 'p', 'trace-text', text));
    }
    if (s.cut) { row.appendChild(el('p', 'note', C.plural(s.cut, 'more character was', 'more characters were') + ' left out by the agent.')); }
    if (s.kind === 'action' && /^ac_[a-z2-7]{26}$/.test(s.ref)) { row.appendChild(link('Open the control', '#/controls/' + s.ref, 'more')); }
    return row;
  }

  function investigationDetail(id) {
    return C.api('api/investigations/' + encodeURIComponent(id)).then(function (d) {
      var v = d.investigation;
      var head = heading('Investigation by ' + v.agent, '', ['Incident', '#/incidents/' + v.incident_id, shortID(v.investigation_id)], investigationChip(v.outcome));
      var meta = el('div', 'meta');
      add(meta, fact('Started', C.dateTime(v.started_at)), fact('Took', C.span(v.duration_ms)), fact('Model', v.model || 'not stated', 'mono'),
        fact('Model calls', String(v.model_calls), 'mono'), fact('Tool calls', String(v.tool_calls), 'mono'), fact('Incident revision', String(v.revision)));
      head.appendChild(meta);
      var nodes = [head];
      if (v.note) { nodes.push(add(card('How it ended', 'violet'), add(el('div', 'card-body'), el('p', 'quote', v.note)))); }
      var steps = card('What the agent did', 'violet', C.plural(v.steps, 'step', 'steps') + (v.steps_omitted ? ', ' + v.steps_omitted + ' more left out by the agent' : ''));
      if (!d.steps_read) {
        steps.appendChild(empty('The steps quote evidence, and this console is not set to read raw evidence. They are not shown.'));
      } else {
        d.steps.forEach(function (s) { steps.appendChild(traceStep(s)); });
        steps.appendChild(note('Read through the audited route' + (d.audit_id ? ' (' + d.audit_id + ')' : '') + '. ' + d.claim_notice));
      }
      nodes.push(steps);
      return nodes;
    });
  }

  C.pages.investigations = function (id) {
    return id ? investigationDetail(id) : Promise.resolve([C.message('Not found', 'An investigation is opened from its incident.')]);
  };
  // Opening the page is an audited read of the record; it is not repeated on a timer.
  C.pages.investigations.once = true;

  // ---- controls -----------------------------------------------------------

  function releaseButton(c) {
    var button = el('button', 'button', 'Release');
    button.type = 'button';
    var armed = false, timer = 0;
    button.addEventListener('click', function (event) {
      event.preventDefault();
      if (!armed) {
        armed = true;
        C.hold = true;
        button.textContent = 'Confirm release';
        button.classList.add('danger');
        timer = setTimeout(function () {
          armed = false;
          C.hold = false;
          button.textContent = 'Release';
          button.classList.remove('danger');
        }, 6000);
        return;
      }
      clearTimeout(timer);
      button.disabled = true;
      button.textContent = 'Releasing';
      C.api('api/controls/' + encodeURIComponent(c.action_id) + '/release', true).then(function () {
        C.hold = false;
        C.reload();
      }).catch(function (failure) {
        C.hold = false;
        button.textContent = 'Not released (' + C.words(failure.message) + ')';
      });
    });
    return button;
  }

  function historyNote(c) {
    if (c.denial) { return 'Refused by Sentry: ' + C.words(c.denial.code) + '. Nothing was applied.'; }
    if (c.mode === 'simulate') { return 'Simulation only. Traffic was forwarded.'; }
    if (c.end_reason) { return C.sentence(C.words(c.end_reason)) + '.'; }
    if (c.state === 'expired') { return 'Ran its full time.'; }
    return c.scope;
  }

  function controlList() {
    return C.api('api/controls').then(function (page) {
      var force = card('In force now', 'teal', C.plural(page.in_force.length, 'control', 'controls'));
      if (!page.in_force.length) { force.appendChild(empty('No controls in force. Every request is forwarded.')); }
      page.in_force.forEach(function (c) {
        var row = el('div', 'control');
        var what = el('div', 'what');
        add(what, link(c.title, '#/controls/' + c.action_id, 'strong'), el('span', '', c.scope + (c.mode === 'simulate' ? '. Simulation: traffic is still forwarded.' : '')));
        add(row, what, fact('Requested by', c.by, 'by'), fact('State', C.stateChip(c.state, c.verified)),
          fact('Expires in', c.expires_at ? C.remaining(c.expires_at) : 'No expiry set', 'mono'), fact('Requests blocked', String(c.blocked || 0), 'mono'),
          c.can_release ? releaseButton(c) : null);
        force.appendChild(row);
      });
      if (page.in_force.length) {
        force.appendChild(note('The gateway ends a control on time by itself, even if the platform or the agent is unreachable.'));
      }

      var history = card('History', '', 'The record is append-only.');
      if (!page.history.length) { history.appendChild(empty('No earlier actions.')); }
      page.history.forEach(function (c) {
        var row = el('a', 'list-row');
        row.href = '#/controls/' + c.action_id;
        var main = el('div', 'col-main');
        add(main, el('strong', '', c.title), el('span', 'dim', historyNote(c)));
        add(row, el('span', 'col-time dim mono', C.dateTime(c.created_at)), main, el('span', 'col-src by', c.by), add(el('span', 'col-sev'), C.stateChip(c.state, false)));
        history.appendChild(row);
      });
      var sub = 'Every action at the gateway, who asked for it, and the authority it ran under.';
      return [heading('Controls', sub), force, history,
        page.can_release ? null : note('Releasing a control from the console is off: it was started without an operator credential.')].filter(Boolean);
    });
  }

  function controlDetail(id) {
    return C.api('api/controls/' + encodeURIComponent(id)).then(function (d) {
      var c = d.control;
      var head = heading(c.title, c.scope, ['Controls', '#/controls', shortID(c.action_id)], C.stateChip(c.state, c.verified),
        el('span', 'chip', c.mode === 'simulate' ? 'Simulation' : 'Enforcing'));

      var request = card('Request', 'violet', el('span', 'by', c.by));
      var body = el('div', 'card-body');
      body.appendChild(grid(fact('Requested', C.dateTime(c.created_at)), c.duration_seconds ? fact('For', C.span(c.duration_seconds * 1000)) : null,
        c.grant_id ? fact('Authority', 'Grant ' + shortID(c.grant_id) + ', revision ' + c.grant_revision) : null,
        fact('Evidence cited', C.plural(c.citations, 'record', 'records')),
        c.incident_id ? fact('Incident', link(shortID(c.incident_id), '#/incidents/' + c.incident_id, 'v mono')) : null));
      if (c.reason) { add(body, el('p', 'quote', c.reason), note('The reason is the agent\'s own claim.')); }
      request.appendChild(body);

      var decision = card('Decision and proof', 'teal');
      var facts = el('div', 'card-body');
      if (c.denial) { facts.appendChild(el('p', 'refused', 'Refused by Sentry: ' + C.words(c.denial.code) + '. ' + c.denial.message)); }
      facts.appendChild(grid(c.authorized_at ? fact('Authorized', C.dateTime(c.authorized_at)) : null,
        c.applied_at ? fact('In force since', C.dateTime(c.applied_at)) : null,
        c.live && c.expires_at ? fact('Expires in', C.remaining(c.expires_at), 'mono') : null,
        c.ended_at ? fact('Ended', C.dateTime(c.ended_at)) : null,
        c.end_reason ? fact('How it ended', C.sentence(C.words(c.end_reason))) : null,
        c.impact ? fact('Impact preview', C.sentence(c.impact.state) + ': ' + c.impact.matched + ' of ' + c.impact.considered + ' requests, ' + C.plural(c.impact.sources, 'source', 'sources')) : null,
        c.verification ? fact('Verification', C.sentence(C.words(c.verification.state)) + (c.verification.probes ? ', ' + c.verification.passed + ' of ' + c.verification.probes + ' probes passed' : '')) : null,
        c.release_verification ? fact('Release verification', C.sentence(C.words(c.release_verification.state))) : null,
        fact('Requests blocked', String(c.blocked || 0) + ' seen by this console', 'mono')));
      if (c.can_release) { facts.appendChild(releaseButton(c)); }
      decision.appendChild(facts);

      var ledger = card('Ledger', '', 'Append-only');
      if (!d.ledger.length) { ledger.appendChild(empty('No transitions recorded.')); }
      d.ledger.forEach(function (e) {
        var row = el('div', 'list-row');
        var main = el('div', 'col-main');
        add(main, el('strong', '', (e.from ? (C.stateNames[e.from] || e.from) + ' to ' : '') + (C.stateNames[e.to] || e.to)), e.reason ? el('span', 'dim', e.reason) : null);
        add(row, el('span', 'col-time dim mono', C.dateTime(e.at)), main, el('span', 'col-src dim mono', shortID(e.actor)));
        ledger.appendChild(row);
      });
      return [head, add(el('div', 'columns'), add(el('div', 'wide stack'), decision, ledger), add(el('div', 'narrow'), request))];
    });
  }

  C.pages.controls = function (id) { return id ? controlDetail(id) : controlList(); };

  // ---- evidence -----------------------------------------------------------

  var evidenceForm = /^ev1_[0-9a-f]{32}$/;

  function evidenceList() {
    var open = card('Open a request', 'blue');
    var body = el('div', 'card-body row-form');
    var input = el('input', 'field mono');
    input.type = 'text';
    input.placeholder = 'ev1_ followed by 32 hex digits';
    input.setAttribute('aria-label', 'Evidence ID');
    input.autocomplete = 'off';
    input.spellcheck = false;
    var hint = el('span', 'dim', '');
    var go = el('button', 'button', 'Open');
    go.type = 'button';
    function submit() {
      var id = input.value.trim();
      if (!evidenceForm.test(id)) {
        hint.textContent = 'That is not an evidence ID.';
        return;
      }
      C.hold = false;
      location.hash = '#/evidence/' + id;
    }
    go.addEventListener('click', submit);
    input.addEventListener('keydown', function (event) { if (event.key === 'Enter') { submit(); } });
    input.addEventListener('focus', function () { C.hold = true; });
    input.addEventListener('blur', function () { C.hold = false; });
    open.appendChild(add(body, input, go, hint));

    var recent = card('Recent requests', 'blue', 'From the live view');
    var rows = (C.snap && C.snap.requests) || [];
    if (!rows.length) { recent.appendChild(empty('No requests in view yet.')); }
    var table = el('div', 'table');
    if (rows.length) { table.appendChild(C.requestHead()); }
    rows.forEach(function (r) { table.appendChild(C.requestRow(r)); });
    recent.appendChild(add(el('div', 'scroll'), table));
    var sub = 'Every request Sentry forwards or refuses is stored, encrypted, before anything cites it.';
    return Promise.resolve([heading('Evidence', sub), open, recent]);
  }

  function requestDetail(id) {
    return C.api('api/evidence/' + encodeURIComponent(id)).then(function (d) {
      var r = d.request;
      var title = r.path ? C.readable(r.path) : (r.route ? 'Route ' + r.route : 'Request without a named route');
      var head = heading(r.method + ' ' + title, '', ['Evidence', '#/evidence', shortID(r.evidence_id)], C.outcomeChip(r), el('span', 'chip', 'Status ' + (r.status || 'none')));
      head.classList.add('wrap-title');

      var line = card('Request line', 'blue');
      var body = el('div', 'card-body');
      var seen = revealed[id];
      if (r.path) {
        add(body, el('p', 'mono break', r.path), seen ? grid(fact('Host', seen.host || 'not sent'), fact('User agent', seen.user_agent || 'not sent'), fact('Audit record', seen.audit_id, 'mono')) : null,
          note('Read through the audited raw evidence route. The platform recorded the read under the console\'s principal.'));
      } else if (d.raw_reads) {
        var button = el('button', 'button', 'Read the request line');
        button.type = 'button';
        button.addEventListener('click', function () {
          button.disabled = true;
          C.hold = true;
          C.api('api/evidence/' + encodeURIComponent(id) + '/reveal', true).then(function (out) {
            revealed[id] = out;
            C.hold = false;
            C.reload();
          }).catch(function (failure) {
            C.hold = false;
            button.disabled = false;
            button.textContent = 'Could not read it (' + C.words(failure.message) + ')';
          });
        });
        add(body, el('p', 'dim', 'Ordinary reads never contain a request path. Reading it is recorded by the platform.'), button);
      } else {
        body.appendChild(el('p', 'dim', 'This console is not allowed to read raw evidence, so only the route is known.'));
      }
      line.appendChild(body);

      var facts = card('What happened', '');
      facts.appendChild(add(el('div', 'card-body'), grid(fact('Observed', C.dateTime(r.time)), fact('Took', d.duration_ms + ' ms'),
        fact('Protocol', [d.proto, d.alpn, d.scheme].filter(Boolean).join(', ')), fact('Disposition', C.sentence(C.words(d.disposition))),
        fact('Answered by', d.response_origin === 'sentry' ? 'Sentry' : 'The application'), fact('Reached the application', d.upstream_reached ? 'Yes' : 'No'),
        fact('Request body', d.request_bytes + ' bytes'), fact('Response body', d.response_bytes + ' bytes'),
        fact('Capture', C.sentence(d.completeness)), r.rule ? fact('Flagged by', r.rule, 'mono') : null)));

      var source = card('Source', '');
      source.appendChild(add(el('div', 'card-body'), grid(fact('Address', r.source, 'mono'), fact('Connected from', d.peer_ip, 'mono'),
        fact('How it was established', C.sentence(C.words(d.resolution))), d.trust_rule ? fact('Trust rule', d.trust_rule) : null)));

      var matches = card('Controls that matched', 'teal');
      if (!d.matches.length) { matches.appendChild(empty('No control matched this request.')); }
      d.matches.forEach(function (m) {
        var row = el('a', 'list-row');
        row.href = '#/controls/' + m.action_id;
        add(row, el('span', 'col-main mono', shortID(m.action_id)), el('span', 'col-src', C.sentence(m.mode)), add(el('span', 'col-sev'), el('span', 'chip', C.sentence(C.words(m.effect)))));
        matches.appendChild(row);
      });

      var custody = card('Custody', 'blue');
      if (!d.custody) {
        custody.appendChild(empty('The custody record could not be read.'));
      } else {
        var c = d.custody;
        custody.appendChild(add(el('div', 'card-body'), grid(fact('Capture', C.sentence(c.capture)),
          fact('Stored locally', c.local_durable_at ? C.dateTime(c.local_durable_at) : C.sentence(C.words(c.durability))),
          fact('Archive', C.sentence(C.words(c.archive)) + (c.committed_at ? ', ' + C.dateTime(c.committed_at) : '')),
          fact('Readable from', c.sources.length ? c.sources.join(', ') : C.sentence(c.availability)))));
        c.history.forEach(function (h) {
          var row = el('div', 'list-row');
          add(row, el('span', 'col-time dim mono', C.dateTime(h.at)), el('span', 'col-main', C.sentence(C.words(h.transition))), el('span', 'col-src dim', C.words(h.state)));
          custody.appendChild(row);
        });
      }
      return [head, add(el('div', 'columns'), add(el('div', 'wide stack'), line, facts, custody), add(el('div', 'narrow'), source, matches))];
    });
  }

  C.pages.evidence = function (id) { return id ? requestDetail(id) : evidenceList(); };

  // ---- agents and access --------------------------------------------------

  var capabilityText = {
    'evidence.raw_read': 'Read raw evidence. Every read is recorded.',
    'assessment.submit': 'Record assessments that cite evidence.',
    'action.preview': 'Preview the impact of a control before asking for it.',
    'action.gateway.request_deny': 'Deny matching requests at the gateway.',
    'action.gateway.policy_exemption': 'Exempt requests from a deny.',
    'action.predicate.source': 'Match requests by client address.',
    'action.predicate.body': 'Match requests by their body.',
    'action.release_others': 'Release controls that other principals applied.',
    'incident.close': 'Close incidents.',
    'evidence.hold': 'Hold evidence against retention.',
    'retention.administer': 'Administer retention.'
  };

  function grantCard(g) {
    var section = card(g.principal_name || shortID(g.principal), 'violet', 'Grant ' + shortID(g.grant_id) + ', revision ' + g.revision);
    var body = el('div', 'card-body');
    var may = el('ul', 'checks');
    may.appendChild(el('li', '', 'Read projected evidence, incidents and actions on ' + g.targets.join(', ') + '.'));
    g.capabilities.forEach(function (cap) { may.appendChild(el('li', '', capabilityText[cap] || cap)); });
    body.appendChild(may);
    var acts = g.capabilities.some(function (cap) { return cap.indexOf('action.gateway') === 0; });
    if (acts) {
      body.appendChild(grid(fact('Modes', g.modes.map(C.sentence).join(', ') || 'None'), fact('Longest control', C.span(g.max_duration_seconds * 1000)),
        fact('At a time', String(g.max_concurrent_actions)), fact('Per hour', String(g.max_actions_per_hour)),
        fact('Largest impact', Math.round(g.max_impact_fraction * 100) + '% of traffic')));
    }
    add(body, el('p', 'dim', 'Issued ' + C.dateTime(g.issued_at) + (g.valid_until ? ', valid until ' + C.dateTime(g.valid_until) : ', no end date') + '.'),
      note('A principal can never change its own grant.'));
    section.appendChild(body);
    return section;
  }

  C.pages.access = function () {
    return C.api('api/access').then(function (page) {
      var agents = card('Agents that have acted', 'violet');
      if (!page.agents.length) { agents.appendChild(empty('No agent has requested an action or recorded an assessment on this target.')); }
      page.agents.forEach(function (a) {
        var row = el('div', 'control');
        var what = el('div', 'what');
        add(what, el('strong', 'by', a.name || 'agent'), el('span', 'mono', shortID(a.principal)));
        add(row, what, fact('Actions', String(a.actions), 'mono'), fact('Refused by Sentry', String(a.refused), 'mono'), fact('In force', String(a.in_force), 'mono'),
          fact('Assessments', String(a.assessments), 'mono'), fact('Last seen', C.dateTime(a.last_seen)));
        agents.appendChild(row);
      });

      var self = card('This console', 'blue', el('span', 'chip platform', C.sentence(page.console.role)));
      var body = el('div', 'card-body');
      add(body, el('p', '', 'It reads as the principal ' + page.console.name + '. It cannot apply or change a control with that credential.'));
      var own = el('ul', 'checks');
      page.own_grants.forEach(function (g) {
        own.appendChild(el('li', '', 'Read projected evidence, incidents and actions on ' + g.targets.join(', ') + '.'));
        g.capabilities.forEach(function (cap) { own.appendChild(el('li', '', capabilityText[cap] || cap)); });
      });
      add(body, own, el('p', 'dim', page.can_release ? 'An operator credential is loaded: controls can be released from this console.'
        : 'No operator credential is loaded: controls cannot be released from this console.'));
      self.appendChild(body);

      var nodes = [heading('Agents', 'Who may act on ' + page.target + ', and under what authority.'), agents];
      if (page.admin_read) {
        var grants = el('div', 'grid-cards');
        page.grants.forEach(function (g) { grants.appendChild(grantCard(g)); });
        if (!page.grants.length) { grants.appendChild(add(card('Grants', 'violet'), empty('No active grant covers this target.'))); }
        var principals = card('Who has access', '');
        page.principals.forEach(function (p) {
          var row = el('div', 'list-row');
          add(row, el('strong', 'col-main', p.name), el('span', 'col-src mono dim', shortID(p.principal_id)), el('span', 'col-num dim', C.sentence(p.status)),
            add(el('span', 'col-sev'), el('span', 'chip', C.sentence(p.role))));
          principals.appendChild(row);
        });
        nodes.push(grants, add(el('div', 'columns'), add(el('div', 'wide'), principals), add(el('div', 'narrow'), self)));
      } else {
        nodes.push(self, note('Grants and the full list of principals are shown only when the console is started with an administrator credential.'));
      }
      return nodes;
    });
  };

  // ---- sensors ------------------------------------------------------------

  var planeNames = { process: 'Process', file: 'File', flow: 'Network', log: 'Container logs', audit: 'Kubernetes audit', inventory: 'Inventory' };

  C.pages.sensors = function () {
    return C.api('api/sensors').then(function (page) {
      var head = heading('Sensors', 'What runs inside the target: processes, files, connections, container logs and the Kubernetes audit log.');
      if (page.unavailable) {
        return [head, C.message('Sensor data is not available', 'The platform answered: ' + C.words(page.unavailable) + '.')];
      }
      if (!page.nodes.length) {
        return [head, C.message('No sensors report for ' + page.target,
          'Sensors run on Kubernetes nodes. This target has none, so Sentry holds no process, network, log or audit evidence for it; incidents say so.')];
      }
      var good = 0, planes = 0;
      page.nodes.forEach(function (n) {
        n.planes.forEach(function (p) { planes++; if (p.state === 'verified' || p.state === 'available') { good++; } });
      });
      var kpis = el('section', 'kpis');
      function kpi(label, swatch, value, text) {
        var k = el('div', 'kpi');
        add(k, add(el('div', 'label'), el('span', 'swatch ' + swatch), el('span', '', label)), el('div', 'value', value), el('div', 'note', text));
        kpis.appendChild(k);
      }
      kpi('Records per second', 'blue', page.per_second.toFixed(page.per_second < 10 ? 1 : 0), page.partial ? 'More arrived than the console read' : 'Over the last 3 seconds');
      kpi('Sources reporting', 'teal', String(page.nodes.length), 'Nodes, and the cluster for audit records');
      kpi('Planes covered', 'violet', good + ' of ' + planes, 'Verified or available');

      var coverage = card('Coverage', 'teal');
      page.nodes.forEach(function (n) {
        var row = el('div', 'list-row');
        var chips = el('span', 'col-main chips');
        n.planes.forEach(function (p) {
          var ok = p.state === 'verified' || p.state === 'available';
          var chip = el('span', 'chip' + (ok ? ' good' : ' high'), (planeNames[p.plane] || p.plane) + ': ' + C.words(p.state) + (p.gaps ? ', ' + C.plural(p.gaps, 'gap', 'gaps') : ''));
          if (p.reason) { chip.title = p.reason; }
          chips.appendChild(chip);
        });
        add(row, el('strong', 'col-src', n.node), chips, el('span', 'col-src dim mono', n.producer));
        coverage.appendChild(row);
      });

      var records = card('Records', 'blue', 'Last ' + C.span(page.window_seconds * 1000));
      if (!page.records.length) { records.appendChild(empty('No records in the last ' + C.span(page.window_seconds * 1000) + '.')); }
      page.records.forEach(function (r) {
        var row = el('div', 'list-row');
        add(row, el('span', 'col-time dim mono', C.clock(r.time)), add(el('span', 'col-sev'), el('span', 'chip platform', planeNames[r.plane] || r.plane)),
          el('span', 'col-src mono', r.node || 'cluster'), el('span', 'col-src dim', r.workload), el('span', 'col-main mono', r.text));
        records.appendChild(row);
      });
      return [head, kpis, coverage, records];
    });
  };
  C.pages.sensors.every = 2000;

  // ---- health -------------------------------------------------------------

  C.pages.health = function () {
    return C.api('api/health').then(function (page) {
      var ok = page.status === 'ok';
      var head = heading('Health', 'The platform as the console\'s principal may see it, and the console itself.', null,
        el('span', 'chip' + (ok ? ' good' : ' high'), ok ? 'Healthy' : C.sentence(page.status)));
      var components = card('Platform', 'teal', page.build ? 'Build ' + page.build : '');
      page.components.forEach(function (c) {
        var row = el('div', 'list-row');
        var good = c.status === 'ok';
        add(row, el('strong', 'col-src', C.words(c.component)), el('span', 'col-main dim', c.detail || ''),
          el('span', 'col-time dim', c.last_seen ? 'seen ' + C.clock(c.last_seen) : ''), add(el('span', 'col-sev'), el('span', 'chip' + (good ? ' good' : ' high'), C.sentence(c.status))));
        components.appendChild(row);
      });
      if (!page.components.length) { components.appendChild(empty('The platform reported no components to this principal.')); }

      var custody = card('Evidence custody', 'blue');
      custody.appendChild(add(el('div', 'card-body'), page.custody_read
        ? grid(fact('Overdue for the archive', String(page.custody_overdue), 'mono'), fact('Confirmed lost', String(page.custody_lost), 'mono'))
        : el('p', 'dim', 'The custody exceptions could not be read.')));

      var link = page.link || {};
      var self = card('This console', 'violet', page.console ? 'Version ' + page.console : '');
      self.appendChild(add(el('div', 'card-body'), grid(fact('Link to the platform', C.sentence(link.state || 'unknown') + (link.detail ? ' (' + C.words(link.detail) + ')' : '')),
        fact('Since', C.dateTime(link.since)), fact('Request lines', link.raw_reads ? 'Read through the audited route' : 'Not read'),
        fact('Listing', link.sampled ? 'A sample; every request is counted' : 'Every request'), fact('Platform clock', C.dateTime(page.server_time)))));
      return [head, components, add(el('div', 'columns'), add(el('div', 'wide'), custody), add(el('div', 'narrow'), self))];
    });
  };

  C.start();
})();
