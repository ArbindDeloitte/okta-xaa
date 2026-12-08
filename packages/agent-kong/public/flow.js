// Draws how one run (a connect, a chat message, a reset) flowed through the system: a sequence diagram of the calls the
// app made, plus the values of every step, with a stepper (Back / Play / Next) to walk through what happened.
// Used by the live panel on the main page and by /view.
//
// What is OBSERVED (real): each token exchange, each LLM request, each MCP request to Kong, with status, timings and
// Kong's response headers. What happens INSIDE Kong (token check, OPA) cannot be seen by the app, so those arrows are
// INFERRED from Kong's status code and headers, drawn dashed, and listed under "Inside Kong (inferred)".
(function (root) {
  'use strict';

  var LANES = [
    { id: 'agent', label: 'Agent', sub: 'agent-kong' },
    { id: 'okta', label: 'Okta', sub: 'token exchange' },
    { id: 'auth', label: 'Retail Auth', sub: 'access token' },
    { id: 'kong', label: 'Kong', sub: 'gateway' },
    { id: 'opa', label: 'OPA', sub: 'policy' },
    { id: 'portal', label: 'Portal', sub: 'orders MCP' },
    { id: 'llm', label: 'Claude', sub: 'on Bedrock' },
  ];

  var KIND_LABEL = { local: 'App', 'xaa-okta': 'Okta', 'xaa-retail': 'Retail Auth', llm: 'LLM', mcp: 'MCP', portal: 'Portal' };

  /** The short label for a step's kind. Step 3 is "Retail Auth" unless it ran against Okta's own authorization server. */
  function kindLabel(h) {
    if (h.kind === 'xaa-retail' && h.info && h.info['authorization server']) return 'Okta AS';
    return KIND_LABEL[h.kind] || h.kind;
  }

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function short(s, n) {
    s = String(s === undefined || s === null ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }
  function fmt(v) {
    if (v === null || v === undefined || v === '') return null;
    if (typeof v === 'object') {
      try { return JSON.stringify(v); } catch (e) { return String(v); }
    }
    return String(v);
  }
  function ms(n) {
    if (n === undefined || n === null) return '';
    return n >= 1000 ? (n / 1000).toFixed(1) + ' s' : n + ' ms';
  }

  // ---------------------------------------------------------------------------------------------
  // derive(run) -> { arrows, notes }
  //   arrows: one entry per drawn arrow { hop, from, to, label, tone: ok|bad|neutral, dashed, note, first }
  //   notes : hop number -> list of "inside Kong" sentences (inferred)
  // ---------------------------------------------------------------------------------------------
  function derive(run) {
    var arrows = [];
    var notes = {};
    function add(hop, from, to, label, tone, dashed, isNote) {
      var first = !arrows.some(function (a) { return a.hop === hop.n; });
      arrows.push({ hop: hop.n, from: from, to: to, label: short(label, 30), tone: tone, dashed: !!dashed, note: !!isNote, first: first });
    }
    function note(hop, text) {
      (notes[hop.n] = notes[hop.n] || []).push(text);
    }

    run.hops.forEach(function (hop) {
      var st = hop.status;
      var info = hop.info || {};
      var kong = hop.kong || {};
      var upstream = kong['x-kong-upstream-latency'] !== undefined;
      var up = upstream ? ' (upstream latency ' + kong['x-kong-upstream-latency'] + ' ms)' : '';

      if (hop.kind === 'local') {
        var t = hop.title || '';
        var label = /^User (session|ID token)/.test(t) ? 'user signed in' : /^Reused cached/.test(t) ? 'cached token' : /^Okta narrowed/.test(t) ? 'scopes narrowed' : t;
        add(hop, 'agent', 'agent', label, hop.ok ? 'neutral' : 'bad', false, true);
      } else if (hop.kind === 'xaa-okta') {
        add(hop, 'agent', 'okta', hop.ok ? 'ID-JAG ✓' : 'rejected ✗', hop.ok ? 'ok' : 'bad');
      } else if (hop.kind === 'xaa-retail') {
        add(hop, 'agent', 'auth', hop.ok ? 'access token ✓' : 'rejected ✗', hop.ok ? 'ok' : 'bad');
      } else if (hop.kind === 'portal') {
        add(hop, 'agent', 'portal', hop.ok ? 'reset (direct) ✓' : 'reset ' + (st || '✗'), hop.ok ? 'ok' : 'bad');
      } else if (hop.kind === 'llm') {
        var viaKong = /Kong/.test(String(info.route || ''));
        var call = String(hop.title || '').replace('LLM request', 'LLM call');
        if (!viaKong) {
          add(hop, 'agent', 'llm', call + (st ? ' · ' + st : ''), hop.ok ? 'ok' : 'bad');
        } else {
          add(hop, 'agent', 'kong', call, 'neutral');
          if (st === undefined) {
            note(hop, 'No response from Kong: ' + (info.error || 'network error'));
            return;
          }
          if (upstream || hop.ok) {
            add(hop, 'kong', 'llm', 'invoke ' + short(info.model || 'model', 14), 'ok', !upstream);
            note(hop, 'Kong forwarded the request to the model provider' + up + '.');
          }
          var tok = info['input tokens'] !== undefined ? ' · ' + info['input tokens'] + '/' + info['output tokens'] + ' tok' : '';
          add(hop, 'kong', 'agent', st + tok, hop.ok ? 'ok' : 'bad');
        }
      } else if (hop.kind === 'mcp') {
        var rpc = info['JSON-RPC method'] || 'request';
        var isCall = rpc === 'tools/call';
        var name = isCall ? 'tools/call ' + (info.tool || '') : rpc.replace(/^notifications\//, '');
        if (st === undefined) {
          add(hop, 'agent', 'kong', name + ' ✗', 'bad');
          note(hop, 'No response from Kong: ' + (info.error || 'network error'));
          return;
        }
        var reply = typeof info['response body'] === 'string' ? info['response body'] : '';
        if (isCall) {
          add(hop, 'agent', 'kong', name, 'neutral');
          if (st === 401) {
            add(hop, 'kong', 'kong', 'token rejected', 'bad', true);
            add(hop, 'kong', 'agent', '401', 'bad');
            note(hop, 'Kong’s auth strategy rejected the token (missing, expired, wrong issuer or audience). OPA was not asked.');
          } else {
            add(hop, 'kong', 'kong', 'token ✓', 'ok', true);
            note(hop, 'Kong’s auth strategy accepted the token.');
            if (st === 403) {
              add(hop, 'kong', 'opa', 'ask OPA', 'neutral', true);
              add(hop, 'opa', 'kong', 'deny', 'bad', true);
              add(hop, 'kong', 'agent', '403 refused', 'bad');
              note(hop, /Refused by policy/i.test(reply)
                ? 'OPA decided: deny — “' + reply + '”. The request was not forwarded to the portal' + (upstream ? '' : ' (no upstream latency header)') + '.'
                : 'Kong refused the call with 403' + (reply ? ': “' + reply + '”' : '') + '. It was not forwarded to the portal.');
            } else if (st >= 500 && !upstream) {
              add(hop, 'kong', 'opa', 'ask OPA', 'neutral', true);
              add(hop, 'kong', 'agent', String(st), 'bad');
              note(hop, 'Kong answered ' + st + ' without reaching the portal. If OPA is down or unreachable, Kong fails closed with 500.');
            } else {
              add(hop, 'kong', 'opa', 'ask OPA', 'neutral', true);
              add(hop, 'opa', 'kong', 'allow', 'ok', true);
              add(hop, 'kong', 'portal', 'forward', 'ok', !upstream);
              add(hop, 'portal', 'kong', String(st), st < 400 ? 'ok' : 'bad');
              add(hop, 'kong', 'agent', String(st), st < 400 ? 'ok' : 'bad');
              note(hop, 'OPA decided: allow (inferred: the request was forwarded). The portal answered ' + st + up + '.');
            }
          }
        } else if (st === 401 || st === 403 || (st >= 500 && !upstream)) {
          add(hop, 'agent', 'kong', name + ' ' + st, 'bad');
          note(hop, 'Kong answered ' + st + (reply ? ': “' + reply + '”' : '') + ' and did not forward the request.');
        } else {
          add(hop, 'agent', 'portal', name + ' ' + st, st < 400 ? 'ok' : 'bad');
          note(hop, 'Passed through Kong (token check and OPA policy; messages that are not tool calls are allowed for an identified agent)' + up + '.');
        }
      }
    });
    return { arrows: arrows, notes: notes };
  }

  /** One plain-English sentence (or two) saying what happened in this step. Used as the stepper's caption. */
  function describe(hop, notes) {
    var i = hop.info || {};
    var n = (notes && notes[hop.n]) || [];
    var r = i.result ? ' ' + i.result + '.' : '';
    if (hop.kind === 'local') return (hop.title || 'App step') + (i.detail ? ' — ' + i.detail : '') + '.';
    if (hop.kind === 'xaa-okta') {
      return hop.ok ? 'The agent traded the user’s Okta session for an ID-JAG, an identity assertion for the Retail Portal.' + r
        : 'Okta refused the token exchange.' + r;
    }
    if (hop.kind === 'xaa-retail') {
      var asName = i['authorization server'] ? 'Okta authorization server' : 'Retail authorization server';
      return hop.ok ? 'The ' + asName + ' exchanged the ID-JAG for an access token carrying the granted scopes.' + r
        : 'The ' + asName + ' rejected the ID-JAG.' + r;
    }
    if (hop.kind === 'portal') {
      return hop.ok ? 'The agent called the portal directly (not through Kong) to reset the demo data.' + (i.restored ? ' Restored ' + fmt(i.restored) + '.' : '')
        : 'The portal refused the reset (HTTP ' + hop.status + ').';
    }
    if (hop.kind === 'llm') {
      var via = /Kong/.test(String(i.route || '')) ? ' through Kong AI Gateway' : '';
      if (!hop.ok) return 'The model request' + via + ' failed' + (hop.status ? ' with HTTP ' + hop.status : '') + '.' + (n.length ? ' ' + n.join(' ') : '');
      var what = i['asked to call'] ? 'and asked to call ' + i['asked to call'] : 'and answered';
      return 'The agent asked the model (' + (i.model || 'LLM') + ')' + via + ' what to do next. It used ' + i['input tokens'] + ' input / ' + i['output tokens'] + ' output tokens ' + what + '.';
    }
    if (hop.kind === 'mcp') {
      var head = (hop.title || 'MCP request') + ' → HTTP ' + (hop.status === undefined ? 'no response' : hop.status) + '.';
      return head + (n.length ? ' ' + n.join(' ') : '');
    }
    return hop.title || '';
  }

  // ---------------------------------------------------------------------------------------------
  // rendering
  // ---------------------------------------------------------------------------------------------
  var TONE = { ok: '#067647', bad: '#b42318', neutral: '#667085' };

  /** vis = { upTo: highest hop shown (Infinity = all), current: hop being walked through (or null), animate: hop to fade in } */
  /**
   * The lanes for one run. The third lane is "Retail Auth" unless Step 3 of that run went to Okta's own authorization server
   * (the hop says so), in which case it is labelled for what it really was.
   */
  function lanesFor(run) {
    var okta = run && run.hops && run.hops.some(function (h) { return h.kind === 'xaa-retail' && h.info && h.info['authorization server']; });
    return okta ? LANES.map(function (l) { return l.id === 'auth' ? { id: 'auth', label: 'Okta AS', sub: 'custom AS' } : l; }) : LANES;
  }

  function svgFor(arrows, vis, firstNewHop, lanes) {
    lanes = lanes || LANES;
    var W = 640;
    var left = 46;
    var step = (W - 2 * left) / (lanes.length - 1);
    var laneX = {};
    lanes.forEach(function (l, i) { laneX[l.id] = left + i * step; });
    var shown = arrows.filter(function (a) { return a.hop <= vis.upTo; });
    var used = { agent: true };
    shown.forEach(function (a) { used[a.from] = true; used[a.to] = true; });

    var headerH = 50;
    var rowH = 30;
    var rows = Math.max(arrows.length, 1); // the height is fixed from ALL arrows so stepping does not make the page jump
    var H = headerH + 14 + rows * rowH + 10;

    var out = [];
    out.push('<svg class="fl-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Call flow diagram">');
    out.push('<defs>');
    Object.keys(TONE).forEach(function (t) {
      // userSpaceOnUse: the head keeps a fixed size even when a line is drawn thicker
      out.push('<marker id="fl-arr-' + t + '" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="' + TONE[t] + '"/></marker>');
    });
    out.push('</defs>');

    lanes.forEach(function (l) {
      var x = laneX[l.id];
      var dim = used[l.id] ? '' : ' fl-dim';
      out.push('<g class="fl-lane' + dim + '">');
      out.push('<rect x="' + (x - 38) + '" y="2" width="76" height="38" rx="7" class="fl-lane-box"/>');
      out.push('<text x="' + x + '" y="18" text-anchor="middle" class="fl-lane-name">' + esc(l.label) + '</text>');
      out.push('<text x="' + x + '" y="31" text-anchor="middle" class="fl-lane-sub">' + esc(l.sub) + '</text>');
      out.push('<line x1="' + x + '" y1="' + (headerH - 8) + '" x2="' + x + '" y2="' + (H - 4) + '" class="fl-life"/>');
      out.push('</g>');
    });

    if (!arrows.length) {
      out.push('<text x="' + W / 2 + '" y="' + (headerH + 34) + '" text-anchor="middle" class="fl-empty">Waiting for the first call…</text>');
    }

    arrows.forEach(function (a, i) {
      if (a.hop > vis.upTo) return;
      var y = headerH + 14 + i * rowH + rowH / 2;
      var x1 = laneX[a.from];
      var x2 = laneX[a.to];
      var color = TONE[a.tone];
      var cls = 'fl-arrow';
      if (vis.current !== null && vis.current !== undefined) cls += a.hop === vis.current ? ' fl-cur' : ' fl-past';
      if (a.hop === vis.animate || (vis.animate === null && a.hop >= firstNewHop)) cls += ' fl-new';
      var dash = a.dashed ? ' stroke-dasharray="5 4"' : '';
      var badge = a.first
        ? '<circle cx="' + x1 + '" cy="' + y + '" r="8.5" class="fl-badge"/><text x="' + x1 + '" y="' + (y + 3.6) + '" text-anchor="middle" class="fl-badge-n">' + a.hop + '</text>'
        : '<circle cx="' + x1 + '" cy="' + y + '" r="2.5" fill="' + color + '"/>';
      out.push('<g class="' + cls + '" data-hop="' + a.hop + '">');
      if (a.note) {
        // a step that happens inside the app (no call): just a label next to its number
        out.push('<text x="' + (x1 + 15) + '" y="' + (y + 3.5) + '" class="fl-label fl-note" fill="' + color + '">' + esc(a.label) + '</text>');
        out.push(badge);
      } else if (a.from === a.to) {
        // an action inside one component (e.g. Kong checking the token): small loop with the label beside it
        var p = 'M' + (x1 + 9) + ' ' + (y - 6) + ' h14 a5 5 0 0 1 5 5 v2 a5 5 0 0 1 -5 5 h-14';
        out.push('<path d="' + p + '" fill="none" stroke="' + color + '" stroke-width="1.6"' + dash + ' marker-end="url(#fl-arr-' + a.tone + ')"/>');
        out.push('<text x="' + (x1 + 34) + '" y="' + (y + 3.5) + '" class="fl-label" fill="' + color + '">' + esc(a.label) + '</text>');
        out.push(badge);
      } else {
        var dir = x2 > x1 ? 1 : -1;
        var sx = x1 + dir * (a.first ? 9 : 3);
        out.push('<line x1="' + sx + '" y1="' + y + '" x2="' + (x2 - dir * 1) + '" y2="' + y + '" stroke="' + color + '" stroke-width="1.8"' + dash + ' marker-end="url(#fl-arr-' + a.tone + ')"/>');
        out.push('<text x="' + (x1 + x2) / 2 + '" y="' + (y - 5) + '" text-anchor="middle" class="fl-label" fill="' + color + '">' + esc(a.label) + '</text>');
        out.push(badge);
      }
      out.push('</g>');
    });

    out.push('</svg>');
    return out.join('');
  }

  var OUTCOME = {
    running: { text: '● live', cls: 'run' },
    ok: { text: 'completed', cls: 'ok' },
    blocked: { text: 'blocked by Kong', cls: 'bad' },
    error: { text: 'error', cls: 'bad' },
  };
  var KIND_NAME = { connect: 'Connect (token exchange)', chat: 'Chat message', reset: 'Reset demo data' };

  function headerHtml(run) {
    var o = OUTCOME[run.outcome] || OUTCOME.ok;
    var bits = [];
    bits.push('<span class="fl-chip ' + o.cls + '">' + o.text + '</span>');
    bits.push('<b>' + esc(KIND_NAME[run.kind] || run.kind) + '</b>');
    bits.push('<span class="fl-muted">' + new Date(run.startedAt).toLocaleTimeString() + (run.ms !== undefined ? ' · ' + ms(run.ms) : '') + '</span>');
    var rows = [];
    if (run.message) rows.push('<div class="fl-prompt">“' + esc(short(run.message, 220)) + '”</div>');
    var meta = [];
    if (run.profile) meta.push('access: <b>' + esc(run.profile) + '</b>');
    if (run.grantedScope) meta.push('token scope: <code>' + esc(run.grantedScope) + '</code>');
    else if (run.requestedScopes) meta.push('asked for: <code>' + esc(run.requestedScopes.join(' ')) + '</code>');
    if (run.user) meta.push(esc(run.user));
    if (meta.length) rows.push('<div class="fl-meta">' + meta.join(' · ') + '</div>');
    if (run.error) rows.push('<div class="fl-err">' + esc(short(run.error, 300)) + '</div>');
    return '<div class="fl-head"><div class="fl-head-line">' + bits.join(' ') + '</div>' + rows.join('') + '</div>';
  }

  function tableHtml(obj) {
    var rows = Object.keys(obj || {}).map(function (k) {
      var v = fmt(obj[k]);
      return v === null ? '' : '<tr><td>' + esc(k) + '</td><td>' + esc(short(v, 900)) + '</td></tr>';
    }).join('');
    return rows ? '<table class="fl-kv">' + rows + '</table>' : '';
  }

  /** vis.upTo: only steps up to this one are listed. vis.current: the one to keep open (stepping mode). */
  function stepsHtml(run, notes, openSet, vis) {
    var hops = run.hops.filter(function (h) { return h.n <= vis.upTo; });
    if (!hops.length) return '';
    var stepping = vis.current !== null && vis.current !== undefined;
    return hops.map(function (h) {
      var tone = !h.ok ? 'bad' : 'ok';
      var chip = h.status !== undefined ? String(h.status) : h.ok ? 'ok' : 'failed';
      var isOpen = stepping ? h.n === vis.current : openSet.has(h.n) || (!h.ok && !openSet.closed.has(h.n));
      var body = tableHtml(h.info);
      if (notes[h.n]) body += '<div class="fl-infer"><div class="fl-infer-t">Inside Kong (inferred from the response)</div><ul>' + notes[h.n].map(function (t) { return '<li>' + esc(t) + '</li>'; }).join('') + '</ul></div>';
      if (h.kong && Object.keys(h.kong).length) body += '<div class="fl-infer-t" style="margin-top:6px">Kong response headers</div>' + tableHtml(h.kong);
      return '<details class="fl-step' + (stepping && h.n === vis.current ? ' fl-cur-step' : '') + '" data-hop="' + h.n + '"' + (isOpen ? ' open' : '') + '>' +
        '<summary><span class="fl-num">' + h.n + '</span><span class="fl-kind">' + esc(kindLabel(h)) + '</span>' +
        '<span class="fl-title">' + esc(short(h.title, 70)) + '</span>' +
        '<span class="fl-chip ' + tone + '">' + esc(chip) + '</span>' +
        '<span class="fl-ms">' + esc(ms(h.ms)) + '</span>' +
        (h.http ? '<button type="button" class="fl-http-btn" data-http="' + h.n + '" title="View the exact request and response" aria-label="View the exact request and response">⇄</button>' : '') +
        '</summary>' +
        '<div class="fl-body">' + (h.http ? '<button type="button" class="fl-http-open" data-http="' + h.n + '">⇄ View exact request &amp; response</button>' : '') +
        (body || '<div class="fl-muted">No further values.</div>') + '</div></details>';
    }).join('');
  }

  function barHtml(N, play, playing) {
    var stepping = play.mode === 'step';
    var cur = stepping ? play.cursor : N;
    var dis = function (c) { return c ? ' disabled' : ''; };
    var pos = N === 0 ? 'No steps yet' : stepping ? 'Step ' + cur + ' of ' + N : 'All ' + N + ' step' + (N === 1 ? '' : 's');
    return '<div class="fl-bar" role="toolbar" aria-label="Step through the call flow">' +
      '<button type="button" data-fl="first" title="Go to step 1"' + dis(N === 0 || (stepping && cur <= 1)) + '>⏮</button>' +
      '<button type="button" data-fl="prev" title="Previous step (←)"' + dis(N === 0 || (stepping && cur <= 1) || (!stepping && N < 2)) + '>◀ Back</button>' +
      '<button type="button" data-fl="play" class="fl-play" title="Replay the flow step by step (space)"' + dis(N === 0) + '>' + (playing ? '⏸ Pause' : '▶ Play') + '</button>' +
      '<button type="button" data-fl="next" title="Next step (→)"' + dis(N === 0 || !stepping || cur >= N) + '>Next ▶</button>' +
      '<span class="fl-pos">' + pos + '</span>' +
      (stepping ? '<button type="button" data-fl="all" class="fl-all" title="Show every step at once">Show all</button>' : '') +
      '</div>';
  }

  var CSS = [
    '.fl-svg{width:100%;height:auto;display:block}',
    '.fl-lane-box{fill:var(--surface,#fff);stroke:var(--border,#d9dee5)}',
    '.fl-lane-name{font:700 11px system-ui,sans-serif;fill:var(--text,#1b2430)}',
    '.fl-lane-sub{font:9.5px system-ui,sans-serif;fill:var(--muted,#667085)}',
    '.fl-life{stroke:var(--border,#d9dee5);stroke-width:1;stroke-dasharray:3 4}',
    '.fl-lane{transition:opacity .3s}',
    '.fl-lane.fl-dim{opacity:.32}',
    '.fl-label{font:600 10.5px system-ui,sans-serif;paint-order:stroke;stroke:var(--surface,#fff);stroke-width:4px;stroke-linejoin:round}',
    '.fl-note{font-weight:700}',
    '.fl-badge{fill:var(--text,#1b2430)}',
    '.fl-badge-n{font:700 10px system-ui,sans-serif;fill:var(--surface,#fff)}',
    '.fl-empty{font:italic 12px system-ui,sans-serif;fill:var(--muted,#667085)}',
    '.fl-arrow{cursor:pointer}',
    '.fl-arrow.fl-new{animation:fl-in .45s ease-out}',
    '.fl-arrow.fl-past{opacity:.45}',
    '.fl-arrow.fl-cur line,.fl-arrow.fl-cur path{stroke-width:2.8}',
    '.fl-arrow.fl-hl line,.fl-arrow.fl-hl path{stroke-width:2.8}',
    '@keyframes fl-in{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}',
    '.fl-head{margin-bottom:8px}',
    '.fl-head-line{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:13px}',
    '.fl-prompt{margin-top:6px;padding:6px 10px;border-radius:8px;background:var(--user-bubble,#e1f5ee);font-size:13px}',
    '.fl-meta{margin-top:4px;font-size:12px;color:var(--muted,#667085)}',
    '.fl-meta code{font-size:11px}',
    '.fl-err{margin-top:4px;font-size:12px;color:var(--danger,#b42318)}',
    '.fl-muted{color:var(--muted,#667085);font-size:12px}',
    '.fl-chip{font-size:10.5px;font-weight:700;padding:1px 8px;border-radius:999px;border:1px solid var(--border,#d9dee5);white-space:nowrap}',
    '.fl-chip.ok{background:rgba(6,118,71,.12);color:var(--success,#067647);border-color:rgba(6,118,71,.35)}',
    '.fl-chip.bad{background:rgba(180,35,24,.12);color:var(--danger,#b42318);border-color:rgba(180,35,24,.35)}',
    '.fl-chip.run{background:rgba(217,130,0,.14);color:#a15c00;border-color:rgba(217,130,0,.4)}',
    // stepper
    '.fl-sticky{position:sticky;top:0;z-index:3;background:var(--surface,#fff);padding:6px 0 4px;margin-bottom:6px;border-bottom:1px solid var(--border,#d9dee5)}',
    '.fl-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:0 0 6px}',
    '.fl-bar button{font:600 12px system-ui,sans-serif;padding:4px 10px;border:1px solid var(--border,#d9dee5);background:var(--surface,#fff);color:var(--text,#1b2430);border-radius:6px;cursor:pointer}',
    '.fl-bar button:hover:not(:disabled){border-color:var(--accent,#01a982);color:var(--accent-dark,#00755a)}',
    '.fl-bar button:disabled{opacity:.4;cursor:default}',
    '.fl-bar .fl-play{background:var(--accent,#01a982);border-color:var(--accent,#01a982);color:#fff;min-width:78px}',
    '.fl-bar .fl-play:hover:not(:disabled){background:var(--accent-dark,#00755a);color:#fff}',
    '.fl-bar .fl-all{margin-left:auto}',
    '.fl-pos{font-size:12px;font-weight:700;color:var(--muted,#667085);padding:0 4px}',
    '.fl-caption{margin:0 0 4px;padding:8px 12px;border-radius:8px;border:1px solid var(--accent,#01a982);background:rgba(1,169,130,.08);font-size:13px;line-height:1.45}',
    '.fl-caption b{display:block;margin-bottom:2px}',
    '.fl-caption.bad{border-color:var(--danger,#b42318);background:rgba(180,35,24,.08)}',
    '.fl-steps{margin-top:10px;display:flex;flex-direction:column;gap:5px}',
    '.fl-step{border:1px solid var(--border,#d9dee5);border-radius:8px;background:var(--surface,#fff)}',
    '.fl-step>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:7px;padding:6px 9px;font-size:12.5px}',
    '.fl-step>summary::-webkit-details-marker{display:none}',
    '.fl-step.fl-hl,.fl-step.fl-cur-step{border-color:var(--accent,#01a982);box-shadow:0 0 0 1px var(--accent,#01a982) inset}',
    '.fl-num{display:inline-flex;align-items:center;justify-content:center;min-width:19px;height:19px;border-radius:50%;background:var(--text,#1b2430);color:var(--surface,#fff);font-size:10.5px;font-weight:700}',
    '.fl-kind{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--muted,#667085);min-width:62px}',
    '.fl-title{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600}',
    '.fl-ms{font-size:11px;color:var(--muted,#667085);min-width:42px;text-align:right}',
    '.fl-body{padding:2px 10px 9px;border-top:1px solid var(--border,#d9dee5)}',
    '.fl-kv{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}',
    '.fl-kv td{padding:2px 6px 2px 0;vertical-align:top;word-break:break-word}',
    '.fl-kv td:first-child{color:var(--muted,#667085);white-space:nowrap;width:1%;padding-right:12px}',
    '.fl-kv td:last-child{font-family:ui-monospace,Consolas,monospace;font-size:11.5px}',
    '.fl-infer{margin-top:8px;padding:6px 10px;border-radius:6px;background:var(--bg,#f6f7f9);border:1px dashed var(--border,#d9dee5)}',
    '.fl-infer-t{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted,#667085)}',
    '.fl-infer ul{margin:4px 0 0 16px;padding:0;font-size:12px}',
    '.fl-legend{display:flex;flex-wrap:wrap;gap:12px;font-size:11px;color:var(--muted,#667085);margin:6px 0 0}',
    '.fl-legend i{display:inline-block;width:22px;border-top:2px solid;vertical-align:middle;margin-right:4px}',
    // request / response viewer
    '.fl-http-btn{font:700 12px system-ui,sans-serif;line-height:1;padding:3px 7px;border:1px solid var(--border,#d9dee5);background:var(--surface,#fff);color:var(--accent-dark,#00755a);border-radius:6px;cursor:pointer}',
    '.fl-http-btn:hover,.fl-http-open:hover{border-color:var(--accent,#01a982);background:rgba(1,169,130,.08)}',
    '.fl-http-open{font:600 12px system-ui,sans-serif;padding:5px 11px;margin:8px 0 2px;border:1px solid var(--border,#d9dee5);background:var(--surface,#fff);color:var(--accent-dark,#00755a);border-radius:6px;cursor:pointer}',
    '.fl-cap-act{margin-top:2px}',
    '.fl-http-ov{position:fixed;inset:0;background:rgba(15,20,27,.6);display:none;align-items:center;justify-content:center;z-index:100;padding:20px}',
    '.fl-http-modal{width:min(1240px,100%);max-height:92vh;display:flex;flex-direction:column;background:var(--surface,#fff);color:var(--text,#1b2430);border:1px solid var(--border,#d9dee5);border-radius:12px;box-shadow:0 20px 60px rgba(0,0,0,.4);overflow:hidden;font:14px/1.5 system-ui,sans-serif}',
    '.fl-http-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:12px 18px;border-bottom:1px solid var(--border,#d9dee5)}',
    '.fl-http-x{font-size:22px;line-height:1;border:none;background:none;color:var(--muted,#667085);cursor:pointer;padding:0 4px}',
    '.fl-http-x:hover{color:var(--text,#1b2430)}',
    '.fl-http-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:12px 18px;overflow:auto;min-height:0}',
    '@media (max-width:900px){.fl-http-grid{grid-template-columns:1fr}}',
    '.fl-http-pane{min-width:0}',
    '.fl-http-bar{display:flex;align-items:center;gap:6px;margin-bottom:6px}',
    '.fl-http-sp{flex:1}',
    '.fl-http-bar button{font:600 11.5px system-ui,sans-serif;padding:3px 10px;border:1px solid var(--border,#d9dee5);background:var(--surface,#fff);color:var(--text,#1b2430);border-radius:6px;cursor:pointer}',
    '.fl-http-bar button:hover{border-color:var(--accent,#01a982);color:var(--accent-dark,#00755a)}',
    '.fl-http-pre{margin:0;background:#16202c;color:#e6edf3;border-radius:8px;padding:12px 14px;font:12px/1.55 ui-monospace,Consolas,"Courier New",monospace;white-space:pre-wrap;word-break:break-all;overflow:auto;max-height:62vh}',
    '.fl-h-start{font-weight:700;color:#f8fafc}',
    '.fl-h-start.ok{color:#6ee7b7}',
    '.fl-h-start.bad{color:#fca5a5}',
    '.fl-h-k{color:#7dd3fc}',
    '.fl-h-imp{color:#8b98a8;font-style:italic}',
    '.fl-h-v{color:#e6edf3}',
    '.fl-h-body{color:#fde68a}',
    '.fl-http-foot{padding:10px 18px;border-top:1px solid var(--border,#d9dee5);font-size:12px;color:var(--muted,#667085)}',
  ].join('\n');

  /**
   * How far to scroll (positive = down) so a box stays visible inside a scroll area, given the height of the pinned
   * toolbar/caption that covers the top of that area. 0 when it is already visible.
   */
  function scrollDelta(box, area, pinnedH, pad) {
    var top = area.top + pinnedH + pad;
    var bottom = area.bottom - pad;
    if (box.top < top) return box.top - top;
    if (box.bottom > bottom) return Math.min(box.bottom - bottom, box.top - top);
    return 0;
  }

  function scrollParent(node) {
    if (typeof getComputedStyle === 'undefined') return null;
    for (var p = node.parentElement; p; p = p.parentElement) {
      var oy = getComputedStyle(p).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && p.scrollHeight > p.clientHeight) return p;
    }
    return null;
  }

  /** Scroll just enough that the arrows of the current step are visible below the pinned toolbar. */
  function keepInView(el) {
    var arrows = el.querySelectorAll ? el.querySelectorAll('.fl-arrow.fl-cur') : [];
    if (!arrows.length) return;
    var last = arrows[arrows.length - 1];
    var area = scrollParent(last);
    if (!area || !last.getBoundingClientRect) return;
    var sticky = el.querySelector('.fl-sticky');
    var d = scrollDelta(last.getBoundingClientRect(), area.getBoundingClientRect(), sticky ? sticky.offsetHeight : 0, 10);
    if (d) area.scrollTop += d;
  }

  // ---------------------------------------------------------------------------------------------
  // "View exact request / response": what was sent and what came back for one call (secrets are
  // masked by the server when it records the call, see capture.ts)
  // ---------------------------------------------------------------------------------------------
  function bodyText(m) {
    return m.body === undefined || m.bodyType === 'empty' ? '' : m.body;
  }

  /** The request as a start line, header lines (the last ones are added by the HTTP client) and a body. */
  function requestParts(ex) {
    var r = ex.request;
    var headers = Object.keys(r.headers || {}).map(function (k) { return { k: k, v: r.headers[k], implicit: false }; });
    Object.keys(r.implicit || {}).forEach(function (k) { headers.push({ k: k, v: r.implicit[k], implicit: true }); });
    return { start: r.method + ' ' + r.url + ' HTTP/1.1', headers: headers, body: bodyText(r) };
  }

  function responseParts(ex) {
    var p = ex.response;
    if (!p) return null;
    var headers = Object.keys(p.headers || {}).map(function (k) { return { k: k, v: p.headers[k], implicit: false }; });
    return { start: 'HTTP/1.1 ' + p.status + (p.statusText ? ' ' + p.statusText : ''), status: p.status, headers: headers, body: bodyText(p) };
  }

  function partsToText(p) {
    var s = [p.start].concat(p.headers.map(function (h) { return h.k + ': ' + h.v; })).join('\n');
    return p.body ? s + '\n\n' + p.body : s;
  }
  function formatRequest(ex) { return partsToText(requestParts(ex)); }
  function formatResponse(ex) {
    var p = responseParts(ex);
    return p ? partsToText(p) : '(no response' + (ex.error ? ': ' + ex.error : '') + ')';
  }

  function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

  /** The request as a curl command. A masked token becomes $TOKEN, so it can be replayed with a real one. */
  function toCurl(ex) {
    var r = ex.request;
    var lines = ['curl -i -X ' + r.method + ' ' + shq(r.url)];
    Object.keys(r.headers || {}).forEach(function (k) {
      var v = r.headers[k];
      if (/<redacted/.test(v) && (k === 'authorization' || k === 'proxy-authorization')) lines.push('-H "' + k + ': ' + v.replace(/<redacted[^>]*>/, '$TOKEN') + '"');
      else lines.push('-H ' + shq(k + ': ' + v));
    });
    var body = bodyText(r);
    if (body) {
      if (r.bodyType === 'form') body.split('\n').forEach(function (l) { lines.push('--data-urlencode ' + shq(l)); });
      else lines.push('--data-raw ' + shq(body));
      if (r.truncated) lines.push('# the body above was cut in the history; send the complete one');
    }
    return lines.join(' \\\n  ');
  }

  function paneHtml(title, parts, key, tone, extraButtons) {
    var startCls = 'fl-h-start' + (tone ? ' ' + tone : '');
    var lines = parts.headers.map(function (h) {
      if (h.implicit) return '<span class="fl-h-imp" title="Added by the HTTP client when the request was sent">' + esc(h.k) + ': ' + esc(h.v) + '</span>';
      return '<span class="fl-h-k">' + esc(h.k) + '</span>: <span class="fl-h-v">' + esc(h.v) + '</span>';
    });
    var out = '<span class="' + startCls + '">' + esc(parts.start) + '</span>' + (lines.length ? '\n' + lines.join('\n') : '');
    if (parts.body) out += '\n\n<span class="fl-h-body">' + esc(parts.body) + '</span>';
    var hasImplicit = parts.headers.some(function (h) { return h.implicit; });
    return '<div class="fl-http-pane"><div class="fl-http-bar"><b>' + esc(title) + '</b>' +
      '<span class="fl-http-sp"></span>' + (extraButtons || '') +
      '<button type="button" data-copy="' + key + '">Copy</button></div>' +
      '<pre class="fl-http-pre">' + out + '</pre>' +
      (hasImplicit ? '<div class="fl-muted">Grey header lines are added by the HTTP client when it sends the request.</div>' : '') + '</div>';
  }

  function modalHtml(hop) {
    var ex = hop.http;
    var req = requestParts(ex);
    var res = responseParts(ex);
    var tone = res ? (res.status >= 400 ? 'bad' : 'ok') : 'bad';
    var resPane = res
      ? paneHtml('Response', res, 'response', tone)
      : '<div class="fl-http-pane"><div class="fl-http-bar"><b>Response</b></div><pre class="fl-http-pre"><span class="fl-h-start bad">' + esc('(no response' + (ex.error ? ': ' + ex.error : '') + ')') + '</span></pre></div>';
    var chip = res ? '<span class="fl-chip ' + (res.status >= 400 ? 'bad' : 'ok') + '">' + res.status + '</span>' : '<span class="fl-chip bad">no response</span>';
    var masked = ex.masked && ex.masked.length
      ? 'Masked so that no secret is kept in the history: <b>' + ex.masked.map(esc).join(', ') + '</b>. Start the server with <code>AGENT_KONG_SHOW_SECRETS=true</code> to keep them readable.'
      : 'No values were masked in this exchange.';
    return '<div class="fl-http-modal" role="dialog" aria-modal="true">' +
      '<div class="fl-http-head"><div><b>' + esc(kindLabel(hop)) + ' · ' + esc(hop.title) + '</b>' +
      '<div class="fl-muted">' + chip + ' ' + esc(ms(hop.ms)) + ' · sent at ' + esc(new Date(hop.at).toLocaleTimeString()) + '</div></div>' +
      '<button type="button" class="fl-http-x" data-http-close aria-label="Close">×</button></div>' +
      '<div class="fl-http-grid">' +
      paneHtml('Request', req, 'request', '', '<button type="button" data-copy="curl" title="Copy the request as a curl command">Copy as cURL</button>') +
      resPane + '</div>' +
      '<div class="fl-http-foot">' + masked + '</div></div>';
  }

  var lastTexts = null;

  function copyText(text, btn) {
    var done = function () {
      var t = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = t; }, 1200);
    };
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done);
    else {
      var ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      done();
    }
  }

  function openHttp(hop) {
    if (typeof document === 'undefined' || !hop || !hop.http) return false;
    injectStyles();
    var ov = document.getElementById('fl-http-overlay');
    if (!ov) {
      ov = document.createElement('div');
      ov.id = 'fl-http-overlay';
      ov.className = 'fl-http-ov';
      document.body.appendChild(ov);
      ov.addEventListener('click', function (e) {
        var t = e.target;
        if (t === ov || (t.closest && t.closest('[data-http-close]'))) { ov.style.display = 'none'; return; }
        var c = t.closest ? t.closest('[data-copy]') : null;
        if (c && lastTexts) copyText(lastTexts[c.getAttribute('data-copy')], c);
      });
      document.addEventListener('keydown', function (e) { if (e.key === 'Escape') ov.style.display = 'none'; });
    }
    lastTexts = { request: formatRequest(hop.http), response: formatResponse(hop.http), curl: toCurl(hop.http) };
    ov.innerHTML = modalHtml(hop);
    ov.style.display = 'flex';
    return true;
  }

  function injectStyles() {
    if (typeof document === 'undefined' || !document.head || document.getElementById('fl-css')) return;
    var s = document.createElement('style');
    s.id = 'fl-css';
    s.textContent = CSS;
    document.head.appendChild(s);
  }

  /**
   * mount(el, {header, interval}) -> { show(run), state() }
   * Re-renders the whole run each time. Two modes:
   *   "all"  : every step is drawn (the default, and what live updates use)
   *   "step" : the stepper is in charge: only steps up to `cursor` are drawn and the current one is explained
   */
  function mount(el, opts) {
    injectStyles();
    opts = opts || {};
    var interval = opts.interval || 1400;
    var open = new Set();
    open.closed = new Set();
    var seen = { id: null, hops: 0 };
    var hl = null;
    var run = null;
    var play = { mode: 'all', cursor: 1, timer: null, lastCursor: null };

    function N() { return run ? run.hops.length : 0; }
    function stop() { if (play.timer) { clearInterval(play.timer); play.timer = null; } }

    function go(action) {
      var n = N();
      if (!n) return;
      if (action === 'all') { stop(); play.mode = 'all'; }
      else if (action === 'first') { stop(); play.mode = 'step'; play.cursor = 1; }
      else if (action === 'prev') {
        stop();
        if (play.mode === 'all') { play.mode = 'step'; play.cursor = Math.max(1, n - 1); }
        else play.cursor = Math.max(1, play.cursor - 1);
      } else if (action === 'next') {
        stop();
        if (play.mode === 'step') play.cursor = Math.min(n, play.cursor + 1);
      } else if (action === 'play') {
        if (play.timer) { stop(); }
        else {
          if (play.mode === 'all' || play.cursor >= n) { play.mode = 'step'; play.cursor = 1; }
          play.mode = 'step';
          play.timer = setInterval(function () {
            if (play.cursor >= N()) { stop(); render(); return; }
            play.cursor += 1;
            if (play.cursor >= N()) stop();
            render();
          }, interval);
        }
      }
      render();
    }

    el.addEventListener('toggle', function (e) {
      var d = e.target;
      if (play.mode === 'step') return;
      if (d && d.classList && d.classList.contains('fl-step')) {
        var n = Number(d.getAttribute('data-hop'));
        if (d.open) { open.add(n); open.closed.delete(n); } else { open.delete(n); open.closed.add(n); }
      }
    }, true);
    el.addEventListener('click', function (e) {
      var t = e.target;
      var fl = t && t.closest ? t.closest('[data-fl]') : null;
      if (fl) { go(fl.getAttribute('data-fl')); return; }
      // "View exact request & response": the button sits inside a <summary>, so stop the click from also toggling the step
      var hb = t && t.closest ? t.closest('[data-http]') : null;
      if (hb) {
        if (e.preventDefault) e.preventDefault();
        var hn = Number(hb.getAttribute('data-http'));
        var hh = run ? run.hops.filter(function (x) { return x.n === hn; })[0] : null;
        if (hh) openHttp(hh);
        return;
      }
      var h = t && t.closest ? t.closest('[data-hop]') : null;
      if (!h) return;
      hl = Number(h.getAttribute('data-hop'));
      paintHl();
      if (h.classList.contains('fl-arrow')) {
        var d = el.querySelector('.fl-step[data-hop="' + hl + '"]');
        if (d) { d.open = true; if (play.mode !== 'step') open.add(hl); if (d.scrollIntoView) d.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
      }
    });
    el.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowRight') { e.preventDefault(); go('next'); }
      else if (e.key === 'ArrowLeft') { e.preventDefault(); go('prev'); }
    });
    if (el.setAttribute) el.setAttribute('tabindex', '0'); // so the arrow keys work after clicking in the panel
    if (el.style) el.style.outline = 'none';

    function paintHl() {
      el.querySelectorAll('.fl-hl').forEach(function (n) { n.classList.remove('fl-hl'); });
      if (hl === null) return;
      el.querySelectorAll('[data-hop="' + hl + '"]').forEach(function (n) { n.classList.add('fl-hl'); });
    }

    function render() {
      if (!run) { el.innerHTML = ''; return; }
      var n = N();
      if (play.mode === 'step' && play.cursor > n) play.cursor = Math.max(1, n);
      var stepping = play.mode === 'step' && n > 0;
      var vis = { upTo: stepping ? play.cursor : Infinity, current: stepping ? play.cursor : null, animate: null };
      if (stepping) vis.animate = play.lastCursor === play.cursor ? -1 : play.cursor; // fade in only when the step changed
      var d = derive(run);
      var firstNew = seen.hops + 1;

      var focusedAction = null;
      if (typeof document !== 'undefined' && document.activeElement && document.activeElement.getAttribute && el.contains && el.contains(document.activeElement)) {
        focusedAction = document.activeElement.getAttribute('data-fl');
      }

      var caption = '';
      if (stepping) {
        var hop = run.hops[play.cursor - 1];
        var bad = !hop.ok;
        caption = '<div class="fl-caption' + (bad ? ' bad' : '') + '"><b>Step ' + play.cursor + ' of ' + n + ' · ' + esc(kindLabel(hop)) + ': ' + esc(short(hop.title, 80)) + '</b>' + esc(describe(hop, d.notes)) +
          (hop.http ? '<div class="fl-cap-act"><button type="button" class="fl-http-open" data-http="' + hop.n + '">⇄ View exact request &amp; response</button></div>' : '') + '</div>';
      }

      el.innerHTML =
        (opts.header === false ? '' : headerHtml(run)) +
        // the toolbar and the explanation stay pinned together at the top while the diagram or the details scroll
        '<div class="fl-sticky">' + barHtml(n, play, !!play.timer) + caption + '</div>' +
        svgFor(d.arrows, vis, firstNew, lanesFor(run)) +
        '<div class="fl-legend"><span><i style="border-color:' + TONE.ok + '"></i>allowed / ok</span><span><i style="border-color:' + TONE.bad + '"></i>refused / error</span><span><i style="border-color:' + TONE.neutral + ';border-top-style:dashed"></i>inferred (inside Kong)</span></div>' +
        '<div class="fl-steps">' + stepsHtml(run, d.notes, open, vis) + '</div>';
      seen.hops = n;
      play.lastCursor = stepping ? play.cursor : null;
      paintHl();

      if (typeof document !== 'undefined') {
        if (focusedAction) {
          var again = el.querySelector('[data-fl="' + focusedAction + '"]');
          if (again && again.focus) again.focus({ preventScroll: true });
        }
        // Keep the DIAGRAM in view while stepping or playing. Do not follow the detail cards below it: that is what made
        // Play jump away from the flow. Only nudge the scroll position when the current arrow would be hidden.
        if (stepping) keepInView(el);
      }
    }

    return {
      show: function (r) {
        if (!r) { stop(); run = null; el.innerHTML = ''; return; }
        if (!run || run.id !== r.id) {
          stop();
          seen = { id: r.id, hops: 0 };
          open.clear(); open.closed.clear();
          hl = null;
          play.mode = 'all'; play.cursor = 1; play.lastCursor = null;
        }
        run = r;
        render();
      },
      state: function () { return { mode: play.mode, cursor: play.cursor, playing: !!play.timer }; },
      go: go,
    };
  }

  // ── Live feed ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  // The server pushes every call over Server-Sent Events. Some networks (corporate proxies, a buffering reverse proxy) hold a
  // stream back until it closes, so nothing ever arrives. The server sends a "hello" event the moment a stream opens; if it has
  // not arrived within `helloMs`, the feed gives up on the stream and polls instead, producing the same callbacks.
  //   opts: streamUrl, listUrl (run summaries, newest first), runUrl(id) (one full run), helloMs, pollMs,
  //         onRun(run) onHop(runId, hop) onEnd(run) onCleared() onStatus('live' | 'polling' | 'reconnecting')
  // Returns { stop(), mode() }.
  function liveFeed(opts) {
    var Source = opts.EventSource || (typeof EventSource !== 'undefined' ? EventSource : null);
    var doFetch = opts.fetch || (typeof fetch !== 'undefined' ? fetch.bind(root) : null);
    var status = opts.onStatus || function () {};
    var es = null, helloTimer = null, pollTimer = null, mode = 'connecting', stopped = false;

    function startPolling() {
      if (pollTimer || stopped) return;
      if (es) { try { es.close(); } catch (e) { /* already closed */ } es = null; }
      mode = 'polling';
      status('polling');
      var known = {}, primed = false, busy = false;
      var keyOf = function (s) { return s.hops + '|' + s.outcome; };
      var poll = function () {
        if (busy || stopped) return Promise.resolve();
        busy = true;
        return doFetch(opts.listUrl).then(function (r) {
          if (!r.ok) return null;
          return r.json();
        }).then(function (data) {
          if (!data) return;
          var list = data.runs || [];
          if (primed && !list.length && Object.keys(known).length) { known = {}; opts.onCleared && opts.onCleared(); return; }
          // oldest first, so "follow newest" ends up on the newest run
          var todo = [];
          list.slice().reverse().forEach(function (s) {
            var prev = known[s.id];
            if (prev === undefined && !primed) { known[s.id] = keyOf(s); return; } // what was there before the page opened is the baseline
            if (prev === keyOf(s)) return;
            todo.push(s);
          });
          return todo.reduce(function (chain, s) {
            return chain.then(function () {
              return doFetch(opts.runUrl(s.id)).then(function (r) { return r.ok ? r.json() : null; }).then(function (run) {
                if (!run) return;
                known[s.id] = keyOf(s);
                if (s.outcome === 'running') opts.onRun && opts.onRun(run); else opts.onEnd && opts.onEnd(run);
              });
            });
          }, Promise.resolve());
        }).then(function () { primed = true; }, function () { /* a failed poll is retried on the next tick */ }).then(function () { busy = false; });
      };
      poll();
      pollTimer = setInterval(poll, opts.pollMs || 1500);
    }

    if (Source) {
      es = new Source(opts.streamUrl);
      es.addEventListener('hello', function () {
        if (stopped || mode === 'polling') return;
        clearTimeout(helloTimer);
        mode = 'live';
        status('live');
      });
      es.onerror = function () { if (mode === 'live') status('reconnecting'); };
      es.addEventListener('run', function (e) { opts.onRun && opts.onRun(JSON.parse(e.data)); });
      es.addEventListener('hop', function (e) { var m = JSON.parse(e.data); opts.onHop && opts.onHop(m.runId, m.hop); });
      es.addEventListener('end', function (e) { opts.onEnd && opts.onEnd(JSON.parse(e.data)); });
      es.addEventListener('cleared', function () { opts.onCleared && opts.onCleared(); });
      helloTimer = setTimeout(function () { if (mode !== 'live') startPolling(); }, opts.helloMs || 4000);
    } else {
      startPolling();
    }
    return {
      stop: function () { stopped = true; clearTimeout(helloTimer); clearInterval(pollTimer); if (es) try { es.close(); } catch (e) { /* ignore */ } },
      mode: function () { return mode; },
    };
  }

  var api = { liveFeed: liveFeed, derive: derive, describe: describe, mount: mount, scrollDelta: scrollDelta, openHttp: openHttp, formatRequest: formatRequest, formatResponse: formatResponse, toCurl: toCurl, modalHtml: modalHtml, LANES: LANES, lanesFor: lanesFor, headerHtml: headerHtml, ms: ms, OUTCOME: OUTCOME, KIND_NAME: KIND_NAME };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.Flow = api;
})(typeof window !== 'undefined' ? window : globalThis);
