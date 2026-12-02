'use strict';
const admin = () => state.actor.role === 'admin';
const staff = () => state.actor.role !== 'viewer';
const when = (t) => new Date(t).toLocaleString();
const devices = () => state.policy.devices.filter((d) => d.enabled);
function scopePreview(target) {
  const p = state.operations.impact;
  const sets =
    target === 'dns'
      ? [
          ['New blocks', p.blocked],
          ['Removed blocks', p.unblocked],
        ]
      : [
          ['New grants', p.added],
          ['Removed grants', p.removed],
        ];
  const known = target === 'dns' ? p.dnsBaseline : p.accessBaseline;
  return (
    (known
      ? ''
      : '<p class="hint">First comparison. The prior service configuration is unknown.</p>') +
    sets
      .map(
        ([label, items]) =>
          '<details ' +
          (items.length ? 'open' : '') +
          '><summary>' +
          esc(label) +
          ' (' +
          items.length +
          ')</summary>' +
          (items.length
            ? '<ul>' + items.map((v) => '<li>' + esc(v) + '</li>').join('') + '</ul>'
            : '') +
          '</details>',
      )
      .join('')
  );
}
function fleetView() {
  const rows = state.policy.devices.map((d) => {
    const h = state.operations.health.find((x) => x.device === d.id);
    let detail = h
      ? 'Last check-in ' +
        when(h.at) +
        ' · Shield ' +
        h.version +
        ' · Encryption ' +
        h.encryption +
        ' · Firewall ' +
        h.firewall +
        ' · ' +
        (h.matchesRevision === null
          ? 'Profile unconfirmed'
          : 'Local profile matched revision ' + h.matchesRevision)
      : 'Awaiting first check-in';
    const supported = ['linux', 'windows', 'windows-server', 'macos'].includes(
      d.platform || 'windows',
    );
    if (!supported) detail = 'Agent health collection unavailable on this platform';
    return row(
      d.name,
      detail,
      (h && Date.now() - h.at > 86400000 ? pill('Stale', true) : '') +
        (d.enabled && supported && staff()
          ? button('Reporting token', 'credential', d.id + '|report')
          : '') +
        (d.enabled && admin()
          ? button('Access token', 'credential', d.id + '|access', 'quiet')
          : ''),
    );
  });
  return panel(
    'Endpoint observations',
    rows.join('') || empty('Create a device profile to begin.'),
  );
}
function historyView() {
  return (
    '<div class="split">' +
    panel('Private access preview', scopePreview('access')) +
    panel('DNS preview', scopePreview('dns')) +
    '</div><div class="detail">' +
    panel(
      'Saved revisions',
      state.operations.history
        .map((h) =>
          row(
            'Revision ' + h.rev,
            when(h.at) + ' · ' + h.actor,
            state.operations.publications
              .filter((d) => d.rev === h.rev)
              .map((d) => pill(d.target))
              .join('') +
              (admin() && h.rev !== state.revision
                ? button('Restore draft', 'restoreRev', h.rev)
                : ''),
          ),
        )
        .join(''),
    ) +
    '</div>'
  );
}
function leasesView() {
  return panel(
    'Resource approvals',
    state.operations.leases
      .map((l) =>
        row(
          l.device + ' → ' + l.resource,
          l.reason +
            ' · ' +
            l.minutes +
            ' min · Requested by ' +
            l.requester +
            (l.approver ? ' · Approved by ' + l.approver : '') +
            (l.expires ? ' · Expires ' + when(l.expires) : ''),
          pill(l.effective) +
            (admin() && l.effective === 'pending'
              ? button('Approve', 'leaseAct', l.id + '|approve')
              : '') +
            (admin() && ['pending', 'approved'].includes(l.effective)
              ? button('Revoke', 'leaseAct', l.id + '|revoke', 'quiet')
              : ''),
        ),
      )
      .join('') || empty('No temporary access requests.'),
    staff() ? button('Request access', 'newLease') : '',
  );
}
function releasesView() {
  const r = state.operations.rollout;
  const controls =
    r && admin()
      ? (
          {
            pilot: ['promote', 'pause', 'cancel'],
            fleet: ['finish', 'pause', 'cancel'],
            paused: ['resume', 'cancel'],
          }[r.stage] || []
        )
          .map((a) => button(a[0].toUpperCase() + a.slice(1), 'stage', r.id + '|' + a))
          .join('')
      : '';
  return panel(
    'Signed CLI rollout',
    r
      ? row('Shield ' + r.version, 'Pilots: ' + r.pilots.join(', '), pill(r.stage) + controls) +
          r.results
            .map((s) => row(s.device, when(s.at), pill(s.state, s.state === 'failed')))
            .join('')
      : empty('No release has been staged.'),
    admin() && (!r || ['finished', 'cancelled'].includes(r.stage))
      ? button('Stage release', 'newRollout')
      : '',
  );
}
const enterpriseViews = {
  health: fleetView,
  revisions: historyView,
  requests: leasesView,
  updates: releasesView,
};
function pick(name, label, entries) {
  return (
    '<label>' +
    esc(label) +
    '<select name="' +
    name +
    '" required>' +
    options(
      entries.map((x) => [x.id, x.name]),
      null,
    ) +
    '</select></label>'
  );
}
async function change(path, input) {
  await api(path, 'POST', input);
  await refresh();
}
function enterpriseAction(action, id) {
  if (action === 'credential') {
    const [device, scope] = id.split('|');
    modal(
      'Issue ' + scope + ' token',
      '<p>Replace the current ' + esc(scope) + ' credential for ' + esc(device) + '?</p>',
      async () => {
        const out = await api('device-token', 'POST', { device, scope });
        await refresh();
        $('tokenValue').value = out.token;
        $('secretDialog').showModal();
      },
      'Issue token',
    );
  }
  if (action === 'restoreRev') {
    const from = Number(id),
      revision = state.revision;
    modal(
      'Restore policy',
      '<p>Save revision ' +
        from +
        ' as the current draft. Review the preview and publish each affected service.</p>',
      () => change('restore', { from, revision }),
      'Restore draft',
    );
  }
  if (action === 'newLease') {
    modal(
      'Request temporary access',
      pick('device', 'Device', devices()) +
        pick('resource', 'Private resource', state.policy.resources) +
        field('minutes', 'Duration in minutes', 120, 'type="number" min="1" max="1440"') +
        area('reason', 'Business reason', ''),
      (form) => {
        const f = new FormData(form);
        return change('requests', {
          device: f.get('device'),
          resource: f.get('resource'),
          minutes: Number(f.get('minutes')),
          reason: f.get('reason'),
        });
      },
      'Submit request',
    );
  }
  if (action === 'leaseAct' || action === 'stage') {
    const [key, decision] = id.split('|');
    modal(
      'Confirm ' + decision,
      '<p>Apply this change to ' +
        (action === 'stage' ? 'rollout' : 'request') +
        ' #' +
        esc(key) +
        '?</p>',
      () =>
        change(action === 'stage' ? 'rollout-stage' : 'decision', {
          id: Number(key),
          action: decision,
        }),
      'Confirm',
    );
  }
  if (action === 'newRollout') {
    modal(
      'Stage signed update',
      '<label>Signed manifest<input name="manifest" type="file" accept=".json" required></label><p>Pilot devices</p>' +
        devices()
          .filter((d) =>
            ['windows', 'windows-server', 'linux', 'macos'].includes(d.platform || 'windows'),
          )
          .map(
            (d) =>
              '<label class="check"><input name="pilots" type="checkbox" value="' +
              esc(d.id) +
              '">' +
              esc(d.name) +
              '</label>',
          )
          .join(''),
      async (form) => {
        const f = new FormData(form),
          file = f.get('manifest');
        if (file.size > 16384) throw Error('Manifest exceeds 16 KiB');
        await change('rollouts', {
          pilots: f.getAll('pilots'),
          envelope: JSON.parse(await file.text()),
        });
      },
      'Start pilot',
    );
  }
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-action]');
  if (b) enterpriseAction(b.dataset.action, b.dataset.id);
});
