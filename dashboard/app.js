'use strict';
const $ = (id) => document.getElementById(id);
const esc = (value) =>
  String(value).replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
const pages = {
  overview: ['Overview', '◈'],
  devices: ['Device profiles', '▣'],
  groups: ['Access groups', '⊞'],
  resources: ['Private resources', '⬡'],
  dns: ['DNS filtering', '≋'],
  deploy: ['Deployments', '⇧'],
  health: ['Device health', '◇'],
  revisions: ['Policy history', '↶'],
  requests: ['Temporary access', '◷'],
  updates: ['Signed updates', '⇪'],
  audit: ['Audit log', '≡'],
};
const singular = {
  devices: 'device profile',
  groups: 'access group',
  resources: 'private resource',
};
let state,
  page = 'overview',
  submitAction,
  timer;
function toast(message) {
  $('toast').textContent = message;
  $('toast').hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => ($('toast').hidden = true), 5500);
}
function login(message = '') {
  $('shell').hidden = true;
  $('login').hidden = false;
  $('loginError').textContent = message;
}
async function api(url, method = 'GET', data) {
  const r = await fetch('/api/' + url, {
    method,
    headers: data ? { 'Content-Type': 'application/json' } : {},
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!r.ok) {
    const msg = (await r.json()).error;
    if (r.status === 401) login(msg);
    throw new Error(msg);
  }
  return r.json();
}
async function refresh() {
  state = await api('state');
  $('login').hidden = true;
  $('shell').hidden = false;
  render();
}
const button = (label, action, id = '', cls = 'secondary') =>
  '<button class="' +
  cls +
  '" data-action="' +
  action +
  '" data-id="' +
  esc(id) +
  '">' +
  esc(label) +
  '</button>';
const panel = (title, content, extra = '') =>
  '<section class="panel"><div class="panelhead"><h2>' +
  esc(title) +
  '</h2>' +
  extra +
  '</div>' +
  content +
  '</section>';
const pill = (s, off = false) =>
  '<span class="pill' + (off ? ' warn' : '') + '">' + esc(s) + '</span>';
const row = (name, detail, action = '') =>
  '<div class="row"><div><strong>' +
  esc(name) +
  '</strong><small>' +
  esc(detail) +
  '</small></div><div class="bar">' +
  action +
  '</div></div>';
const empty = (msg) => '<p class="empty">' + esc(msg) + '</p>';
function eventList(n) {
  return (
    state.events
      .slice(0, n)
      .map((e) => row(e.message, new Date(e.at).toLocaleString() + ' · ' + e.actor))
      .join('') || empty('Changes will appear here when policies are saved or published.')
  );
}
function serviceRows() {
  return [
    ['Private access', 'Headscale', state.services.access],
    ['DNS filtering', 'AdGuard Home', state.services.dns],
    ['Windows management', 'Microsoft Intune', state.services.windows.length > 0],
  ]
    .map(([a, b, c]) => row(a, b, pill(c ? 'Configured' : 'Setup required', !c)))
    .join('');
}
function overview() {
  const p = state.policy;
  const stats = [
    ['devices', 'Device profiles', p.devices.length],
    ['resources', 'Private resources', p.resources.length],
    ['groups', 'Access groups', p.groups.length],
  ];
  return (
    '<section class="hero"><div><h2>Access policy</h2><p>' +
    (p.devices.length
      ? 'Manage access from devices and workloads to approved resources.'
      : 'Start with a private resource and access group, then assign a device.') +
    '</p></div><div class="path" aria-hidden="true"><span class="node">▣</span><i></i><span class="node middle">◈</span><i></i><span class="node">⬡</span></div></section><div class="stats">' +
    stats
      .map(
        ([key, label, num]) =>
          '<button class="stat" data-action="nav" data-id="' +
          key +
          '"><span>' +
          label +
          '</span><span class="icon">' +
          pages[key][1] +
          '</span><strong>' +
          num +
          '</strong></button>',
      )
      .join('') +
    '</div><div class="split">' +
    panel('Service connections', serviceRows(), button('Manage', 'nav', 'deploy', 'quiet')) +
    panel('Recent activity', eventList(4), button('View log', 'nav', 'audit', 'quiet')) +
    '</div>'
  );
}
function listPage() {
  const p = state.policy;
  const rows = p[page]
    .map((item) => {
      let detail,
        actions =
          button('Edit', 'edit', item.id, 'quiet') + button('Remove', 'remove', item.id, 'quiet');
      if (page === 'devices') {
        detail = [
          state.platforms[item.platform || 'windows'].name,
          state.environments[item.environment || 'local'],
          p.groups.find((g) => g.id === item.group).name,
          item.account,
          item.serial,
        ]
          .filter(Boolean)
          .join(' · ');
        actions =
          pill(
            item.enabled ? 'Access enabled in policy' : 'Access suspended in policy',
            !item.enabled,
          ) + actions;
      }
      if (page === 'groups')
        detail =
          item.resources.map((id) => p.resources.find((r) => r.id === id).name).join(', ') ||
          'No private resource grants';
      if (page === 'resources') detail = item.host + ':' + item.port + ' · tag:app-' + item.id;
      return row(item.name, detail, actions);
    })
    .join('');
  return panel(
    pages[page][0] + ' (' + p[page].length + ')',
    '<div class="list">' +
      (rows || empty('No ' + pages[page][0].toLowerCase() + ' configured.')) +
      '</div>',
  );
}
function dns() {
  return panel(
    'Organization blocklist',
    '<p class="hint">Each domain rule covers its subdomains. AdGuard Home applies these alongside its enabled filter subscriptions.</p><div class="detail">' +
      (state.policy.blocked.map((h) => row(h, 'Block domain and subdomains')).join('') ||
        empty('No custom domains blocked.')) +
      '</div>',
  );
}
function deployment(key, name, detail, on, extra = '') {
  const last = state.deployments.find((d) => d.target === key);
  const status = last
    ? 'Last accepted revision ' + last.rev + ' · ' + new Date(last.at).toLocaleString()
    : 'No publish recorded';
  const exported = key.startsWith('windows/')
    ? '/api/devices/' + key.slice(8) + '/profile'
    : '/api/export/' + key;
  return row(
    name,
    detail + ' · ' + status,
    extra +
      '<a download href="' +
      esc(exported) +
      '">Export</a>' +
      (on ? (admin() ? button('Publish', 'publish', key) : '') : pill('Setup required', true)),
  );
}
function deviceDeployment(device) {
  const spec = state.platforms[device.platform || 'windows'];
  const base = '/api/devices/' + esc(device.id);
  const guide = '<a download href="' + base + '/enrollment">Enrollment guide</a>';
  if (spec.profile === 'kiosk') {
    return deployment(
      'windows/' + device.id,
      device.name,
      'Windows work profile',
      state.services.windows.includes(device.id),
      guide,
    );
  }
  const hasBrowser = spec.profile === 'chrome' && device.sites.length > 0;
  let links = guide;
  if (hasBrowser || spec.profile === 'compose') {
    links +=
      '<a download href="' +
      base +
      '/profile">' +
      (hasBrowser ? 'Chrome policy' : 'Docker Compose') +
      '</a>';
  }
  return row(
    device.name,
    spec.name +
      ' · ' +
      state.environments[device.environment] +
      ' · ' +
      (hasBrowser ? 'Managed browser and private access' : 'Private access'),
    links,
  );
}
function deploy() {
  return (
    panel(
      'Publish revision ' + state.revision,
      '<p class="hint">Publishing updates the configured service. Windows applies its profile on Intune check-in. Confirm the result on the device before issuing it.</p><div class="detail">' +
        deployment('access', 'Private access', 'Headscale grants', state.services.access) +
        deployment('dns', 'DNS filtering', 'AdGuard custom rules', state.services.dns) +
        state.policy.devices
          .filter((d) => d.enabled)
          .map(deviceDeployment)
          .join('') +
        '</div>',
    ) +
    '<div class="detail">' +
    panel(
      'Service setup',
      '<p class="hint">Configure service addresses and credentials on the admin computer. The project README includes enrollment, deployment and recovery instructions.</p>',
    ) +
    '</div>'
  );
}
function render() {
  $('actorName').textContent = state.actor.displayName;
  $('actorRole').textContent = state.actor.role;
  document.querySelector('.local').textContent = state.sso ? 'Company SSO' : 'Local console';
  $('nav').innerHTML = Object.entries(pages)
    .map(
      ([key, [name, symbol]]) =>
        (key === 'overview'
          ? '<p class="group-label">WORKSPACE</p>'
          : key === 'devices'
            ? '<p class="group-label">POLICIES</p>'
            : key === 'deploy'
              ? '<p class="group-label">OPERATIONS</p>'
              : '') +
        '<button data-action="nav" data-id="' +
        key +
        '" class="' +
        (page === key ? 'active' : '') +
        '" ' +
        (page === key ? 'aria-current="page"' : '') +
        '><span class="icon" aria-hidden="true">' +
        symbol +
        '</span>' +
        name +
        '</button>',
    )
    .join('');
  $('crumb').textContent = pages[page][0];
  $('title').textContent = page === 'overview' ? 'Workspace overview' : pages[page][0];
  $('eyebrow').textContent = 'POLICY REVISION ' + state.revision;
  const primary = $('primary');
  primary.hidden = false;
  if (singular[page]) {
    primary.textContent = 'Add ' + singular[page];
    primary.onclick = () => edit();
  } else if (page === 'dns') {
    primary.textContent = 'Edit blocklist';
    primary.onclick = () => editDns();
  } else if (page === 'overview') {
    primary.textContent = 'Manage resources';
    primary.onclick = () => navigate('resources');
  } else primary.hidden = true;
  if (!admin() && (singular[page] || page === 'dns')) primary.hidden = true;
  if (enterpriseViews[page]) {
    primary.hidden = false;
    primary.textContent = 'Refresh';
    primary.onclick = () => refresh().catch((e) => toast(e.message));
    $('content').innerHTML = enterpriseViews[page]();
    return;
  }
  $('content').innerHTML =
    page === 'overview'
      ? overview()
      : page === 'dns'
        ? dns()
        : page === 'deploy'
          ? deploy()
          : page === 'audit'
            ? panel('Change history', eventList(100))
            : listPage();
  if (!admin())
    $('content')
      .querySelectorAll('[data-action="edit"],[data-action="remove"]')
      .forEach((b) => b.remove());
}
function navigate(next) {
  if (!pages[next]) return;
  page = next;
  history.replaceState(null, '', '#' + page);
  render();
}
function modal(title, fields, callback, submit = 'Save changes') {
  $('formTitle').textContent = title;
  $('fields').innerHTML = fields;
  $('formError').textContent = '';
  $('submit').textContent = submit;
  submitAction = callback;
  $('dialog').showModal();
}
const field = (name, label, value = '', attrs = '') =>
  '<label>' +
  esc(label) +
  '<input name="' +
  name +
  '" value="' +
  esc(value) +
  '" ' +
  attrs +
  ' required></label>';
const area = (name, label, value, req = true) =>
  '<label>' +
  esc(label) +
  '<textarea name="' +
  name +
  '" ' +
  (req ? 'required' : '') +
  '>' +
  esc(value) +
  '</textarea></label>';
const lines = (v) =>
  v
    .split(/[\n,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
function options(entries, selected) {
  return entries
    .map(
      ([id, label]) =>
        '<option value="' +
        esc(id) +
        '"' +
        (id === selected ? ' selected' : '') +
        '>' +
        esc(label) +
        '</option>',
    )
    .join('');
}
function platformFields(platform, current) {
  const spec = state.platforms[platform];
  let fields =
    '<label>Hosting environment<select name="environment">' +
    options(
      spec.hosts.map((id) => [id, state.environments[id]]),
      current.environment || 'local',
    ) +
    '</select></label>';
  if (spec.profile === 'kiosk') {
    fields +=
      field('serial', 'BIOS serial number', current.serial) +
      field('account', 'Employee Entra sign-in', current.account, 'type="email"') +
      area('sites', 'Approved HTTPS hosts, home page first', (current.sites || []).join('\n'));
  }
  if (spec.profile === 'chrome') {
    fields += area(
      'sites',
      'Approved Chrome hosts (optional, one per line)',
      (current.sites || []).join('\n'),
      false,
    );
  }
  return fields;
}
async function save(next, revision) {
  await api('policy', 'PUT', { revision, policy: next });
  await refresh();
  toast('Policy saved');
}
function edit(id) {
  const type = page,
    previous = state.policy[type].find((d) => d.id === id),
    current = previous || {},
    revision = state.revision;
  if (type === 'devices' && !state.policy.groups.length) {
    modal(
      'Create an access group first',
      '<p class="hint">Each device needs a group. You can start with an empty group.</p>',
      () => navigate('groups'),
      'Open access groups',
    );
    return;
  }
  let fields =
    field('name', 'Display name', current.name, 'maxlength="80"') +
    field(
      'id',
      'Policy ID',
      current.id,
      'pattern="[a-z][a-z0-9\\-]{0,29}" placeholder="e.g. operations" ' +
        (previous ? 'readonly' : ''),
    );
  if (type === 'resources')
    fields +=
      field('host', 'Resource hostname', current.host, 'placeholder="portal.company.example"') +
      field('port', 'TCP port', current.port || 443, 'type="number" min="1" max="65535"');
  if (type === 'groups')
    fields +=
      '<p class="hint">Granted private resources</p>' +
      state.policy.resources
        .map(
          (r) =>
            '<label class="check"><input name="resources" type="checkbox" value="' +
            esc(r.id) +
            '" ' +
            (current.resources?.includes(r.id) ? 'checked' : '') +
            '>' +
            esc(r.name) +
            '</label>',
        )
        .join('');
  if (type === 'devices')
    fields +=
      '<label>Platform<select name="platform">' +
      options(
        Object.entries(state.platforms).map(([id, spec]) => [id, spec.name]),
        current.platform || 'windows',
      ) +
      '</select></label><div id="platformFields">' +
      platformFields(current.platform || 'windows', current) +
      '</div>' +
      '<label>Access group<select name="group">' +
      state.policy.groups
        .map(
          (g) =>
            '<option value="' +
            esc(g.id) +
            '" ' +
            (current.group === g.id ? 'selected' : '') +
            '>' +
            esc(g.name) +
            '</option>',
        )
        .join('') +
      '</select></label>' +
      '<label class="check"><input type="checkbox" name="enabled" ' +
      (current.enabled !== false ? 'checked' : '') +
      '>Enable private access grants</label>';
  modal((previous ? 'Edit ' : 'Add ') + singular[type], fields, async (form) => {
    const data = new FormData(form),
      item = { id: data.get('id').trim(), name: data.get('name').trim() };
    if (type === 'resources')
      Object.assign(item, {
        host: data.get('host').trim().toLowerCase(),
        port: Number(data.get('port')),
      });
    if (type === 'groups') item.resources = data.getAll('resources');
    if (type === 'devices') {
      Object.assign(item, {
        platform: data.get('platform'),
        environment: data.get('environment'),
        group: data.get('group'),
        enabled: data.has('enabled'),
      });
      if (data.has('sites')) item.sites = lines(data.get('sites'));
      if (item.platform === 'windows') {
        item.serial = data.get('serial').trim().toUpperCase();
        item.account = data.get('account').trim();
      }
    }
    const next = structuredClone(state.policy);
    if (previous) next[type][next[type].findIndex((r) => r.id === id)] = item;
    else next[type].push(item);
    await save(next, revision);
  });
  if (type === 'devices') {
    $('form').elements.platform.onchange = (e) => {
      $('platformFields').innerHTML = platformFields(e.target.value, current);
    };
  }
}
function editDns() {
  const rev = state.revision;
  modal(
    'Edit DNS blocklist',
    area('domains', 'Domains, one per line', state.policy.blocked.join('\n'), false),
    async (form) => {
      const next = structuredClone(state.policy);
      next.blocked = lines(new FormData(form).get('domains'));
      await save(next, rev);
    },
  );
}
function remove(id) {
  const type = page,
    rev = state.revision;
  modal(
    'Remove ' + singular[type],
    '<p>Remove <strong>' +
      esc(state.policy[type].find((r) => r.id === id).name) +
      '</strong> from the saved policy?</p>',
    async () => {
      const next = structuredClone(state.policy);
      next[type] = next[type].filter((r) => r.id !== id);
      await save(next, rev);
    },
    'Remove',
  );
}
function confirmPublish(id) {
  const rev = state.revision;
  modal(
    'Publish policy',
    '<p>Send revision ' +
      rev +
      ' to <strong>' +
      esc(id) +
      '</strong>? This updates the policy on the configured service.</p>' +
      (id === 'dns' || id === 'access' ? scopePreview(id) : ''),
    async () => {
      await api('publish/' + id, 'POST', { revision: rev });
      await refresh();
      toast('Service confirmed the policy');
    },
    'Publish revision',
  );
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-action]');
  if (!b) return;
  const { action, id } = b.dataset;
  ({ nav: navigate, edit, remove, publish: confirmPublish })[action]?.(id);
});
$('form').onsubmit = async (e) => {
  e.preventDefault();
  $('submit').disabled = true;
  try {
    await submitAction(e.target);
    $('dialog').close();
  } catch (error) {
    $('formError').textContent = error.message;
  } finally {
    $('submit').disabled = false;
  }
};
$('cancel').onclick = $('close').onclick = () => $('dialog').close();
$('secretDialog').addEventListener('close', () => {
  $('tokenValue').value = '';
});
$('logout').onclick = async () => {
  try {
    const loggedOut = await api('logout', 'POST', {});
    if (loggedOut.sso) {
      location.assign('/oauth2/sign_out');
      return;
    }
    login();
  } catch (e) {
    toast(e.message);
  }
};
(async () => {
  try {
    const hash = location.hash.slice(1);
    if (hash.startsWith('login=')) {
      history.replaceState(null, '', '/');
      await api('login', 'POST', { key: hash.slice(6) });
    } else if (pages[hash]) page = hash;
    await refresh();
  } catch (e) {
    login(e.message);
  }
})();
