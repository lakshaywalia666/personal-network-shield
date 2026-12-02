import https from 'node:https';
import net from 'node:net';
import { readFileSync } from 'node:fs';

export function attachGateway(server, ops, audit) {
  const connections = new Set();
  function recheck() {
    for (const c of connections) {
      try {
        const d = ops.authenticate(c.auth, 'access');
        const lease = ops.liveLease(d.id, c.resource);
        if (!lease || lease.id !== c.lease.id) c.close();
      } catch {
        c.close();
      }
    }
  }
  server.on('connect', (req, client, head) => {
    const resource = /^\/access\/([a-z][a-z0-9-]{0,29})$/.exec(req.url)?.[1];
    let lease, device;
    try {
      device = ops.authenticate(req.headers.authorization, 'access');
      lease = resource && ops.liveLease(device.id, resource);
      if (!lease) throw new Error();
    } catch {
      client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    const upstream = net.connect({ host: lease.host, port: lease.port });
    const entry = { auth: req.headers.authorization, lease, resource, close };
    const timer = setTimeout(close, Math.max(0, lease.expires - Date.now()));
    const dialing = setTimeout(close, 10000);
    connections.add(entry);
    function close() {
      clearTimeout(timer);
      clearTimeout(dialing);
      connections.delete(entry);
      upstream.destroy();
      client.destroy();
    }
    for (const s of [upstream, client]) {
      s.on('error', close);
      s.on('close', close);
    }
    upstream.once('connect', () => {
      clearTimeout(dialing);
      recheck();
      if (client.destroyed || Date.now() >= lease.expires) {
        close();
        return;
      }
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      audit(
        'Opened temporary resource ' + resource + ' under approval #' + lease.id,
        'device/' + device.id,
      );
      upstream.pipe(client);
      client.pipe(upstream);
    });
  });
  return recheck;
}
export function connectLocal({ gateway, resource, tokenFile, port }) {
  const url = new URL(gateway);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash ||
    !/^[a-z][a-z0-9-]{0,29}$/.test(resource) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  )
    throw new Error('Specify an HTTPS gateway origin, resource ID and local TCP port');
  const token = readFileSync(tokenFile, 'utf8').trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('Invalid resource access token');
  return net
    .createServer((socket) => {
      const req = https.request(url, {
        method: 'CONNECT',
        path: '/access/' + resource,
        headers: { Authorization: 'Bearer ' + token },
      });
      req.setTimeout(10000, () => req.destroy());
      req.on('connect', (res, tunnel, head) => {
        if (res.statusCode !== 200) {
          console.error('Gateway denied this connection (' + res.statusCode + ')');
          tunnel.destroy();
          socket.destroy();
          return;
        }
        tunnel.setTimeout(0);
        if (head.length) socket.write(head);
        tunnel.on('error', () => socket.destroy());
        socket.on('close', () => tunnel.destroy());
        tunnel.on('close', () => socket.destroy());
        socket.pipe(tunnel);
        tunnel.pipe(socket);
      });
      socket.on('error', () => req.destroy());
      socket.on('close', () => req.destroy());
      req.on('error', () => socket.destroy());
      req.end();
    })
    .listen(port, '127.0.0.1', () => console.log('Local resource listener on 127.0.0.1:' + port));
}
